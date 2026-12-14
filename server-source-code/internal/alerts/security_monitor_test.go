package alerts

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/PatchMon/PatchMon/server-source-code/internal/database"
	"github.com/PatchMon/PatchMon/server-source-code/internal/db"
	"github.com/PatchMon/PatchMon/server-source-code/internal/notifications"
	"github.com/PatchMon/PatchMon/server-source-code/internal/pgtest"
	"github.com/PatchMon/PatchMon/server-source-code/internal/security"
	"github.com/PatchMon/PatchMon/server-source-code/internal/store"
	"github.com/alicebob/miniredis/v2"
	"github.com/google/uuid"
	"github.com/hibiken/asynq"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/redis/go-redis/v9"
)

func TestRiskSeverity(t *testing.T) {
	cases := map[int]string{0: "", 10: "", 20: "warning", 50: "error", 90: "critical"}
	for risk, want := range cases {
		if got := riskSeverity(risk); got != want {
			t.Errorf("riskSeverity(%d) = %q, want %q", risk, got, want)
		}
	}
}

func TestDecideSecurity(t *testing.T) {
	cases := []struct {
		name                                  string
		hasAlert, silenced, entered, reminded bool
		want                                  securityDecision
	}{
		{"new condition notifies", false, false, true, false, securityDecision{notify: true}},
		{"open alert is touched", true, false, false, false, securityDecision{touch: true}},
		{"reminder on open alert", true, false, false, true, securityDecision{touch: true, notify: true, reminder: true}},
		{"silenced alert gets no reminder", true, true, false, true, securityDecision{touch: true}},
		{"reminder without alert row still sends", false, false, false, true, securityDecision{notify: true, reminder: true}},
		{"known condition without alert stays quiet", false, false, false, false, securityDecision{}},
	}
	for _, c := range cases {
		if got := decideSecurity(c.hasAlert, c.silenced, c.entered, c.reminded); got != c.want {
			t.Errorf("%s: got %+v, want %+v", c.name, got, c.want)
		}
	}
}

func TestDegradedConditions(t *testing.T) {
	now := time.Now()
	host := db.ListHostSecurityMonitorRowsRow{
		HostID: "h1", FriendlyName: "web1",
		LastReportAt:       pgtype.Timestamp{Time: now, Valid: true},
		SecurityCollectors: []byte(`{"auth":true,"privesc":true,"listeners":false}`),
		CollectorStatus:    []byte(`{"auth":"error","privesc":"ok","listeners":"unavailable"}`),
	}
	got := degradedConditions(securityData{hosts: []db.ListHostSecurityMonitorRowsRow{host}, now: now}, nil)
	if len(got) != 1 || got[0].ref != "deg:h1:auth" || got[0].hold {
		t.Fatalf("want only the enabled, failing auth check; got %+v", got)
	}
	got = degradedConditions(securityData{hosts: []db.ListHostSecurityMonitorRowsRow{host}, now: now.Add(24 * time.Hour)}, nil)
	if len(got) != 1 || !got[0].hold {
		t.Fatalf("a stale host keeps the condition but holds reminders; got %+v", got)
	}
}

func TestEvidenceFormatting(t *testing.T) {
	ev := parseEvidence([]byte(`{"ip":"203.0.113.9","failures":12,"ratio":2.5,"port":"22"}`))
	if ev.str("ip") != "203.0.113.9" || ev.num("failures") != "12" || ev.num("ratio") != "2.5" || ev.num("port") != "22" {
		t.Fatalf("unexpected formatting: %v", ev)
	}
	if ev.str("missing") != "?" || ev.num("missing") != "?" {
		t.Fatal("missing fields must print as ?")
	}
	if parseEvidence([]byte(`not json`)).str("ip") != "?" {
		t.Fatal("bad evidence must not fail")
	}
}

// monitorEnv is a migrated database plus a notification emitter whose queue
// can be read back.
type monitorEnv struct {
	t     *testing.T
	ctx   context.Context
	d     *database.DB
	mr    *miniredis.Miniredis
	rdb   *redis.Client
	emit  *notifications.Emitter
	insp  *asynq.Inspector
	log   *slog.Logger
	host  string
	start time.Time
	tr    Triager
}

func newMonitorEnv(t *testing.T) *monitorEnv {
	t.Helper()
	d := pgtest.OpenEmpty(t)
	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	t.Cleanup(func() { _ = rdb.Close() })
	e := &monitorEnv{
		t: t, ctx: context.Background(), d: d, mr: mr, rdb: rdb,
		insp:  asynq.NewInspectorFromRedisClient(rdb),
		emit:  notifications.NewEmitter(asynq.NewClientFromRedisClient(rdb), rdb, nil),
		log:   slog.New(slog.NewTextHandler(io.Discard, nil)),
		host:  "sec-" + uuid.NewString(),
		start: time.Now().UTC().Truncate(time.Minute), // timestamp columns store UTC wall time
	}
	e.sql(`INSERT INTO hosts (id, friendly_name, os_type, os_version, updated_at, api_id, api_key, security_enabled, security_collectors)
		VALUES ($1, 'web1', 'linux', '1', now(), $1, $1, true, '{"auth":true,"listeners":true,"configs":true,"privesc":true,"tmp_exec":true}')`, e.host)
	e.sql(`INSERT INTO host_security_state (host_id, last_report_at, sample_count, phase, risk_score, posture)
		VALUES ($1, $2, 60, 'learned', 0, 'HEALTHY')`, e.host, e.start)
	// A catch-all destination sees every event, including *_resolved.
	e.sql(`INSERT INTO notification_destinations (id, channel_type, display_name, config_encrypted, enabled)
		VALUES ('test-dest', 'webhook', 'Test', '{}', true)`)
	e.sql(`INSERT INTO notification_routes (id, destination_id, event_types, min_severity, enabled)
		VALUES ('test-route', 'test-dest', '["*"]', 'informational', true)`)
	return e
}

func (e *monitorEnv) sql(query string, args ...any) {
	e.t.Helper()
	if _, err := e.d.Exec(e.ctx, query, args...); err != nil {
		e.t.Fatal(err)
	}
}

// run runs the monitor at start+offset and returns what it queued for the
// test destination, after turning internal-alerts deliveries into alert rows
// the way the delivery worker does.
func (e *monitorEnv) run(offset time.Duration) []notifications.NotificationDeliverPayload {
	e.t.Helper()
	return e.runMonitor(func() error {
		_, err := processSecurityMonitor(e.ctx, e.d, "", e.emit, e.log, e.tr, e.start.Add(offset))
		return err
	})
}

// runMonitor runs one monitor pass and returns what it queued for the test
// destination, as run describes.
func (e *monitorEnv) runMonitor(pass func() error) []notifications.NotificationDeliverPayload {
	e.t.Helper()
	// The emitter's dedup and rate limit bucket on wall-clock time; simulated
	// runs are minutes apart, so expire them as real time would.
	for _, k := range e.mr.Keys() {
		if strings.Contains(k, "notif:dedup:") || strings.Contains(k, "notif:rl:") {
			e.mr.Del(k)
		}
	}
	if err := pass(); err != nil {
		e.t.Fatal(err)
	}
	tasks, err := e.insp.ListPendingTasks(notifications.QueueNotifications)
	if errors.Is(err, asynq.ErrQueueNotFound) {
		return nil
	}
	if err != nil {
		e.t.Fatal(err)
	}
	var out []notifications.NotificationDeliverPayload
	for _, task := range tasks {
		var p notifications.NotificationDeliverPayload
		if err := json.Unmarshal(task.Payload, &p); err != nil {
			e.t.Fatal(err)
		}
		if p.DestinationID == "internal-alerts" {
			meta, _ := json.Marshal(p.Metadata)
			if _, err := e.d.Queries.CreateAlert(e.ctx, db.CreateAlertParams{
				ID: uuid.NewString(), Type: p.EventType, Severity: p.Severity, Title: p.Title, Message: p.Message,
				Column6: meta, Column7: true,
			}); err != nil {
				e.t.Fatal(err)
			}
			continue
		}
		out = append(out, p)
	}
	if _, err := e.insp.DeleteAllPendingTasks(notifications.QueueNotifications); err != nil {
		e.t.Fatal(err)
	}
	return out
}

func (e *monitorEnv) activeAlerts(alertType string) int {
	e.t.Helper()
	rows, err := e.d.Queries.ListActiveAlertsByType(e.ctx, alertType)
	if err != nil {
		e.t.Fatal(err)
	}
	return len(rows)
}

func eventTypes(ps []notifications.NotificationDeliverPayload) []string {
	out := make([]string, len(ps))
	for i, p := range ps {
		out[i] = p.EventType
	}
	return out
}

func TestSecurityMonitor_EventLifecycle(t *testing.T) {
	e := newMonitorEnv(t)
	key := "brute_force:" + e.host + ":203.0.113.9"
	e.sql(`INSERT INTO host_security_events (id, host_id, type, severity, condition_key, evidence)
		VALUES ('ev1', $1, 'brute_force', 'warning', $2, '{"ip":"203.0.113.9","failures":12}')`, e.host, key)

	got := e.run(0)
	if len(got) != 1 || got[0].EventType != "security_brute_force" {
		t.Fatalf("first run: want one brute-force notification, got %v", eventTypes(got))
	}
	p := got[0]
	if p.ReferenceType != SecurityReferenceType || p.ReferenceID != key {
		t.Errorf("reference = %s/%s", p.ReferenceType, p.ReferenceID)
	}
	if !strings.Contains(p.Title, "web1") || !strings.Contains(p.Message, "12 failed logins from 203.0.113.9") {
		t.Errorf("title %q message %q", p.Title, p.Message)
	}
	if p.Metadata["host_id"] != e.host || p.Metadata["event_id"] != "ev1" || p.Metadata["condition_key"] != key {
		t.Errorf("metadata %v", p.Metadata)
	}
	if n := e.activeAlerts("security_brute_force"); n != 1 {
		t.Fatalf("want one active alert, got %d", n)
	}

	if got := e.run(time.Minute); len(got) != 0 {
		t.Fatalf("an open condition must not notify again: %v", eventTypes(got))
	}
	if n := e.activeAlerts("security_brute_force"); n != 1 {
		t.Fatalf("a repeat run must not add alerts; active = %d", n)
	}

	e.sql(`UPDATE host_security_events SET resolved_at = now() WHERE id = 'ev1'`)
	got = e.run(2 * time.Minute)
	if len(got) != 1 || got[0].EventType != "security_brute_force_resolved" {
		t.Fatalf("resolve run: want one resolved notification, got %v", eventTypes(got))
	}
	if !strings.Contains(got[0].Title, "web1") {
		t.Errorf("resolved title %q lacks the host name", got[0].Title)
	}
	if n := e.activeAlerts("security_brute_force"); n != 0 {
		t.Fatal("alert still active after the event resolved")
	}
}

func TestSecurityMonitor_TwoConditionsOnOneHostStaySeparate(t *testing.T) {
	e := newMonitorEnv(t)
	for _, c := range []struct{ id, ip string }{{"eva", "203.0.113.9"}, {"evb", "198.51.100.4"}} {
		e.sql(`INSERT INTO host_security_events (id, host_id, type, severity, condition_key, evidence)
			VALUES ($1, $2, 'brute_force', 'warning', $3, jsonb_build_object('ip', $4::text, 'failures', 9))`,
			c.id, e.host, "brute_force:"+e.host+":"+c.ip, c.ip)
	}
	if got := e.run(0); len(got) != 2 {
		t.Fatalf("want one notification per address, got %v", eventTypes(got))
	}
	if n := e.activeAlerts("security_brute_force"); n != 2 {
		t.Fatalf("want two alerts, got %d", n)
	}
	e.sql(`UPDATE host_security_events SET resolved_at = now() WHERE id = 'eva'`)
	got := e.run(time.Minute)
	if len(got) != 1 || got[0].EventType != "security_brute_force_resolved" {
		t.Fatalf("only the cleared address resolves; got %v", eventTypes(got))
	}
	if n := e.activeAlerts("security_brute_force"); n != 1 {
		t.Fatalf("the other address's alert must stay open; active = %d", n)
	}
}

func TestSecurityMonitor_EmitFailureRetriesNextRun(t *testing.T) {
	e := newMonitorEnv(t)
	e.sql(`INSERT INTO host_security_events (id, host_id, type, severity, condition_key, evidence)
		VALUES ('ev1', $1, 'tmp_exec', 'critical', 'tmp_exec:x', '{"path":"/tmp/x/run.sh"}')`, e.host)

	// A queue that cannot be reached: every enqueue fails.
	dead := miniredis.RunT(t)
	deadRDB := redis.NewClient(&redis.Options{Addr: dead.Addr(), MaxRetries: -1})
	t.Cleanup(func() { _ = deadRDB.Close() })
	dead.Close()
	good := e.emit
	e.emit = notifications.NewEmitter(asynq.NewClientFromRedisClient(deadRDB), e.rdb, nil)
	if got := e.run(0); len(got) != 0 {
		t.Fatalf("nothing can be queued while the queue is down: %v", eventTypes(got))
	}

	// The check was released and the condition forgotten, so the next tick,
	// even inside the same minute, sends it.
	e.emit = good
	got := e.run(10 * time.Second)
	if len(got) != 1 || got[0].EventType != "security_tmp_exec" || got[0].Severity != "critical" {
		t.Fatalf("want the tmp_exec alert on retry, got %+v", got)
	}
	if !strings.Contains(got[0].Message, "/tmp/x/run.sh") {
		t.Errorf("message %q", got[0].Message)
	}
}

func TestSecurityMonitor_RiskHigh(t *testing.T) {
	e := newMonitorEnv(t)
	e.sql(`UPDATE host_security_state SET risk_score = 55, posture = 'HIGH', risk_high_since = $2 WHERE host_id = $1`, e.host, e.start)
	got := e.run(0)
	if len(got) != 1 || got[0].EventType != "security_risk_high" || got[0].Severity != "error" {
		t.Fatalf("want an error-severity risk alert for score 55, got %+v", got)
	}
	if !strings.Contains(got[0].Title, "score 55") {
		t.Errorf("title %q", got[0].Title)
	}

	// While learning, the score is not trusted.
	e.sql(`UPDATE host_security_state SET phase = $2 WHERE host_id = $1`, e.host, security.PhaseLearning)
	got = e.run(time.Minute)
	if len(got) != 1 || got[0].EventType != "security_risk_high_resolved" {
		t.Fatalf("learning phase clears the alert; got %v", eventTypes(got))
	}
}

func TestSecurityMonitor_ReportStale(t *testing.T) {
	e := newMonitorEnv(t)
	if got := e.run(0); len(got) != 0 {
		t.Fatalf("fresh host raised %v", eventTypes(got))
	}
	got := e.run(time.Hour)
	if len(got) != 1 || got[0].EventType != "security_report_stale" {
		t.Fatalf("want a stale alert an hour without reports, got %v", eventTypes(got))
	}
	e.sql(`UPDATE host_security_state SET last_report_at = $2 WHERE host_id = $1`, e.host, e.start.Add(time.Hour+5*time.Minute))
	got = e.run(time.Hour + 10*time.Minute)
	if len(got) != 1 || got[0].EventType != "security_report_stale_resolved" {
		t.Fatalf("want stale resolved once a report arrives, got %v", eventTypes(got))
	}
}

func TestSecurityMonitor_HostDownSuppressesStale(t *testing.T) {
	e := newMonitorEnv(t)
	meta, _ := json.Marshal(map[string]any{"host_id": e.host})
	if _, err := e.d.Queries.CreateAlert(e.ctx, db.CreateAlertParams{
		ID: uuid.NewString(), Type: "host_down", Severity: "warning", Title: "down", Message: "down", Column6: meta, Column7: true,
	}); err != nil {
		t.Fatal(err)
	}
	if got := e.run(time.Hour); len(got) != 0 {
		t.Fatalf("a down host already has host_down; got %v", eventTypes(got))
	}
}

func TestSecurityMonitor_DisabledTypeSendsNothing(t *testing.T) {
	e := newMonitorEnv(t)
	e.sql(`INSERT INTO host_security_events (id, host_id, type, severity, condition_key, evidence)
		VALUES ('ev1', $1, 'new_listener', 'warning', 'new_listener:x', '{"proto":"tcp","port":4444}')`, e.host)
	if got := e.run(0); len(got) != 0 {
		t.Fatalf("security_new_listener is off by default; got %v", eventTypes(got))
	}
	e.sql(`UPDATE alert_config SET is_enabled = true WHERE alert_type = 'security_new_listener'`)
	got := e.run(time.Minute)
	if len(got) != 1 || !strings.Contains(got[0].Title, "tcp/4444") {
		t.Fatalf("once enabled, want the listener alert; got %+v", got)
	}
}

func TestSecurityMonitor_AlertsDisabledSendsNothing(t *testing.T) {
	e := newMonitorEnv(t)
	e.sql(`UPDATE settings SET alerts_enabled = false`)
	e.sql(`INSERT INTO host_security_events (id, host_id, type, severity, condition_key, evidence)
		VALUES ('ev1', $1, 'tmp_exec', 'critical', 'tmp_exec:x', '{}')`, e.host)
	if got := e.run(0); len(got) != 0 {
		t.Fatalf("alerts are off; got %v", eventTypes(got))
	}
}

// addHost adds another watched host for checks across hosts.
func (e *monitorEnv) addHost(name string) string {
	e.t.Helper()
	id := "sec-" + uuid.NewString()
	e.sql(`INSERT INTO hosts (id, friendly_name, os_type, os_version, updated_at, api_id, api_key, security_enabled)
		VALUES ($1, $2, 'linux', '1', now(), $1, $1, true)`, id, name)
	return id
}

func metaHostIDs(t *testing.T, p notifications.NotificationDeliverPayload) []string {
	t.Helper()
	if _, ok := p.Metadata["host_id"]; ok {
		t.Errorf("%s: an alert about several hosts must not carry host_id: %v", p.EventType, p.Metadata)
	}
	ids := notifications.MetadataHostIDs(p.Metadata)
	slices.Sort(ids)
	return ids
}

func TestSecurityMonitor_FleetAttacker(t *testing.T) {
	e := newMonitorEnv(t)
	db2, db3 := e.addHost("db2"), e.addHost("db3")
	want := []string{e.host, db2, db3}
	slices.Sort(want)
	for _, h := range want {
		e.sql(`INSERT INTO host_security_attack_ips (ip, host_id, first_seen, last_seen, failures) VALUES ('203.0.113.50', $1, $2, $2, 4)`, h, e.start)
	}

	var got []notifications.NotificationDeliverPayload
	for _, p := range e.run(0) {
		if p.EventType == "security_fleet_attacker" {
			got = append(got, p)
		}
	}
	if len(got) != 1 {
		t.Fatalf("want one attacker notification, got %d", len(got))
	}
	p := got[0]
	if p.ReferenceID != "fa:203.0.113.50" || p.Title != "203.0.113.50 is trying to log in to 3 hosts" {
		t.Errorf("reference %q title %q", p.ReferenceID, p.Title)
	}
	if !strings.Contains(p.Message, "12 failed logins from 203.0.113.50 on ") || !strings.Contains(p.Message, "db2") {
		t.Errorf("message %q", p.Message)
	}
	if ids := metaHostIDs(t, p); !slices.Equal(ids, want) {
		t.Errorf("host_ids %v, want %v", ids, want)
	}
	if n := e.activeAlerts("security_fleet_attacker"); n != 1 {
		t.Fatalf("active = %d", n)
	}

	// Two hosts age out of the window: no longer several hosts, so it clears,
	// and the resolved event names the same hosts for host-filtered routes.
	e.sql(`UPDATE host_security_attack_ips SET last_seen = $1 WHERE host_id <> $2`, e.start.Add(-25*time.Hour), e.host)
	var resolved []notifications.NotificationDeliverPayload
	for _, p := range e.run(5 * time.Minute) {
		if p.EventType == "security_fleet_attacker_resolved" {
			resolved = append(resolved, p)
		}
	}
	if len(resolved) != 1 {
		t.Fatalf("want one resolved notification, got %d", len(resolved))
	}
	if ids := metaHostIDs(t, resolved[0]); !slices.Equal(ids, want) {
		t.Errorf("resolved host_ids %v, want %v", ids, want)
	}
	if n := e.activeAlerts("security_fleet_attacker"); n != 0 {
		t.Fatalf("still active: %d", n)
	}
}

func TestSecurityMonitor_Incident(t *testing.T) {
	e := newMonitorEnv(t)
	db2 := e.addHost("db2")
	want := []string{e.host, db2}
	slices.Sort(want)
	e.sql(`INSERT INTO security_incidents (id, kind, indicator, host_ids, event_ids, first_seen, last_seen)
		VALUES ('inc-prog', 'tmp_program', 'abc123', $1, '{e1,e2}', $2, $2),
		       ('inc-ip', 'source_ip', '198.51.100.7', $1, '{e3,e4}', $2, $2)`, want, e.start)

	got := map[string]notifications.NotificationDeliverPayload{}
	for _, p := range e.run(0) {
		if p.EventType == "security_incident" {
			got[p.ReferenceID] = p
		}
	}
	prog, ip := got["inc:inc-prog"], got["inc:inc-ip"]
	if len(got) != 2 {
		t.Fatalf("want two incident notifications, got %v", got)
	}
	if prog.Severity != "critical" || prog.Title != "The same program ran from a temp folder on 2 hosts" || !strings.Contains(prog.Message, "sha256 abc123") {
		t.Errorf("program incident: %s %q %q", prog.Severity, prog.Title, prog.Message)
	}
	if ip.Severity != "warning" || ip.Title != "Repeated failed logins from 198.51.100.7 on 2 hosts" {
		t.Errorf("address incident: %s %q", ip.Severity, ip.Title)
	}
	for _, p := range got {
		if ids := metaHostIDs(t, p); !slices.Equal(ids, want) {
			t.Errorf("%s host_ids %v, want %v", p.ReferenceID, ids, want)
		}
	}
	if got := e.run(time.Minute); len(got) != 0 {
		t.Fatalf("an open incident must not notify again: %v", eventTypes(got))
	}

	e.sql(`UPDATE security_incidents SET status = 'resolved', resolved_at = now() WHERE id = 'inc-prog'`)
	res := e.run(2 * time.Minute)
	if len(res) != 1 || res[0].EventType != "security_incident_resolved" || res[0].ReferenceID != "inc:inc-prog" {
		t.Fatalf("resolve run: %v", eventTypes(res))
	}
	if n := e.activeAlerts("security_incident"); n != 1 {
		t.Fatalf("the other incident stays open; active = %d", n)
	}
}

func TestSecurityMonitor_IncidentReachesRoutesFilteredByHost(t *testing.T) {
	e := newMonitorEnv(t)
	db2, other := e.addHost("db2"), e.addHost("mail")
	hosts := []string{e.host, db2}
	slices.Sort(hosts)
	for _, r := range []struct{ id, host string }{{"only-db2", db2}, {"only-mail", other}} {
		e.sql(`INSERT INTO notification_destinations (id, channel_type, display_name, config_encrypted, enabled)
			VALUES ($1, 'webhook', $1, '{}', true)`, r.id)
		e.sql(`INSERT INTO notification_routes (id, destination_id, event_types, min_severity, enabled, host_ids)
			VALUES ($1, $1, '["*"]', 'informational', true, jsonb_build_array($2::text))`, r.id, r.host)
	}
	e.sql(`INSERT INTO security_incidents (id, kind, indicator, host_ids, event_ids, first_seen, last_seen)
		VALUES ('inc-1', 'listener', 'tcp:4444 nc', $1, '{e1,e2}', $2, $2)`, hosts, e.start)

	sent := map[string]int{}
	for _, p := range e.run(0) {
		if p.EventType == "security_incident" {
			sent[p.DestinationID]++
		}
	}
	if sent["only-db2"] != 1 || sent["only-mail"] != 0 || sent["test-dest"] != 1 {
		t.Fatalf("deliveries by destination: %v", sent)
	}

	e.sql(`UPDATE security_incidents SET status = 'resolved', resolved_at = now() WHERE id = 'inc-1'`)
	sent = map[string]int{}
	for _, p := range e.run(time.Minute) {
		if p.EventType == "security_incident_resolved" {
			sent[p.DestinationID]++
		}
	}
	if sent["only-db2"] != 1 || sent["only-mail"] != 0 {
		t.Fatalf("resolved deliveries by destination: %v", sent)
	}
}

// fakeTriager holds every alert offered to it; its Sweep sends them all when
// release is set, the way the real one sends alerts that waited too long.
type fakeTriager struct {
	held    map[string]HeldAlert
	release bool
	refuse  bool
}

func (f *fakeTriager) Hold(_ context.Context, _ *database.DB, _ string, h HeldAlert) bool {
	if f.refuse {
		return false
	}
	f.held[h.AlertType+"|"+h.Event.ReferenceID] = h
	return true
}

func (f *fakeTriager) Cancel(_ context.Context, _ string, alertType string, refs []string) {
	for _, r := range refs {
		delete(f.held, alertType+"|"+r)
	}
}

func (f *fakeTriager) Sweep(ctx context.Context, d *database.DB, tenantHost string, emit *notifications.Emitter, _ *slog.Logger) {
	if !f.release {
		return
	}
	for k, h := range f.held {
		delete(f.held, k)
		SendHeldAlert(ctx, d, tenantHost, emit, h)
	}
}

func TestSecurityMonitor_TriageHoldsThenSendsOnce(t *testing.T) {
	e := newMonitorEnv(t)
	tr := &fakeTriager{held: map[string]HeldAlert{}}
	e.tr = tr
	key := "brute_force:" + e.host + ":203.0.113.9"
	e.sql(`INSERT INTO host_security_events (id, host_id, type, severity, condition_key, evidence)
		VALUES ('ev1', $1, 'brute_force', 'warning', $2, '{"ip":"203.0.113.9","failures":12}')`, e.host, key)

	if got := e.run(0); len(got) != 0 {
		t.Fatalf("a held alert must not be sent yet: %v", eventTypes(got))
	}
	h, ok := tr.held["security_brute_force|"+key]
	if !ok || h.HostID != e.host || h.EventID != "ev1" || h.Event.Metadata["event_id"] != "ev1" {
		t.Fatalf("held alert = %+v", tr.held)
	}
	if got := e.run(time.Minute); len(got) != 0 {
		t.Fatalf("a held condition must not be raised again while it waits: %v", eventTypes(got))
	}
	tr.release = true
	got := e.run(2 * time.Minute)
	if len(got) != 1 || got[0].EventType != "security_brute_force" || got[0].ReferenceID != key {
		t.Fatalf("the sweep must send the held alert once, got %v", eventTypes(got))
	}
	if n := e.activeAlerts("security_brute_force"); n != 1 {
		t.Fatalf("want one active alert, got %d", n)
	}
	if got := e.run(3 * time.Minute); len(got) != 0 {
		t.Fatalf("nothing more to send: %v", eventTypes(got))
	}
}

func TestSecurityMonitor_TriageCancelledWhenConditionClears(t *testing.T) {
	e := newMonitorEnv(t)
	tr := &fakeTriager{held: map[string]HeldAlert{}}
	e.tr = tr
	key := "brute_force:" + e.host + ":203.0.113.9"
	e.sql(`INSERT INTO host_security_events (id, host_id, type, severity, condition_key, evidence)
		VALUES ('ev1', $1, 'brute_force', 'warning', $2, '{"ip":"203.0.113.9","failures":12}')`, e.host, key)
	e.run(0)
	if len(tr.held) != 1 {
		t.Fatalf("want one held alert, got %d", len(tr.held))
	}
	e.sql(`UPDATE host_security_events SET resolved_at = now() WHERE id = 'ev1'`)
	if got := e.run(time.Minute); len(got) != 0 {
		t.Fatalf("a cleared condition with no alert sends nothing: %v", eventTypes(got))
	}
	if len(tr.held) != 0 {
		t.Fatal("the held alert must be dropped once its condition clears")
	}
}

func TestSecurityMonitor_TriageRefusedSendsAtOnce(t *testing.T) {
	e := newMonitorEnv(t)
	e.tr = &fakeTriager{held: map[string]HeldAlert{}, refuse: true}
	e.sql(`INSERT INTO host_security_events (id, host_id, type, severity, condition_key, evidence)
		VALUES ('ev1', $1, 'brute_force', 'warning', $2, '{"ip":"203.0.113.9","failures":12}')`, e.host, "brute_force:"+e.host+":203.0.113.9")
	if got := e.run(0); len(got) != 1 {
		t.Fatalf("an alert the triager does not hold goes out at once, got %v", eventTypes(got))
	}
}

func TestSendHeldAlert_SkipsWhenTypeDisabled(t *testing.T) {
	e := newMonitorEnv(t)
	e.sql(`UPDATE alert_config SET is_enabled = false WHERE alert_type = 'security_brute_force'`)
	h := HeldAlert{AlertType: "security_brute_force", HostID: e.host, Event: notifications.Event{
		Type: "security_brute_force", Severity: "warning", Title: "t", Message: "m",
		ReferenceType: SecurityReferenceType, ReferenceID: "brute_force:x",
	}}
	if SendHeldAlert(e.ctx, e.d, "", e.emit, h) {
		t.Fatal("a held alert whose type was turned off must not be sent")
	}
}

func TestEventAlertSeverity(t *testing.T) {
	for in, want := range map[string]string{
		"critical": "critical", "error": "error", "warning": "warning",
		"info": "informational", "informational": "informational", "": "", "bogus": "",
	} {
		if got := eventAlertSeverity(in); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
}

func TestSuspiciousProcessText(t *testing.T) {
	cases := []struct {
		name, evidence, want string
	}{
		{"started by a parent chain", `{"pattern":"web_shell","comm":"sh","exe":"/usr/bin/dash","chain":["sh","php-fpm8.2","nginx"]}`,
			"/usr/bin/dash was started by php-fpm8.2 <- nginx on web1 (Web server started a shell)."},
		{"no parents", `{"pattern":"miner_name","comm":"xmrig","chain":["xmrig"],"sha256":"abc"}`,
			"xmrig is running on web1 (Known crypto-miner). sha256 abc."},
		{"shell surge", `{"pattern":"shell_surge","count":12,"baseline":1.5}`,
			"12 shells are running on web1; it usually runs about 1.5 (Unusual number of shells)."},
		{"unknown pattern", `{"pattern":"new_thing","comm":"x"}`,
			"x is running on web1 (Suspicious program)."},
	}
	for _, c := range cases {
		title, msg := suspiciousProcessText("web1", parseEvidence([]byte(c.evidence)))
		if title != "Suspicious program on web1" || msg != c.want {
			t.Errorf("%s: %q / %q", c.name, title, msg)
		}
	}
}

func TestResolvedMeta(t *testing.T) {
	a := activeSecurityAlert{hostID: "h1", hostName: "web1", severity: "critical"}
	m := a.resolvedMeta("ref1", "security_suspicious_process")
	if m["resolves"] != "security_suspicious_process" || m["alert_severity"] != "critical" ||
		m["host_id"] != "h1" || m["condition_key"] != "ref1" || m["host_name"] != "web1" {
		t.Fatalf("meta %v", m)
	}
	fleet := activeSecurityAlert{hostIDs: []string{"a", "b"}, hostName: "a, b"}.resolvedMeta("ref2", "security_incident")
	if _, ok := fleet["alert_severity"]; ok || fleet["resolves"] != "security_incident" || len(fleet["host_ids"].([]string)) != 2 {
		t.Fatalf("an unknown severity must be left out: %v", fleet)
	}
}

func TestSuspiciousProcessCheckRegistered(t *testing.T) {
	if !slices.Contains(SecurityAlertTypes(), "security_suspicious_process") {
		t.Fatal("security_suspicious_process is not a security alert type")
	}
	for _, chk := range securityChecks {
		if chk.alertType == "security_suspicious_process" &&
			(chk.resolvedType != "security_suspicious_process_resolved" || chk.eventType != "suspicious_process" || chk.defaultSeverity != "critical") {
			t.Fatalf("check %+v", chk)
		}
	}
}

func TestSecurityMonitor_SuspiciousProcessSeverityAndResolve(t *testing.T) {
	e := newMonitorEnv(t)
	web := "proc:" + e.host + ":web_shell:sh>php-fpm"
	cron := "proc:" + e.host + ":cron_downloader:curl>sh>cron"
	e.sql(`INSERT INTO host_security_events (id, host_id, type, severity, condition_key, evidence) VALUES
		('evw', $1, 'suspicious_process', 'critical', $2, '{"pattern":"web_shell","comm":"sh","chain":["sh","php-fpm","nginx"]}'),
		('evc', $1, 'suspicious_process', 'warning', $3, '{"pattern":"cron_downloader","comm":"curl","chain":["curl","sh","cron"]}')`,
		e.host, web, cron)

	got := e.run(0)
	if len(got) != 2 {
		t.Fatalf("want two notifications, got %v", eventTypes(got))
	}
	sev := map[string]string{}
	for _, p := range got {
		if p.EventType != "security_suspicious_process" || p.Title != "Suspicious program on web1" {
			t.Fatalf("payload %s %q", p.EventType, p.Title)
		}
		sev[p.ReferenceID] = p.Severity
	}
	if sev[web] != "critical" || sev[cron] != "warning" {
		t.Fatalf("each alert takes its event's severity: %v", sev)
	}

	e.sql(`UPDATE host_security_events SET resolved_at = now() WHERE id = 'evc'`)
	got = e.run(time.Minute)
	if len(got) != 1 || got[0].EventType != "security_suspicious_process_resolved" || got[0].ReferenceID != cron {
		t.Fatalf("resolve run: %v", eventTypes(got))
	}
	m := got[0].Metadata
	if m["resolves"] != "security_suspicious_process" || m["alert_severity"] != "warning" || m["host_id"] != e.host {
		t.Fatalf("resolution metadata %v", m)
	}
	if n := e.activeAlerts("security_suspicious_process"); n != 1 {
		t.Fatalf("active alerts %d, want the web shell only", n)
	}
}

func TestGapChecksRegistered(t *testing.T) {
	want := map[string]string{
		"config_world_writable": "warning",
		"attacker_contact":      "critical",
		"new_outbound":          "warning",
		"ssh_key_change":        "warning",
		"unit_change":           "warning",
		"new_kernel_module":     "warning",
		"kernel_taint":          "warning",
		"setuid_change":         "critical",
		"listener_missing":      "warning",
		"mac_denial":            "warning",
		"config_perm_change":    "warning",
		"sensitive_file_change": "warning",
		"process_surge":         "warning",
		"connection_surge":      "warning",
		"audit_anomaly":         "warning",
	}
	types := SecurityAlertTypes()
	for ev, sev := range want {
		found := false
		for _, chk := range securityChecks {
			if chk.eventType != ev {
				continue
			}
			found = true
			if chk.alertType != "security_"+ev || chk.resolvedType != "security_"+ev+"_resolved" || chk.defaultSeverity != sev || chk.label == "" || chk.resolvedReason == "" {
				t.Errorf("check %+v", chk)
			}
		}
		if !found || !slices.Contains(types, "security_"+ev) {
			t.Errorf("%s is not registered", ev)
		}
	}
}

func TestConnectionProgram(t *testing.T) {
	for in, want := range map[string]string{
		`{"comm":"bash","exe":"/usr/bin/bash"}`: "/usr/bin/bash",
		`{"comm":"bash"}`:                       "bash",
		`{}`:                                    "A program",
	} {
		if got := connectionProgram(parseEvidence([]byte(in))); got != want {
			t.Errorf("%s: %q, want %q", in, got, want)
		}
	}
}

func TestSecurityMonitor_GapAlerts(t *testing.T) {
	e := newMonitorEnv(t)
	ww := "ww:" + e.host + ":/etc/ssh/sshd_config"
	atk := "atk:" + e.host + ":203.0.113.66"
	out := "out:" + e.host + ":nc:4444"
	e.sql(`INSERT INTO host_security_events (id, host_id, type, severity, condition_key, evidence) VALUES
		('evww', $1, 'config_world_writable', 'warning', $2, '{"path":"/etc/ssh/sshd_config","mode":"0646","owner":"root"}'),
		('evatk', $1, 'attacker_contact', 'critical', $3, '{"ip":"203.0.113.66","port":4444,"proto":"tcp","comm":"bash","exe":"/usr/bin/bash","count":1}'),
		('evout', $1, 'new_outbound', 'warning', $4, '{"key":"nc:4444","ip":"93.184.216.34","port":4444,"proto":"tcp","comm":"nc","count":1}')`,
		e.host, ww, atk, out)

	got := e.run(0)
	byType := map[string]string{}
	for _, p := range got {
		byType[p.EventType] = p.Title + " | " + p.Message + " | " + p.Severity
	}
	if len(got) != 2 {
		t.Fatalf("new_outbound is off by default; got %v", eventTypes(got))
	}
	if g := byType["security_config_world_writable"]; g != "Config file anyone can change on web1 | /etc/ssh/sshd_config on web1 has mode 0646, so any user or program on the host can change it. Remove write access for others (chmod o-w). | warning" {
		t.Fatalf("world-writable alert %q", g)
	}
	if g := byType["security_attacker_contact"]; g != "web1 connected to an attacking address | /usr/bin/bash on web1 has a connection open to 203.0.113.66 port 4444. That address has tried to log in to your hosts and failed, so this host may be under its control. | critical" {
		t.Fatalf("attacker contact alert %q", g)
	}

	e.sql(`UPDATE alert_config SET is_enabled = true WHERE alert_type = 'security_new_outbound'`)
	got = e.run(time.Minute)
	if len(got) != 1 || got[0].EventType != "security_new_outbound" || got[0].Title != "New outbound connection from web1" ||
		got[0].Message != "nc on web1 connected to 93.184.216.34 port 4444, a port it has not used before." {
		t.Fatalf("new outbound alert %+v", got)
	}

	e.sql(`UPDATE host_security_events SET resolved_at = now() WHERE id IN ('evww', 'evatk')`)
	got = e.run(2 * time.Minute)
	resolved := map[string]string{}
	for _, p := range got {
		resolved[p.EventType] = p.ReferenceID
	}
	if len(got) != 2 || resolved["security_config_world_writable_resolved"] != ww || resolved["security_attacker_contact_resolved"] != atk {
		t.Fatalf("resolve run: %v", eventTypes(got))
	}
}

// checkText runs the text function of the check for eventType.
func checkText(t *testing.T, eventType, evidence string) (string, string) {
	t.Helper()
	data := securityData{events: []db.ListOpenHostSecurityEventsForAlertsRow{{
		ID: "e1", HostID: "h1", Type: eventType, Severity: "warning", ConditionKey: "k1",
		Evidence: []byte(evidence), Count: 1, FriendlyName: "web1",
	}}}
	for _, chk := range securityChecks {
		if chk.eventType != eventType {
			continue
		}
		got := chk.conditions(data, nil)
		if len(got) != 1 {
			t.Fatalf("%s: %d conditions", eventType, len(got))
		}
		return got[0].title, got[0].message
	}
	t.Fatalf("%s is not registered", eventType)
	return "", ""
}

func TestSecurityPersistenceAlertTexts(t *testing.T) {
	cases := []struct {
		name, typ, evidence, title, msg string
	}{
		{"ssh one key", "ssh_key_change",
			`{"path":"/root/.ssh/authorized_keys","user":"user_0000000a","keys":[{"type":"ssh-ed25519","fp":"SHA256:abc"}],"accept":["k1"]}`,
			"New SSH key on web1", "1 new login entry for user_0000000a in /root/.ssh/authorized_keys on web1: ssh-ed25519 SHA256:abc."},
		{"ssh unreadable", "ssh_key_change",
			`{"path":"/root/.ssh/authorized_keys","user":"u","accept":["a","b"]}`,
			"New SSH key on web1", "2 new login entries for u in /root/.ssh/authorized_keys on web1: unreadable lines or principals."},
		{"ssh ca", "ssh_key_change", `{"scope":"ca","keys":[{"type":"ssh-rsa","fp":"SHA256:ca"}]}`,
			"New SSH key on web1", "A new trusted SSH certificate authority (ssh-rsa SHA256:ca) was added on web1; any certificate it signs can log in."},
		{"ssh symlink", "ssh_key_change", `{"path":"/home/a/.ssh/authorized_keys","link_target":"/tmp/k"}`,
			"New SSH key on web1", "/home/a/.ssh/authorized_keys on web1 is a symlink to /tmp/k; sshd will read whatever it points to."},
		{"ssh big", "ssh_key_change", `{"path":"/root/.ssh/authorized_keys","big":true}`,
			"New SSH key on web1", "/root/.ssh/authorized_keys on web1 is too large to check."},
		{"unit", "unit_change", `{"path":"/etc/systemd/system/x.service","sha256":"abc"}`,
			"systemd unit changed on web1", "/etc/systemd/system/x.service changed on web1 outside a package update."},
		{"unit link", "unit_change", `{"path":"/etc/systemd/system/multi-user.target.wants/x.service","link":"/etc/systemd/system/x.service"}`,
			"systemd unit changed on web1", "/etc/systemd/system/multi-user.target.wants/x.service on web1 now points to /etc/systemd/system/x.service (enabled or masked outside a package update)."},
		{"module", "new_kernel_module", `{"module":"rk","taint":"OE"}`,
			"New kernel module on web1", "rk (OE: out-of-tree/unsigned) was loaded on web1; this host has not loaded it before."},
		{"taint", "kernel_taint", `{"flags":"O"}`,
			"Kernel taint with no visible module on web1", "The kernel on web1 is tainted (O) but no loaded module accounts for it; a module may be hiding itself."},
		{"setuid new", "setuid_change", `{"path":"/tmp/.x","new":true,"mode":"4755","caps":"cap_setuid=ep"}`,
			"Privileged program changed on web1", "/tmp/.x on web1 is a new program that runs with elevated rights (mode 4755, capabilities cap_setuid=ep)."},
		{"setuid changed", "setuid_change", `{"path":"/usr/bin/passwd","new":false}`,
			"Privileged program changed on web1", "/usr/bin/passwd on web1 changed outside a package update and runs with elevated rights."},
		{"listener missing", "listener_missing", `{"key":"tcp:443","proto":"tcp","port":443,"proc":"nginx","misses":3}`,
			"Expected port tcp/443 not listening on web1", "tcp port 443 on web1 has not been listening for 3 reports in a row (last opened by nginx). The service may have stopped or been replaced."},
		{"listener missing no proc", "listener_missing", `{"key":"udp:53","proto":"udp","port":53,"misses":4}`,
			"Expected port udp/53 not listening on web1", "udp port 53 on web1 has not been listening for 4 reports in a row (last opened by the program that used it). The service may have stopped or been replaced."},
		{"mac denial", "mac_denial", `{"lsm":"apparmor","mode":"complain","profile":"/usr/sbin/nginx","op":"open","denied":"r","comm":"nginx","target":"/etc/shadow","count":2}`,
			"AppArmor denial on web1", "AppArmor on web1 denied open (r) by nginx under profile /usr/sbin/nginx, 2 time(s) in one report. Target: /etc/shadow. The module is in complain mode, so the action was logged but not blocked."},
		{"selinux denial", "mac_denial", `{"lsm":"selinux","mode":"enforcing","profile":"httpd_t","op":"avc","denied":"write","comm":"httpd","count":1}`,
			"SELinux denial on web1", "SELinux on web1 denied avc (write) by httpd under profile httpd_t, 1 time(s) in one report."},
		{"perm world writable", "config_perm_change", `{"path":"/etc/sudoers","mode":"0666","mode_before":"0440","owner":"root:root","owner_before":"root:root","world_writable":true}`,
			"File permissions changed on web1", "/etc/sudoers on web1 became writable by everyone (mode 0666, was 0440). Remove write access for others (chmod o-w)."},
		{"perm owner", "config_perm_change", `{"path":"/etc/ssh/sshd_config","mode":"0644","mode_before":"0600","owner":"bob:root","owner_before":"root:root","world_writable":false}`,
			"File permissions changed on web1", "/etc/ssh/sshd_config on web1 changed mode or owner without a content change: mode 0600 to 0644, owner root:root to bob:root."},
		{"sensitive write", "sensitive_file_change", `{"path":"/etc/shadow","exe":"/usr/bin/vim","op":"write","count":1}`,
			"Sensitive file changed on web1", "/etc/shadow on web1 was written to by /usr/bin/vim (1 time(s) in one report)."},
		{"sensitive many", "sensitive_file_change", `{"path":"/etc/pam.d/sshd","exe":"/usr/bin/cp","op":"write","count":4,"files":3,"paths":["/etc/pam.d/sshd","/etc/pam.d/su","/etc/sudoers"]}`,
			"Sensitive file changed on web1", "/etc/pam.d/sshd on web1 was written to by /usr/bin/cp (4 time(s) in one report), along with 2 other watched file(s)."},
		{"sensitive attr", "sensitive_file_change", `{"path":"/etc/passwd","op":"attr","count":2}`,
			"Sensitive file changed on web1", "/etc/passwd on web1 had its permissions or owner changed by an unknown program (2 time(s) in one report)."},
	}
	for _, c := range cases {
		title, msg := checkText(t, c.typ, c.evidence)
		if title != c.title || msg != c.msg {
			t.Errorf("%s: %q / %q", c.name, title, msg)
		}
	}
}

func TestSecurityIncidentKindsSSHKeyAndSetuid(t *testing.T) {
	title, msg := incidentText(store.IncidentSSHKey, "SHA256:abc", "web1, web2", 2)
	if title != "The same new SSH key on 2 hosts" || !strings.Contains(msg, "(SHA256:abc) was added on web1, web2") {
		t.Fatalf("ssh: %q / %q", title, msg)
	}
	title, msg = incidentText(store.IncidentSetuid, "/tmp/.x@abc", "web1, web2, web3", 3)
	if title != "The same privileged program on 3 hosts" || msg != "/tmp/.x changed to the same content (sha256 abc) on web1, web2, web3 and runs with elevated rights." {
		t.Fatalf("setuid: %q / %q", title, msg)
	}
}

func TestPersistenceNoteNeverAlerts(t *testing.T) {
	if slices.Contains(SecurityAlertTypes(), "security_persistence_note") {
		t.Fatal("persistence_note must not be an alert type")
	}
	data := securityData{now: time.Now(), events: []db.ListOpenHostSecurityEventsForAlertsRow{{
		ID: "e1", HostID: "h1", Type: "persistence_note", Severity: "info", ConditionKey: "note:h1:kernel_modules:veth",
		Evidence: []byte(`{"check":"kernel_modules","reason":"module_loaded","module":"veth"}`), Count: 1,
	}}}
	for _, chk := range securityChecks {
		if chk.eventType == "persistence_note" {
			t.Fatal("persistence_note has a check")
		}
		if got := chk.conditions(data, nil); len(got) != 0 {
			t.Fatalf("%s raised %+v from a note", chk.alertType, got)
		}
	}
}

func TestSecurityIncidentKindPermChange(t *testing.T) {
	title, msg := incidentText(store.IncidentPermChange, "/etc/shadow@0666:0123abcd", "web1, web2", 2)
	if title != "/etc/shadow got the same permissions on 2 hosts" ||
		msg != "/etc/shadow changed mode (now 0666) or owner the same way on web1, web2, with its content unchanged. Fine if you rolled it out yourself." {
		t.Fatalf("perm: %q / %q", title, msg)
	}
}

// Staleness uses the host's effective interval: three missed checks.
func TestIsSecurityStaleUsesEffectiveInterval(t *testing.T) {
	now := time.Now()
	h := db.ListHostSecurityMonitorRowsRow{LastReportAt: pgtype.Timestamp{Time: now.Add(-20 * time.Minute), Valid: true}}
	for _, c := range []struct {
		interval int32
		want     bool
	}{{300, true}, {600, false}, {0, true}} { // 0: the 5 minute default
		h.EffectiveIntervalS = c.interval
		if got := isSecurityStale(h, now); got != c.want {
			t.Errorf("interval %d: stale %v, want %v", c.interval, got, c.want)
		}
	}
}

func TestRiskSeverityFollowsTuning(t *testing.T) {
	tn := security.Tuning{Alpha: 0.02, Sigmas: 3, Bands: security.Bands{Elevated: 30, High: 60, Critical: 90}, RiskFire: 30, RiskClear: 20}
	cases := map[int]string{20: "", 55: "warning", 70: "error", 95: "critical"}
	for risk, want := range cases {
		if got := riskSeverityWith(tn, risk); got != want {
			t.Errorf("riskSeverityWith(%d) = %q, want %q", risk, got, want)
		}
	}
}

func TestAnomalyAlertText(t *testing.T) {
	cases := []struct {
		text      func(string, evidence) (string, string)
		ev        evidence
		title, ms string
	}{
		{auditAnomalyText, evidence{"metric": "file_access_total", "count": 40.0, "baseline": 2.4}, "Unusual audit activity on web1",
			"Sensitive files were accessed 40 times on web1 in one report; usually about 2."},
		{auditAnomalyText, evidence{"metric": "privesc_su_total", "count": 30.0, "baseline": 3.0}, "Unusual audit activity on web1",
			"sudo, su or pkexec ran 30 times on web1 in one report; usually about 3."},
		{auditAnomalyText, evidence{"metric": "mac_denials_total", "count": 12.0, "baseline": 0.6}, "Unusual audit activity on web1",
			"SELinux or AppArmor blocked 12 actions on web1 in one report; usually about 1."},
	}
	for _, c := range cases {
		title, msg := c.text("web1", c.ev)
		if title != c.title || msg != c.ms {
			t.Errorf("got %q / %q", title, msg)
		}
	}
}

func TestSecurityMonitor_SurgeAndAuditAnomaly(t *testing.T) {
	e := newMonitorEnv(t)
	proc := "anom:" + e.host + ":process_surge"
	audit := "anom:" + e.host + ":audit_anomaly:mac_denials_total"
	e.sql(`INSERT INTO host_security_events (id, host_id, type, severity, condition_key, evidence) VALUES
		('evp', $1, 'process_surge', 'warning', $2, '{"count":420,"baseline":180.4}'),
		('eva', $1, 'audit_anomaly', 'warning', $3, '{"metric":"mac_denials_total","count":25,"baseline":1.2}')`,
		e.host, proc, audit)
	got := e.run(0)
	if len(got) != 2 {
		t.Fatalf("want two notifications, got %v", eventTypes(got))
	}
	for _, p := range got {
		switch p.EventType {
		case "security_process_surge":
			if p.Title != "Unusual number of processes on web1" || p.Message != "420 processes are running on web1; it usually runs about 180." {
				t.Errorf("process surge %q / %q", p.Title, p.Message)
			}
		case "security_audit_anomaly":
			if p.ReferenceID != audit || !strings.Contains(p.Message, "SELinux or AppArmor blocked 25 actions") {
				t.Errorf("audit anomaly %q / %q", p.ReferenceID, p.Message)
			}
		default:
			t.Errorf("unexpected %s", p.EventType)
		}
	}
	e.sql(`UPDATE host_security_events SET resolved_at = now() WHERE id = 'evp'`)
	got = e.run(time.Minute)
	if len(got) != 1 || got[0].EventType != "security_process_surge_resolved" {
		t.Fatalf("resolve run: %v", eventTypes(got))
	}
}

func TestSecurityMonitor_RiskHighUsesTunedBands(t *testing.T) {
	e := newMonitorEnv(t)
	e.sql(`UPDATE settings SET security_band_elevated = 30, security_band_high = 60, security_band_critical = 90`)
	e.sql(`UPDATE host_security_state SET risk_score = 55, posture = 'ELEVATED', risk_high_since = $2 WHERE host_id = $1`, e.host, e.start)
	got := e.run(0)
	if len(got) != 1 || got[0].EventType != "security_risk_high" || got[0].Severity != "warning" {
		t.Fatalf("want a warning risk alert for 55 under raised bands, got %+v", got)
	}
	if !strings.Contains(got[0].Message, "(ELEVATED)") {
		t.Errorf("message %q", got[0].Message)
	}
}

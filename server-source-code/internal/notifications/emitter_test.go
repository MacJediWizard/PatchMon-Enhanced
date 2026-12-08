package notifications

import (
	"context"
	"encoding/json"
	"slices"
	"testing"

	"github.com/alicebob/miniredis/v2"
	"github.com/google/uuid"
	"github.com/hibiken/asynq"
	"github.com/redis/go-redis/v9"

	"github.com/PatchMon/PatchMon/server-source-code/internal/database"
	"github.com/PatchMon/PatchMon/server-source-code/internal/db"
	"github.com/PatchMon/PatchMon/server-source-code/internal/pgtest"
)

// registerTestResolution registers a unique firing/resolved pair for one test.
func registerTestResolution(t *testing.T) (firing, resolved string) {
	t.Helper()
	firing = "e3test_" + uuid.NewString()[:8]
	resolved = firing + "_resolved"
	RegisterCancelPair(resolved, firing)
	t.Cleanup(func() {
		cancelPairsMu.Lock()
		delete(cancelPairs, resolved)
		cancelPairsMu.Unlock()
	})
	return firing, resolved
}

func TestResolutionOf(t *testing.T) {
	for resolved, firing := range map[string]string{
		"host_recovered":                 "host_down",
		"host_security_updates_resolved": "host_security_updates_exceeded",
		"host_pending_updates_resolved":  "host_pending_updates_exceeded",
	} {
		if got, ok := ResolutionOf(resolved); !ok || got != firing {
			t.Errorf("ResolutionOf(%q) = %q, %v; want %q", resolved, got, ok, firing)
		}
	}
	for _, typ := range []string{"container_started", "host_down", "unknown_event", ""} {
		if got, ok := ResolutionOf(typ); ok {
			t.Errorf("ResolutionOf(%q) = %q, true; want not a resolution", typ, got)
		}
	}
	// container_started still cancels a delayed container_stopped.
	if got, ok := cancelTarget("container_started"); !ok || got != "container_stopped" {
		t.Errorf("container_started cancel pair lost: %q, %v", got, ok)
	}

	firing, resolved := registerTestResolution(t)
	if got, ok := ResolutionOf(resolved); !ok || got != firing {
		t.Errorf("registered pair: ResolutionOf(%q) = %q, %v", resolved, got, ok)
	}
}

func TestEventSeverityRank(t *testing.T) {
	cases := []struct {
		name string
		ev   Event
		want int
	}{
		{"plain event", Event{Type: "host_down", Severity: "warning"}, 2},
		{"alert_severity ignored on a firing event", Event{Type: "host_down", Severity: "informational", Metadata: map[string]interface{}{"alert_severity": "critical"}}, 1},
		{"resolution raised to its alert's severity", Event{Type: "host_recovered", Severity: "informational", Metadata: map[string]interface{}{"alert_severity": "warning"}}, 2},
		{"resolution never lowered", Event{Type: "host_recovered", Severity: "critical", Metadata: map[string]interface{}{"alert_severity": "informational"}}, 4},
		{"resolution without alert_severity", Event{Type: "host_recovered", Severity: "informational"}, 1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := eventSeverityRank(tc.ev); got != tc.want {
				t.Fatalf("eventSeverityRank = %d, want %d", got, tc.want)
			}
		})
	}
}

func TestMatchRulesIgnoresIncludeResolved(t *testing.T) {
	for _, rules := range []string{`{"include_resolved":false}`, `{"include_resolved":true}`, `{"include_resolved":"no"}`} {
		if !matchRulesOK([]byte(rules), map[string]interface{}{}, "security_brute_force_resolved") {
			t.Errorf("matchRulesOK(%s) filtered the event", rules)
		}
	}
}

type fakeRouteLister struct {
	eventCalls []string
	resCalls   []db.ListNotificationRoutesForResolutionParams
}

func (f *fakeRouteLister) ListNotificationRoutesForEvent(_ context.Context, eventType string) ([]db.ListNotificationRoutesForEventRow, error) {
	f.eventCalls = append(f.eventCalls, eventType)
	return []db.ListNotificationRoutesForEventRow{{ID: "event-route"}}, nil
}

func (f *fakeRouteLister) ListNotificationRoutesForResolution(_ context.Context, arg db.ListNotificationRoutesForResolutionParams) ([]db.ListNotificationRoutesForResolutionRow, error) {
	f.resCalls = append(f.resCalls, arg)
	return []db.ListNotificationRoutesForResolutionRow{{ID: "res-route", ChannelType: "apple_push", MinSeverity: "warning"}}, nil
}

func TestListRoutesPicksQuery(t *testing.T) {
	ctx := context.Background()
	f := &fakeRouteLister{}
	rows, err := listRoutes(ctx, f, "host_down", nil)
	if err != nil || len(rows) != 1 || rows[0].ID != "event-route" || !slices.Equal(f.eventCalls, []string{"host_down"}) {
		t.Fatalf("firing event: rows %+v err %v calls %v", rows, err, f.eventCalls)
	}
	rows, err = listRoutes(ctx, f, "host_recovered", nil)
	if err != nil || len(rows) != 1 {
		t.Fatalf("resolution: rows %+v err %v", rows, err)
	}
	if rows[0].ID != "res-route" || rows[0].ChannelType != "apple_push" || rows[0].MinSeverity != "warning" {
		t.Fatalf("resolution row not carried over: %+v", rows[0])
	}
	want := db.ListNotificationRoutesForResolutionParams{ResolvedType: "host_recovered", FiringType: "host_down"}
	if len(f.resCalls) != 1 || f.resCalls[0] != want {
		t.Fatalf("resolution query args %+v, want %+v", f.resCalls, want)
	}
	// container_started is a state change, routed as an ordinary event.
	if _, err := listRoutes(ctx, f, "container_started", nil); err != nil || f.eventCalls[len(f.eventCalls)-1] != "container_started" {
		t.Fatalf("container_started not routed as an event: %v %v", err, f.eventCalls)
	}
	// A standalone host_recovered clears nothing: it reaches only routes listing host_recovered.
	before := len(f.resCalls)
	rows, err = listRoutes(ctx, f, "host_recovered", map[string]interface{}{MetaStandalone: true})
	if err != nil || len(rows) != 1 || rows[0].ID != "event-route" || len(f.resCalls) != before ||
		f.eventCalls[len(f.eventCalls)-1] != "host_recovered" {
		t.Fatalf("standalone host_recovered routed as a resolution: rows %+v err %v", rows, err)
	}
}

func TestResolutionOfEventStandalone(t *testing.T) {
	if firing, ok := ResolutionOfEvent("host_recovered", map[string]interface{}{"resolves": "host_down"}); !ok || firing != "host_down" {
		t.Fatalf("clearing host_recovered: %q %v", firing, ok)
	}
	if _, ok := ResolutionOfEvent("host_recovered", map[string]interface{}{MetaStandalone: true}); ok {
		t.Fatal("standalone host_recovered treated as a resolution")
	}
	if _, ok := ResolutionOfEvent("host_recovered", nil); !ok {
		t.Fatal("nil metadata must fall back to the type")
	}
	ev := Event{Type: "host_recovered", Severity: "informational", Metadata: map[string]interface{}{MetaStandalone: true, "alert_severity": "critical"}}
	if got := eventSeverityRank(ev); got != SeverityRank("informational") {
		t.Fatalf("standalone event ranked %d", got)
	}
}

type routeFixture struct {
	t *testing.T
	d *database.DB
}

func (fx routeFixture) destination(channel string) string {
	fx.t.Helper()
	id := uuid.NewString()
	if _, err := fx.d.Exec(context.Background(),
		`INSERT INTO notification_destinations (id, channel_type, display_name, config_encrypted, enabled) VALUES ($1, $2, $3, '', true)`,
		id, channel, "e3 "+channel+" "+id[:8]); err != nil {
		fx.t.Fatal(err)
	}
	fx.t.Cleanup(func() {
		_, _ = fx.d.Exec(context.Background(), `DELETE FROM notification_destinations WHERE id = $1`, id)
	})
	return id
}

// route adds an enabled route and returns its id. matchRules may be empty (SQL NULL).
func (fx routeFixture) route(destID, minSeverity, matchRules string, eventTypes ...string) string {
	fx.t.Helper()
	id := uuid.NewString()
	types, _ := json.Marshal(eventTypes)
	var rules any
	if matchRules != "" {
		rules = matchRules
	}
	if _, err := fx.d.Exec(context.Background(),
		`INSERT INTO notification_routes (id, destination_id, event_types, min_severity, match_rules) VALUES ($1, $2, $3::jsonb, $4, $5::jsonb)`,
		id, destID, string(types), minSeverity, rules); err != nil {
		fx.t.Fatal(err)
	}
	return id
}

func routeIDs(rows []db.ListNotificationRoutesForEventRow, keep map[string]bool) []string {
	var out []string
	for _, r := range rows {
		if keep[r.ID] {
			out = append(out, r.ID)
		}
	}
	slices.Sort(out)
	return out
}

func TestListRoutesForResolutionDB(t *testing.T) {
	d := pgtest.Open(t)
	ctx := context.Background()
	fx := routeFixture{t, d}
	firing, resolved := registerTestResolution(t)

	hook := fx.destination("webhook")
	internal := fx.destination("internal")

	firingOnly := fx.route(hook, "informational", "", firing)
	optedOut := fx.route(hook, "informational", `{"include_resolved":false}`, firing)
	optedIn := fx.route(hook, "informational", `{"include_resolved":true,"min_failed_rules":0}`, firing)
	stringFalse := fx.route(hook, "informational", `{"include_resolved":"false"}`, firing)
	listsResolved := fx.route(hook, "informational", `{"include_resolved":false}`, resolved)
	wildcard := fx.route(hook, "informational", "", "*")
	unrelated := fx.route(hook, "informational", "", "host_down")
	internalFiring := fx.route(internal, "informational", "", firing)
	internalResolved := fx.route(internal, "informational", "", resolved)
	disabled := fx.route(hook, "informational", "", firing)
	if _, err := d.Exec(ctx, `UPDATE notification_routes SET enabled = false WHERE id = $1`, disabled); err != nil {
		t.Fatal(err)
	}
	mine := map[string]bool{}
	for _, id := range []string{firingOnly, optedOut, optedIn, stringFalse, listsResolved, wildcard, unrelated, internalFiring, internalResolved, disabled} {
		mine[id] = true
	}

	rows, err := listRoutes(ctx, d.Queries, resolved, nil)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{firingOnly, optedIn, stringFalse, listsResolved, wildcard, internalResolved}
	slices.Sort(want)
	if got := routeIDs(rows, mine); !slices.Equal(got, want) {
		t.Fatalf("resolution routes = %v, want %v", got, want)
	}

	// The firing event itself is routed exactly as before.
	rows, err = listRoutes(ctx, d.Queries, firing, nil)
	if err != nil {
		t.Fatal(err)
	}
	want = []string{firingOnly, optedOut, optedIn, stringFalse, wildcard, internalFiring}
	slices.Sort(want)
	if got := routeIDs(rows, mine); !slices.Equal(got, want) {
		t.Fatalf("firing routes = %v, want %v", got, want)
	}
}

// pendingDeliveries returns the queued deliveries, keyed by route id.
func pendingDeliveries(t *testing.T, mr *miniredis.Miniredis) map[string]NotificationDeliverPayload {
	t.Helper()
	insp := asynq.NewInspector(asynq.RedisClientOpt{Addr: mr.Addr()})
	t.Cleanup(func() { _ = insp.Close() })
	out := map[string]NotificationDeliverPayload{}
	for _, list := range []func(string, ...asynq.ListOption) ([]*asynq.TaskInfo, error){insp.ListPendingTasks, insp.ListScheduledTasks} {
		tasks, err := list(QueueNotifications)
		if err != nil {
			// The queue does not exist until something is enqueued.
			continue
		}
		for _, ti := range tasks {
			var p NotificationDeliverPayload
			if err := json.Unmarshal(ti.Payload, &p); err != nil {
				t.Fatal(err)
			}
			out[p.RouteID] = p
		}
	}
	return out
}

func TestEmitResolutionSeverityGate(t *testing.T) {
	d := pgtest.Open(t)
	ctx := context.Background()
	fx := routeFixture{t, d}
	firing, resolved := registerTestResolution(t)

	hook := fx.destination("webhook")
	internal := fx.destination("internal")
	warnRoute := fx.route(hook, "warning", "", firing)
	critRoute := fx.route(hook, "critical", "", firing)
	internalRoute := fx.route(internal, "informational", "", firing)

	emitClear := func(alertSeverity string) map[string]NotificationDeliverPayload {
		t.Helper()
		mr := miniredis.RunT(t)
		qc := asynq.NewClient(asynq.RedisClientOpt{Addr: mr.Addr()})
		t.Cleanup(func() { _ = qc.Close() })
		rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
		t.Cleanup(func() { _ = rdb.Close() })
		e := NewEmitter(qc, rdb, nil)
		ok := e.EmitEventChecked(ctx, d, "", Event{
			Type:          resolved,
			Severity:      "informational",
			Title:         "cleared",
			ReferenceType: "host_security",
			ReferenceID:   "ref-" + uuid.NewString(),
			Metadata:      map[string]interface{}{"alert_severity": alertSeverity, "resolves": firing},
		})
		if !ok {
			t.Fatal("EmitEventChecked reported a dropped delivery")
		}
		return pendingDeliveries(t, mr)
	}

	got := emitClear("warning")
	if p, ok := got[warnRoute]; !ok || p.EventType != resolved || p.Severity != "informational" {
		t.Errorf("warning-floor route did not get the clear of a warning alert: %+v", got)
	}
	if _, ok := got[critRoute]; ok {
		t.Error("critical-floor route got the clear of a warning alert")
	}
	if _, ok := got[internalRoute]; ok {
		t.Error("internal destination got a clear through the firing type")
	}

	got = emitClear("informational")
	if _, ok := got[warnRoute]; ok {
		t.Error("warning-floor route got the clear of an informational alert")
	}
}

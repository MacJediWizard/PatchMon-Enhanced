package handler

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/PatchMon/PatchMon/server-source-code/internal/database"
	"github.com/PatchMon/PatchMon/server-source-code/internal/middleware"
	"github.com/PatchMon/PatchMon/server-source-code/internal/pgtest"
	"github.com/PatchMon/PatchMon/server-source-code/internal/store"
	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
)

type securityViewHarness struct {
	d     *database.DB
	h     *SecurityHandler
	perms *store.PermissionsStore
	host  string
	user  string
}

func newSecurityViewHarness(t *testing.T) *securityViewHarness {
	t.Helper()
	ctx := context.Background()
	d := pgtest.Open(t)
	host := "sec-" + uuid.NewString()
	if _, err := d.Exec(ctx, `INSERT INTO hosts (id, friendly_name, os_type, os_version, updated_at, api_id, api_key)
		VALUES ($1, $1, 'linux', '1', now(), $1, 'secret-key')`, host); err != nil {
		t.Fatal(err)
	}
	user := uuid.NewString()
	if _, err := d.Exec(ctx, `INSERT INTO users (id, username, email, role, is_active, updated_at) VALUES ($1, $2, $3, 'admin', true, now())`, user, "u-"+user, user+"@example.test"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = d.Exec(ctx, `DELETE FROM hosts WHERE id = $1`, host)
		_, _ = d.Exec(ctx, `DELETE FROM audit_logs WHERE user_id = $1`, user)
		_, _ = d.Exec(ctx, `DELETE FROM users WHERE id = $1`, user)
	})
	h := NewSecurityHandler(store.NewSecurityStore(d), store.NewHostsStore(d), store.NewReportStore(d)).WithAuditLog(store.NewAuditLogsStore(d))
	return &securityViewHarness{d: d, h: h, perms: store.NewPermissionsStore(d), host: host, user: user}
}

// router mounts the Security tab routes with the permissions the real router
// uses, for a signed-in user with this role.
func (x *securityViewHarness) router(role string) chi.Router {
	r := chi.NewRouter()
	r.Use(func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			c := context.WithValue(req.Context(), middleware.UserIDKey, x.user)
			c = context.WithValue(c, middleware.UserRoleKey, role)
			next.ServeHTTP(w, req.WithContext(c))
		})
	})
	view := r.With(middleware.RequirePermission("can_view_hosts", x.perms))
	manage := r.With(middleware.RequirePermission("can_manage_hosts", x.perms))
	r.Post("/hosts/security/report", x.h.ReceiveReport)
	view.Get("/hosts/{hostId}/security/overview", x.h.GetOverview)
	view.Get("/security/summary", x.h.GetFleetSummary)
	view.Get("/hosts/{hostId}/security/listeners", x.h.GetListeners)
	view.Get("/hosts/{hostId}/security/processes", x.h.GetProcesses)
	view.Get("/hosts/{hostId}/security/audit-timeline", x.h.GetAuditTimeline)
	manage.Put("/hosts/{hostId}/security", x.h.UpdateSettings)
	manage.Post("/hosts/{hostId}/security/events/{eventId}/accept", x.h.AcceptEvent)
	manage.Post("/hosts/{hostId}/security/events/{eventId}/resolve", x.h.ResolveEvent)
	manage.Post("/hosts/{hostId}/security/baseline", x.h.ChangeBaseline)
	manage.Post("/hosts/{hostId}/security/baseline/reset", x.h.ResetBaseline)
	return r
}

type auditRow struct {
	Event   string
	Success bool
	Details map[string]any
}

func (x *securityViewHarness) audits(t *testing.T) []auditRow {
	t.Helper()
	rows, err := x.d.Raw(context.Background(), `SELECT event, success, COALESCE(details, '{}') FROM audit_logs WHERE user_id = $1 ORDER BY created_at, id`, x.user)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []auditRow
	for rows.Next() {
		var a auditRow
		var details string
		if err := rows.Scan(&a.Event, &a.Success, &details); err != nil {
			t.Fatal(err)
		}
		_ = json.Unmarshal([]byte(details), &a.Details)
		out = append(out, a)
	}
	return out
}

func (x *securityViewHarness) lastAudit(t *testing.T) auditRow {
	t.Helper()
	a := x.audits(t)
	if len(a) == 0 {
		t.Fatal("no audit rows")
	}
	return a[len(a)-1]
}

// sendReport posts one agent report with the default listener set plus extra.
func (x *securityViewHarness) sendReport(t *testing.T, r http.Handler, extraPort int) {
	t.Helper()
	listeners := `[{"proto":"tcp","addr":"0.0.0.0","port":22,"proc":"sshd"}`
	hash := "h1"
	if extraPort != 0 {
		listeners += `,{"proto":"tcp","addr":"0.0.0.0","port":4444,"proc":"nc"}`
		hash = "h2"
	}
	listeners += "]"
	body := `{"schema":1,"collected_at":"` + time.Now().UTC().Format(time.RFC3339) + `","collectors":{"listeners":{"status":"ok","hash":"` + hash + `","data":` + listeners + `},"file_access":{"status":"unavailable","reason":"auditd is not running"}}}`
	if w := do(r, http.MethodPost, "/hosts/security/report", body, map[string]string{"X-API-ID": x.host, "X-API-KEY": "secret-key"}); w.Code != http.StatusOK {
		t.Fatalf("report: %d %s", w.Code, w.Body)
	}
}

func TestSecurityTabEndpoints(t *testing.T) {
	x := newSecurityViewHarness(t)
	r := x.router("admin")
	base := "/hosts/" + x.host + "/security"

	if w := do(r, http.MethodGet, "/hosts/missing/security/overview", "", nil); w.Code != http.StatusNotFound {
		t.Fatalf("unknown host overview: %d", w.Code)
	}
	if w := do(r, http.MethodPut, base, `{"enabled":true,"collectors":{"listeners":true,"file_access":true}}`, nil); w.Code != http.StatusOK {
		t.Fatalf("enable: %d %s", w.Code, w.Body)
	}
	if a := x.lastAudit(t); a.Event != auditEventSecuritySettings || !a.Success || a.Details["host_id"] != x.host || a.Details["enabled"] != true {
		t.Fatalf("settings audit: %+v", a)
	}
	if w := do(r, http.MethodPut, base, `{"enabled":true,"collectors":{"argv":true}}`, nil); w.Code != http.StatusBadRequest {
		t.Fatalf("bad collector: %d", w.Code)
	}
	if a := x.lastAudit(t); a.Event != auditEventSecuritySettings || a.Success {
		t.Fatalf("a refused settings change must be audited as failed: %+v", a)
	}

	x.sendReport(t, r, 0)
	if _, err := x.d.Exec(context.Background(), `UPDATE host_security_state SET sample_count = 60 WHERE host_id = $1`, x.host); err != nil {
		t.Fatal(err)
	}
	x.sendReport(t, r, 4444)

	w := do(r, http.MethodGet, base+"/overview", "", nil)
	if w.Code != http.StatusOK {
		t.Fatalf("overview: %d %s", w.Code, w.Body)
	}
	var got struct {
		Overview struct {
			Latest struct {
				Checks map[string]struct{ Status, Reason string } `json:"checks"`
			} `json:"latest"`
			Events []struct {
				ID         string `json:"id"`
				Type       string `json:"type"`
				Acceptable bool   `json:"acceptable"`
			} `json:"events"`
			Keys []struct{ Kind, Key, Source string } `json:"baseline_keys"`
		} `json:"overview"`
		Available   []string `json:"available"`
		Recommended []string `json:"recommended"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if c := got.Overview.Latest.Checks["file_access"]; c.Status != "unavailable" || c.Reason != "auditd is not running" {
		t.Fatalf("check reason not shown: %+v", got.Overview.Latest.Checks)
	}
	if len(got.Available) != len(store.SecurityCollectors) || len(got.Recommended) == 0 {
		t.Fatalf("available %v recommended %v", got.Available, got.Recommended)
	}
	var listenerEvent string
	for _, e := range got.Overview.Events {
		if e.Type == "new_listener" && e.Acceptable {
			listenerEvent = e.ID
		}
	}
	if listenerEvent == "" {
		t.Fatalf("no acceptable new_listener event: %+v", got.Overview.Events)
	}

	if w := do(r, http.MethodPost, base+"/events/nope/accept", "", nil); w.Code != http.StatusNotFound {
		t.Fatalf("unknown event: %d", w.Code)
	}
	if w := do(r, http.MethodPost, "/hosts/missing/security/events/"+listenerEvent+"/accept", "", nil); w.Code != http.StatusNotFound {
		t.Fatalf("unknown host: %d", w.Code)
	}
	w = do(r, http.MethodPost, base+"/events/"+listenerEvent+"/accept", "", nil)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"key":"tcp:4444"`) {
		t.Fatalf("accept: %d %s", w.Code, w.Body)
	}
	if a := x.lastAudit(t); a.Event != auditEventSecurityAccept || !a.Success || a.Details["key"] != "tcp:4444" || a.Details["kind"] != "listener" {
		t.Fatalf("accept audit: %+v", a)
	}
	var by string
	if err := x.d.RawQueryRow(context.Background(), `SELECT COALESCE(accepted_by_user_id, '') FROM host_security_baseline_keys WHERE host_id = $1 AND kind = 'listener' AND key = 'tcp:4444'`, x.host).Scan(&by); err != nil || by != x.user {
		t.Fatalf("accepted_by %q, %v", by, err)
	}

	if w := do(r, http.MethodPost, base+"/baseline", `{"kind":"listener","key":"tcp:4444","action":"pin"}`, nil); w.Code != http.StatusOK {
		t.Fatalf("pin: %d %s", w.Code, w.Body)
	}
	if a := x.lastAudit(t); a.Event != auditEventSecurityBaseline || !a.Success || a.Details["action"] != "pin" {
		t.Fatalf("pin audit: %+v", a)
	}
	if w := do(r, http.MethodPost, base+"/baseline", `{"kind":"listener","key":"tcp:4444","action":"explode"}`, nil); w.Code != http.StatusBadRequest {
		t.Fatalf("bad action: %d", w.Code)
	}
	if a := x.lastAudit(t); a.Success || a.Details["error"] == "" || a.Details["error"] == "internal error" {
		t.Fatalf("a refused baseline change must be audited with its reason: %+v", a)
	}
	before := len(x.audits(t))
	if w := do(r, http.MethodPost, base+"/baseline", `{"kind":"listener","key":"tcp:1","action":"remove"}`, nil); w.Code != http.StatusNotFound {
		t.Fatalf("unknown key: %d", w.Code)
	}
	if after := len(x.audits(t)); after != before {
		t.Fatal("a change that found nothing must not be audited")
	}
	if w := do(r, http.MethodPost, base+"/baseline", `{`, nil); w.Code != http.StatusBadRequest {
		t.Fatalf("bad json: %d", w.Code)
	}
	if w := do(r, http.MethodPost, base+"/baseline", `{"kind":"listener","key":"tcp:4444","action":"remove"}`, nil); w.Code != http.StatusOK {
		t.Fatalf("remove: %d %s", w.Code, w.Body)
	}

	// A removed port that is still open reopens an event; mark it resolved by hand.
	x.sendReport(t, r, 4444)
	x.sendReport(t, r, 4444)
	w = do(r, http.MethodGet, base+"/overview", "", nil)
	_ = json.Unmarshal(w.Body.Bytes(), &got)
	var reopened string
	for _, e := range got.Overview.Events {
		if e.Type == "new_listener" && e.ID != listenerEvent {
			reopened = e.ID
		}
	}
	if reopened == "" {
		t.Fatalf("no new event after remove: %s", w.Body)
	}
	if w := do(r, http.MethodPost, base+"/events/"+reopened+"/resolve", "", nil); w.Code != http.StatusOK {
		t.Fatalf("resolve: %d %s", w.Code, w.Body)
	}
	if a := x.lastAudit(t); a.Event != auditEventSecurityResolve || !a.Success || a.Details["event_id"] != reopened {
		t.Fatalf("resolve audit: %+v", a)
	}
}

func TestSecurityTabPermissions(t *testing.T) {
	x := newSecurityViewHarness(t)
	base := "/hosts/" + x.host + "/security"
	manage := []struct{ method, path, body string }{
		{http.MethodPut, base, `{"enabled":true,"collectors":{"listeners":true}}`},
		{http.MethodPost, base + "/events/e1/accept", ""},
		{http.MethodPost, base + "/events/e1/resolve", ""},
		{http.MethodPost, base + "/baseline", `{"kind":"listener","key":"tcp:22","action":"remove"}`},
		{http.MethodPost, base + "/baseline/reset", `{"keep_accepted":false}`},
	}
	for _, role := range []string{"readonly", ""} {
		want := http.StatusForbidden
		if role == "" {
			want = http.StatusUnauthorized
		}
		r := x.router(role)
		for _, c := range manage {
			if w := do(r, c.method, c.path, c.body, nil); w.Code != want {
				t.Fatalf("role %q %s %s: got %d, want %d", role, c.method, c.path, w.Code, want)
			}
		}
	}
	// readonly may look but not change.
	for _, p := range []string{"/overview", "/listeners", "/audit-timeline", "/processes"} {
		if w := do(x.router("readonly"), http.MethodGet, base+p, "", nil); w.Code != http.StatusOK {
			t.Fatalf("readonly %s: %d %s", p, w.Code, w.Body)
		}
		if w := do(x.router(""), http.MethodGet, base+p, "", nil); w.Code != http.StatusUnauthorized {
			t.Fatalf("no role %s: %d", p, w.Code)
		}
	}
	if a := x.audits(t); len(a) != 0 {
		t.Fatalf("refused requests must not reach the handler: %+v", a)
	}
	var enabled bool
	_ = x.d.RawQueryRow(context.Background(), `SELECT security_enabled FROM hosts WHERE id = $1`, x.host).Scan(&enabled)
	if enabled {
		t.Fatal("a readonly user changed the settings")
	}
}

func TestSecuritySummaryEndpoint(t *testing.T) {
	x := newSecurityViewHarness(t)
	r := x.router("admin")
	if w := do(r, http.MethodPut, "/hosts/"+x.host+"/security", `{"enabled":true,"collectors":{"listeners":true,"file_access":true}}`, nil); w.Code != http.StatusOK {
		t.Fatalf("enable: %d %s", w.Code, w.Body)
	}
	x.sendReport(t, r, 0)

	for _, bad := range []string{"1", "14", "abc", "-7"} {
		if w := do(r, http.MethodGet, "/security/summary?days="+bad, "", nil); w.Code != http.StatusBadRequest {
			t.Fatalf("days=%s: %d", bad, w.Code)
		}
	}
	for days, bucket := range map[string]string{"": "day", "7": "hour", "30": "day", "90": "day"} {
		w := do(r, http.MethodGet, "/security/summary?days="+days, "", nil)
		if w.Code != http.StatusOK {
			t.Fatalf("days=%q: %d %s", days, w.Code, w.Body)
		}
		var sum store.FleetSecuritySummary
		if err := json.Unmarshal(w.Body.Bytes(), &sum); err != nil {
			t.Fatal(err)
		}
		if sum.Bucket != bucket || (days == "" && sum.Days != 30) {
			t.Fatalf("days=%q: %d %s", days, sum.Days, sum.Bucket)
		}
		var mine *store.FleetSecurityHost
		for i := range sum.Hosts {
			if sum.Hosts[i].HostID == x.host {
				mine = &sum.Hosts[i]
			}
		}
		// One of two checks works: file_access reported unavailable.
		if mine == nil || mine.CoverageOK != 1 || mine.CoverageTotal != 2 || mine.Posture == "" {
			t.Fatalf("days=%q host: %+v", days, mine)
		}
		if strings.Contains(w.Body.String(), "secret-key") {
			t.Fatal("summary leaks the host api key")
		}
	}

	if w := do(x.router("readonly"), http.MethodGet, "/security/summary", "", nil); w.Code != http.StatusOK {
		t.Fatalf("readonly summary: %d", w.Code)
	}
	if w := do(x.router(""), http.MethodGet, "/security/summary", "", nil); w.Code != http.StatusUnauthorized {
		t.Fatalf("no role summary: %d", w.Code)
	}
}

func TestSecurityBaselineReset(t *testing.T) {
	x := newSecurityViewHarness(t)
	r := x.router("admin")
	ctx := context.Background()
	base := "/hosts/" + x.host + "/security"
	if w := do(r, http.MethodPut, base, `{"enabled":true,"collectors":{"listeners":true}}`, nil); w.Code != http.StatusOK {
		t.Fatalf("enable: %d %s", w.Code, w.Body)
	}
	x.sendReport(t, r, 0)
	if _, err := x.d.Exec(ctx, `UPDATE host_security_state SET sample_count = 60, phase = 'learned' WHERE host_id = $1`, x.host); err != nil {
		t.Fatal(err)
	}
	if _, err := x.d.Exec(ctx, `INSERT INTO host_security_baseline_keys (host_id, kind, key, source) VALUES ($1, 'listener', 'tcp:4444', 'accepted')`, x.host); err != nil {
		t.Fatal(err)
	}
	count := func(q string) int {
		t.Helper()
		var n int
		if err := x.d.RawQueryRow(ctx, q, x.host).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}

	if w := do(r, http.MethodPost, "/hosts/missing/security/baseline/reset", `{"keep_accepted":true}`, nil); w.Code != http.StatusNotFound {
		t.Fatalf("unknown host: %d", w.Code)
	}
	if w := do(r, http.MethodPost, base+"/baseline/reset", `{`, nil); w.Code != http.StatusBadRequest {
		t.Fatalf("bad json: %d", w.Code)
	}
	w := do(r, http.MethodPost, base+"/baseline/reset", `{"keep_accepted":true}`, nil)
	if w.Code != http.StatusOK || strings.TrimSpace(w.Body.String()) != `{"reset":true}` {
		t.Fatalf("reset: %d %s", w.Code, w.Body)
	}
	if a := x.lastAudit(t); a.Event != auditEventSecurityReset || !a.Success || a.Details["keep_accepted"] != true || a.Details["host_id"] != x.host {
		t.Fatalf("reset audit: %+v", a)
	}
	if n := count(`SELECT sample_count FROM host_security_state WHERE host_id = $1`); n != 0 {
		t.Fatalf("sample_count %d after reset", n)
	}
	if n := count(`SELECT count(*) FROM host_security_baseline_keys WHERE host_id = $1 AND source = 'learned'`); n != 0 {
		t.Fatalf("%d learned keys survived a reset", n)
	}
	if n := count(`SELECT count(*) FROM host_security_baseline_keys WHERE host_id = $1 AND source = 'accepted'`); n != 1 {
		t.Fatalf("keep_accepted lost the accepted key: %d", n)
	}

	// Left out means keep.
	if w := do(r, http.MethodPost, base+"/baseline/reset", "", nil); w.Code != http.StatusOK {
		t.Fatalf("empty body: %d %s", w.Code, w.Body)
	}
	if n := count(`SELECT count(*) FROM host_security_baseline_keys WHERE host_id = $1`); n != 1 {
		t.Fatalf("an empty body must keep accepted keys: %d", n)
	}
	if w := do(r, http.MethodPost, base+"/baseline/reset", `{"keep_accepted":false}`, nil); w.Code != http.StatusOK {
		t.Fatalf("reset all: %d %s", w.Code, w.Body)
	}
	if a := x.lastAudit(t); a.Event != auditEventSecurityReset || a.Details["keep_accepted"] != false {
		t.Fatalf("reset-all audit: %+v", a)
	}
	if n := count(`SELECT count(*) FROM host_security_baseline_keys WHERE host_id = $1`); n != 0 {
		t.Fatalf("%d keys survived a full reset", n)
	}
}

package handler

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/PatchMon/PatchMon/server-source-code/internal/agentregistry"
	"github.com/PatchMon/PatchMon/server-source-code/internal/auditrules"
	hostctx "github.com/PatchMon/PatchMon/server-source-code/internal/context"
	"github.com/PatchMon/PatchMon/server-source-code/internal/pgtest"
	"github.com/PatchMon/PatchMon/server-source-code/internal/store"
	"github.com/alicebob/miniredis/v2"
	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/redis/go-redis/v9"
)

func TestInstallAuditRulesEndpoint(t *testing.T) {
	ctx := context.Background()
	d := pgtest.Open(t)
	hosts := store.NewHostsStore(d)
	security := store.NewSecurityStore(d)
	mr := miniredis.RunT(t)
	rc := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	t.Cleanup(func() { _ = rc.Close() })
	reg := agentregistry.New()
	svc := auditrules.New(security, reg, store.NewIntegrationStatusStore(&hostctx.RedisResolver{Default: rc})).WithAckWait(2 * time.Second)
	h := NewSecurityHandler(security, hosts, nil).WithAuditRules(svc, store.NewAuditLogsStore(d))

	add := func(watchdog bool) (id, apiID string) {
		host := newPendingHost("a-"+uuid.NewString()[:8], "m-"+uuid.NewString(), "patchmon_"+uuid.NewString()[:16], "hash-"+uuid.NewString())
		host.ID = uuid.NewString()
		if err := hosts.Create(ctx, host); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _, _ = d.Exec(ctx, `DELETE FROM hosts WHERE id = $1`, host.ID) })
		if err := security.UpdateSettings(ctx, host.ID, store.SecuritySettings{Enabled: watchdog, Collectors: map[string]bool{"privesc": watchdog}}); err != nil {
			t.Fatal(err)
		}
		return host.ID, host.ApiID
	}
	install := func(id string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		h.InstallAuditRules(rec, withHostIDParam(httptest.NewRequest(http.MethodPost, "/", nil), id))
		return rec
	}

	okID, okAPI := add(true)
	failID, failAPI := add(true)
	offID, offAPI := add(false)
	offlineID, _ := add(true)
	answer := func(apiID string, reply map[string]any) <-chan map[string]any {
		got := connectCapturingAgent(t, reg, apiID)
		seen := make(chan map[string]any, 4)
		go func() {
			for raw := range got {
				var m map[string]any
				_ = json.Unmarshal(raw, &m)
				seen <- m
				reply["request_id"] = m["request_id"]
				b, _ := json.Marshal(reply)
				svc.HandleAgentResult(ctx, apiID, b)
			}
		}()
		return seen
	}
	okSeen := answer(okAPI, map[string]any{"ok": true})
	failSeen := answer(failAPI, map[string]any{"ok": false, "error": "auditd is not installed on this host"})
	offSeen := answer(offAPI, map[string]any{"ok": true})

	for _, tc := range []struct {
		name, id string
		want     int
		code     string
	}{
		{"unknown host", uuid.NewString(), 404, ""},
		{"watchdog off", offID, 409, "watchdog_off"},
		{"offline", offlineID, 503, "not_connected"},
		{"agent fails", failID, 409, "failed"},
		{"installed", okID, 200, "installed"},
	} {
		rec := install(tc.id)
		if rec.Code != tc.want || (tc.code != "" && !strings.Contains(rec.Body.String(), `"code":"`+tc.code+`"`)) {
			t.Fatalf("%s: %d %s, want %d %s", tc.name, rec.Code, rec.Body, tc.want, tc.code)
		}
		if tc.name == "agent fails" && !strings.Contains(rec.Body.String(), "auditd is not installed") {
			t.Fatalf("the agent's reason was lost: %s", rec.Body)
		}
	}
	// Only the action name and a request id reach the agent: no rules travel.
	for _, seen := range []<-chan map[string]any{okSeen, failSeen} {
		if m := <-seen; m["type"] != "install_audit_rules" || len(m) != 2 {
			t.Fatalf("agent got %v", m)
		}
	}
	if len(offSeen) != 0 {
		t.Fatal("a host with the watchdog off got an install request")
	}

	// Every attempt on a known host is audited, the failures with their reason.
	var n, ok, withReason int
	if err := d.RawQueryRow(ctx, `SELECT count(*), count(*) FILTER (WHERE success), count(*) FILTER (WHERE details LIKE '%auditd is not installed%')
		FROM audit_logs WHERE event = 'security_audit_rules_install' AND details LIKE ANY (ARRAY['%'||$1||'%','%'||$2||'%','%'||$3||'%','%'||$4||'%'])`,
		okID, failID, offID, offlineID).Scan(&n, &ok, &withReason); err != nil {
		t.Fatal(err)
	}
	if n != 4 || ok != 1 || withReason != 1 {
		t.Fatalf("audit rows %d (%d ok, %d with the reason), want 4 (1, 1)", n, ok, withReason)
	}

	// Bodies: only {"install_auditd": bool} is accepted.
	for _, body := range []string{`{"install_auditd":"yes"}`, `{"rules":["-w /"]}`, `not json`} {
		rec := httptest.NewRecorder()
		h.InstallAuditRules(rec, withHostIDParam(httptest.NewRequest(http.MethodPost, "/", strings.NewReader(body)), okID))
		if rec.Code != 400 {
			t.Fatalf("body %s: %d %s", body, rec.Code, rec.Body)
		}
	}

	countRows := func(hostID string) int {
		t.Helper()
		var n int
		if err := d.RawQueryRow(ctx, `SELECT count(*) FROM audit_logs WHERE event = 'security_audit_rules_install' AND details LIKE '%'||$1||'%'`, hostID).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}

	// Installing auditd with a quick answer: one row, the outcome.
	quickID, quickAPI := add(true)
	quickSeen := answer(quickAPI, map[string]any{"ok": true})
	rec := httptest.NewRecorder()
	h.InstallAuditRules(rec, withHostIDParam(httptest.NewRequest(http.MethodPost, "/", strings.NewReader(`{"install_auditd":true}`)), quickID))
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), `"code":"installed"`) {
		t.Fatalf("quick auditd install: %d %s", rec.Code, rec.Body)
	}
	<-quickSeen
	if n := countRows(quickID); n != 1 {
		t.Fatalf("audit rows for a quick auditd install %d, want 1", n)
	}

	// Installing auditd too: a slow agent leaves the request pending, and the
	// status endpoint reports the outcome once it arrives.
	slowID, slowAPI := add(true)
	slowGot := connectCapturingAgent(t, reg, slowAPI)
	rec = httptest.NewRecorder()
	h.InstallAuditRules(rec, withHostIDParam(httptest.NewRequest(http.MethodPost, "/", strings.NewReader(`{"install_auditd":true}`)), slowID))
	var resp map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &resp)
	reqID, _ := resp["request_id"].(string)
	if rec.Code != http.StatusAccepted || resp["code"] != "pending" || reqID == "" {
		t.Fatalf("pending: %d %s", rec.Code, rec.Body)
	}
	var sentMsg map[string]any
	_ = json.Unmarshal(<-slowGot, &sentMsg)
	if sentMsg["install_auditd"] != true || sentMsg["request_id"] != reqID {
		t.Fatalf("agent got %v", sentMsg)
	}
	status := func(hostID, reqID string) *httptest.ResponseRecorder {
		rctx := chi.NewRouteContext()
		rctx.URLParams.Add("hostId", hostID)
		rctx.URLParams.Add("requestId", reqID)
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req = req.WithContext(context.WithValue(req.Context(), chi.RouteCtxKey, rctx))
		rec := httptest.NewRecorder()
		h.AuditRulesInstallStatus(rec, req)
		return rec
	}
	if rec := status(slowID, reqID); rec.Code != http.StatusAccepted || !strings.Contains(rec.Body.String(), `"code":"pending"`) {
		t.Fatalf("still pending: %d %s", rec.Code, rec.Body)
	}
	if rec := status(okID, reqID); rec.Code != http.StatusGatewayTimeout {
		t.Fatalf("another host read the request: %d %s", rec.Code, rec.Body)
	}
	b, _ := json.Marshal(map[string]any{"request_id": reqID, "ok": true})
	svc.HandleAgentResult(ctx, slowAPI, b)
	// The outcome is audited when the agent answers, before anyone asks.
	var okRows int
	if err := d.RawQueryRow(ctx, `SELECT count(*) FROM audit_logs WHERE event = 'security_audit_rules_install' AND success AND details LIKE '%'||$1||'%'`, slowID).Scan(&okRows); err != nil {
		t.Fatal(err)
	}
	if n := countRows(slowID); n != 2 || okRows != 1 {
		t.Fatalf("audit rows for the auditd install %d (%d ok), want 2 (request and outcome, 1 ok)", n, okRows)
	}
	if rec := status(slowID, reqID); rec.Code != 200 || !strings.Contains(rec.Body.String(), `"code":"installed"`) {
		t.Fatalf("finished: %d %s", rec.Code, rec.Body)
	}
	// Reading the outcome adds no row.
	if n := countRows(slowID); n != 2 {
		t.Fatalf("audit rows after reading the outcome %d, want 2", n)
	}

	rec = httptest.NewRecorder()
	NewSecurityHandler(security, hosts, nil).InstallAuditRules(rec, withHostIDParam(httptest.NewRequest(http.MethodPost, "/", nil), okID))
	if rec.Code != 503 {
		t.Fatalf("without Redis: %d", rec.Code)
	}
}

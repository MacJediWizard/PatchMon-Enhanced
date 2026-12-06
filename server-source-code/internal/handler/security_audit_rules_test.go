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

	rec := httptest.NewRecorder()
	NewSecurityHandler(security, hosts, nil).InstallAuditRules(rec, withHostIDParam(httptest.NewRequest(http.MethodPost, "/", nil), okID))
	if rec.Code != 503 {
		t.Fatalf("without Redis: %d", rec.Code)
	}
}

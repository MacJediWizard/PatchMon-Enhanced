package handler

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/PatchMon/PatchMon/server-source-code/internal/ai"
	"github.com/PatchMon/PatchMon/server-source-code/internal/middleware"
	"github.com/PatchMon/PatchMon/server-source-code/internal/store"
	"github.com/go-chi/chi/v5"
)

// tuningRouter mounts the E2 settings routes with the permissions the real
// router uses.
func (x *securityViewHarness) tuningRouter(aiH *AIHandler) chi.Router {
	r := chi.NewRouter()
	r.Use(func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			c := context.WithValue(req.Context(), middleware.UserIDKey, x.user)
			c = context.WithValue(c, middleware.UserRoleKey, "admin")
			next.ServeHTTP(w, req.WithContext(c))
		})
	})
	settings := r.With(middleware.RequirePermission("can_manage_settings", x.perms))
	settings.Get("/settings/security/tuning", x.h.GetTuning)
	settings.Put("/settings/security/tuning", x.h.UpdateTuning)
	settings.Get("/settings/ai/command-policy", aiH.GetCommandPolicy)
	settings.Put("/settings/ai/command-policy", aiH.UpdateCommandPolicy)
	r.With(middleware.RequirePermission("can_view_hosts", x.perms)).Get("/hosts/{hostId}/security", x.h.GetSettings)
	r.With(middleware.RequirePermission("can_manage_hosts", x.perms)).Put("/hosts/{hostId}/security", x.h.UpdateSettings)
	return r
}

func TestSecurityTuningEndpoints(t *testing.T) {
	x := newSecurityViewHarness(t)
	r := x.tuningRouter(NewAIHandler(store.NewSettingsStore(x.d), nil, nil, nil))

	var old store.SecurityTuning
	w := do(r, http.MethodGet, "/settings/security/tuning", "", nil)
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &old) != nil || old.IntervalS == 0 {
		t.Fatalf("get: %d %s", w.Code, w.Body)
	}
	for _, k := range []string{"ewma_alpha", "anomaly_sigmas", "band_elevated", "band_high", "band_critical", "risk_fire", "risk_clear", "interval_s", "history_days", "history_max", "peer_ip_storage"} {
		if !strings.Contains(w.Body.String(), `"`+k+`":`) {
			t.Errorf("GET has no %s: %s", k, w.Body)
		}
	}
	oldBody, _ := json.Marshal(old)
	t.Cleanup(func() { do(r, http.MethodPut, "/settings/security/tuning", string(oldBody), nil) })

	// A partial body keeps the other fields.
	w = do(r, http.MethodPut, "/settings/security/tuning", `{"anomaly_sigmas":4,"interval_s":600,"history_days":14,"history_max":100}`, nil)
	if w.Code == http.StatusConflict {
		t.Skip("no settings row in this database")
	}
	var got store.SecurityTuning
	want := old
	want.AnomalySigmas, want.IntervalS, want.HistoryDays, want.HistoryMax = 4, 600, 14, 100
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &got) != nil || got != want {
		t.Fatalf("put: %d %s", w.Code, w.Body)
	}
	if a := x.lastAudit(t); a.Event != auditEventSecurityTuning || !a.Success || a.Details["old"] == nil || a.Details["new"] == nil {
		t.Fatalf("audit %+v", a)
	} else if n, _ := a.Details["new"].(map[string]any); n["interval_s"] != float64(600) {
		t.Fatalf("audit new %+v", a.Details["new"])
	}
	if w := do(r, http.MethodGet, "/settings/security/tuning", "", nil); !strings.Contains(w.Body.String(), `"interval_s":600`) {
		t.Fatalf("read back %s", w.Body)
	}

	for body, field := range map[string]string{
		`{"ewma_alpha":0.9}`:                        "ewma_alpha",
		`{"band_high":10}`:                          "band_high",
		`{"risk_clear":30}`:                         "risk_clear",
		`{"interval_s":10}`:                         "interval_s",
		`{"band_critical":70.5}`:                    "band_critical",
		`{"band_elevated":20,"band_high":20}`:       "band_high",
		`{"risk_fire":"high"}`:                      "risk_fire",
		`{"anomaly_sigmas":1,"interval_s":"never"}`: "interval_s",
		`{"history_days":31}`:                       "history_days",
		`{"history_max":5}`:                         "history_max",
		`{"peer_ip_storage":"hashed"}`:              "peer_ip_storage",
		`{"peer_ip_storage":1}`:                     "peer_ip_storage",
	} {
		w := do(r, http.MethodPut, "/settings/security/tuning", body, nil)
		if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), field) {
			t.Errorf("%s: %d %s, want 400 naming %s", body, w.Code, w.Body, field)
		}
	}
	if a := x.lastAudit(t); a.Event != auditEventSecurityTuning || a.Success {
		t.Errorf("refused audit %+v", a)
	}
	if w := do(r, http.MethodPut, "/settings/security/tuning", `not json`, nil); w.Code != http.StatusBadRequest {
		t.Errorf("not json: %d", w.Code)
	}
	// Refusals changed nothing.
	if w := do(r, http.MethodGet, "/settings/security/tuning", "", nil); json.Unmarshal(w.Body.Bytes(), &got) != nil || got != want {
		t.Errorf("after refusals %s", w.Body)
	}
}

func TestSecurityHostIntervalEndpoints(t *testing.T) {
	x := newSecurityViewHarness(t)
	r := x.tuningRouter(NewAIHandler(store.NewSettingsStore(x.d), nil, nil, nil))
	base := "/hosts/" + x.host + "/security"
	global, err := store.NewSecurityStore(x.d).Tuning(context.Background())
	if err != nil {
		t.Fatal(err)
	}

	type view struct {
		Enabled   bool `json:"enabled"`
		IntervalS *int `json:"interval_s"`
		Effective int  `json:"effective_interval_s"`
	}
	get := func() view {
		t.Helper()
		var v view
		w := do(r, http.MethodGet, base, "", nil)
		if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &v) != nil || !strings.Contains(w.Body.String(), `"interval_s":`) {
			t.Fatalf("get: %d %s", w.Code, w.Body)
		}
		return v
	}
	if v := get(); v.IntervalS != nil || v.Effective != global.IntervalS {
		t.Fatalf("new host %+v, global %d", v, global.IntervalS)
	}
	put := func(body string, want int) view {
		t.Helper()
		w := do(r, http.MethodPut, base, body, nil)
		var v view
		if w.Code != want {
			t.Fatalf("%s: %d %s", body, w.Code, w.Body)
		}
		_ = json.Unmarshal(w.Body.Bytes(), &v)
		return v
	}
	if v := put(`{"enabled":true,"collectors":{"listeners":true},"interval_s":120}`, http.StatusOK); v.IntervalS == nil || *v.IntervalS != 120 || v.Effective != 120 || !v.Enabled {
		t.Fatalf("set: %+v", v)
	}
	if a := x.lastAudit(t); a.Event != auditEventSecuritySettings || !a.Success || a.Details["interval_s"] != float64(120) {
		t.Fatalf("audit %+v", a)
	}
	// Omitted keeps it.
	if v := put(`{"enabled":true,"collectors":{"listeners":true}}`, http.StatusOK); v.IntervalS == nil || *v.IntervalS != 120 {
		t.Fatalf("omitted: %+v", v)
	}
	// Out of range or the wrong type is refused, audited, and changes nothing,
	// not even enabled.
	for _, body := range []string{`{"enabled":false,"collectors":{},"interval_s":59}`, `{"enabled":false,"collectors":{},"interval_s":3601}`,
		`{"enabled":false,"collectors":{},"interval_s":"5m"}`, `{"enabled":false,"collectors":{},"interval_s":90.5}`} {
		w := do(r, http.MethodPut, base, body, nil)
		if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "interval_s") {
			t.Errorf("%s: %d %s", body, w.Code, w.Body)
		}
		if a := x.lastAudit(t); a.Event != auditEventSecuritySettings || a.Success {
			t.Errorf("refused audit %+v", a)
		}
	}
	if v := get(); v.IntervalS == nil || *v.IntervalS != 120 || !v.Enabled {
		t.Fatalf("after refusals %+v", v)
	}
	// Null clears it back to the global one.
	if v := put(`{"enabled":true,"collectors":{"listeners":true},"interval_s":null}`, http.StatusOK); v.IntervalS != nil || v.Effective != global.IntervalS {
		t.Fatalf("cleared: %+v", v)
	}
	if w := do(r, http.MethodPut, "/hosts/missing/security", `{"enabled":true,"collectors":{},"interval_s":120}`, nil); w.Code != http.StatusNotFound {
		t.Errorf("unknown host: %d", w.Code)
	}
}

func TestAICommandPolicyEndpoints(t *testing.T) {
	x := newSecurityViewHarness(t)
	aiH := NewAIHandler(store.NewSettingsStore(x.d), nil, nil, nil).WithAuditLog(store.NewAuditLogsStore(x.d))
	r := x.tuningRouter(aiH)

	var old ai.PolicyConfig
	w := do(r, http.MethodGet, "/settings/ai/command-policy", "", nil)
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &old) != nil || old.Level == "" || old.Allowlist == nil {
		t.Fatalf("get: %d %s", w.Code, w.Body)
	}
	oldBody, _ := json.Marshal(old)
	t.Cleanup(func() { do(r, http.MethodPut, "/settings/ai/command-policy", string(oldBody), nil) })

	w = do(r, http.MethodPut, "/settings/ai/command-policy",
		`{"level":"strict","allowlist":[{"pattern":" systemctl restart nginx ","match":"exact"},{"pattern":"journalctl -u","match":"prefix"}]}`, nil)
	if w.Code == http.StatusConflict {
		t.Skip("no settings row in this database")
	}
	var got ai.PolicyConfig
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &got) != nil || got.Level != "strict" || len(got.Allowlist) != 2 ||
		got.Allowlist[0].Pattern != "systemctl restart nginx" {
		t.Fatalf("put: %d %s", w.Code, w.Body)
	}
	if a := x.lastAudit(t); a.Event != auditEventAICommandPolicyUpdate || !a.Success || a.Details["old"] == nil || a.Details["new"] == nil {
		t.Fatalf("audit %+v", a)
	}
	before := len(x.audits(t))
	// Saving the same policy again is not a change: no new audit row.
	w = do(r, http.MethodPut, "/settings/ai/command-policy",
		`{"level":"strict","allowlist":[{"pattern":"systemctl restart nginx","match":"exact"},{"pattern":"journalctl -u","match":"prefix"}]}`, nil)
	if w.Code != http.StatusOK || len(x.audits(t)) != before {
		t.Fatalf("same again: %d, audits %d -> %d", w.Code, before, len(x.audits(t)))
	}
	// A missing level keeps the current one.
	w = do(r, http.MethodPut, "/settings/ai/command-policy", `{"allowlist":[]}`, nil)
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &got) != nil || got.Level != "strict" || got.Allowlist == nil || len(got.Allowlist) != 0 {
		t.Fatalf("missing level: %d %s", w.Code, w.Body)
	}

	for _, body := range []string{
		`{"level":"loose","allowlist":[]}`,
		`{"level":"normal","allowlist":[{"pattern":"ls"},{"pattern":"ls","match":"prefix"}]}`,
		`{"level":"normal","allowlist":[{"pattern":"ls\nuptime"}]}`,
		`{"level":"normal","allowlist":[{"pattern":"ls","match":"regex"}]}`,
		`{"level":"normal","allowlist":[{"pattern":"` + strings.Repeat("x", 201) + `"}]}`,
		`not json`,
	} {
		if w := do(r, http.MethodPut, "/settings/ai/command-policy", body, nil); w.Code != http.StatusBadRequest {
			t.Errorf("%.60s: %d %s", body, w.Code, w.Body)
		}
	}
	if a := x.lastAudit(t); a.Event != auditEventAICommandPolicyUpdate || a.Success {
		t.Errorf("refused audit %+v", a)
	}
	if w := do(r, http.MethodGet, "/settings/ai/command-policy", "", nil); json.Unmarshal(w.Body.Bytes(), &got) != nil || got.Level != "strict" || len(got.Allowlist) != 0 {
		t.Errorf("after refusals %s", w.Body)
	}
}

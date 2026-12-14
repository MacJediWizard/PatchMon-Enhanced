package handler

import (
	"context"
	"encoding/json"
	"net/http"
	"slices"
	"testing"

	"github.com/PatchMon/PatchMon/server-source-code/internal/middleware"
	"github.com/PatchMon/PatchMon/server-source-code/internal/queue"
	"github.com/alicebob/miniredis/v2"
	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/hibiken/asynq"
)

type checkNowHarness struct {
	*securityViewHarness
	inspector *asynq.Inspector
	offline   string // watchdog on, agent not connected
	disabled  string // watchdog off
}

func newCheckNowHarness(t *testing.T) *checkNowHarness {
	t.Helper()
	x := newSecurityViewHarness(t)
	ctx := context.Background()
	offline, disabled := "sec-"+uuid.NewString(), "sec-"+uuid.NewString()
	for _, id := range []string{offline, disabled} {
		if _, err := x.d.Exec(ctx, `INSERT INTO hosts (id, friendly_name, os_type, os_version, updated_at, api_id, api_key)
			VALUES ($1, $1, 'linux', '1', now(), $1, 'key-' || $1)`, id); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() { _, _ = x.d.Exec(ctx, `DELETE FROM hosts WHERE id = ANY($1)`, []string{offline, disabled}) })
	if _, err := x.d.Exec(ctx, `UPDATE hosts SET security_enabled = true WHERE id = ANY($1)`, []string{x.host, offline}); err != nil {
		t.Fatal(err)
	}
	mr := miniredis.RunT(t)
	opt := asynq.RedisClientOpt{Addr: mr.Addr()}
	client, inspector := asynq.NewClient(opt), asynq.NewInspector(opt)
	t.Cleanup(func() { _ = client.Close(); _ = inspector.Close() })
	connectedHost := x.host // api_id equals the host id in this harness
	x.h.WithCheckNow(client, inspector, func(apiID string) bool { return apiID == connectedHost })
	return &checkNowHarness{securityViewHarness: x, inspector: inspector, offline: offline, disabled: disabled}
}

func (x *checkNowHarness) checkRouter(role string) chi.Router {
	r := chi.NewRouter()
	r.Use(func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			c := context.WithValue(req.Context(), middleware.UserIDKey, x.user)
			c = context.WithValue(c, middleware.UserRoleKey, role)
			next.ServeHTTP(w, req.WithContext(c))
		})
	})
	manage := r.With(middleware.RequirePermission("can_manage_hosts", x.perms))
	manage.Post("/hosts/{hostId}/security/check-now", x.h.CheckNow)
	manage.Post("/security/check-now", x.h.CheckNowBulk)
	return r
}

func TestSecurityCheckNowQueuesOnePerHost(t *testing.T) {
	x := newCheckNowHarness(t)
	r := x.checkRouter("admin")
	path := "/hosts/" + x.host + "/security/check-now"

	for i, want := range []string{checkNowQueued, checkNowAlreadyQueued} {
		w := do(r, http.MethodPost, path, "", nil)
		if w.Code != http.StatusOK {
			t.Fatalf("call %d: %d %s", i, w.Code, w.Body.String())
		}
		var res CheckNowResult
		_ = json.Unmarshal(w.Body.Bytes(), &res)
		if res.Status != want || res.HostID != x.host {
			t.Fatalf("call %d: %+v, want status %s", i, res, want)
		}
	}
	info, err := x.inspector.GetTaskInfo(queue.QueueAgentCommands, queue.SecurityCheckNowTaskID(x.host))
	if err != nil {
		t.Fatal(err)
	}
	if info.Type != queue.TypeSecurityCheckNow {
		t.Errorf("task type %q", info.Type)
	}
	a := x.lastAudit(t)
	if a.Event != auditEventSecurityCheckNow || !a.Success || a.Details["host_id"] != x.host {
		t.Errorf("audit %+v", a)
	}

	// A dead (archived) request does not block a new one.
	if err := x.inspector.ArchiveTask(queue.QueueAgentCommands, queue.SecurityCheckNowTaskID(x.host)); err != nil {
		t.Fatal(err)
	}
	w := do(r, http.MethodPost, path, "", nil)
	var res CheckNowResult
	_ = json.Unmarshal(w.Body.Bytes(), &res)
	if res.Status != checkNowQueued {
		t.Errorf("after archive: %+v", res)
	}
}

func TestSecurityCheckNowRefusals(t *testing.T) {
	x := newCheckNowHarness(t)
	r := x.checkRouter("admin")
	cases := []struct {
		path string
		want int
	}{
		{"/hosts/" + x.disabled + "/security/check-now", http.StatusConflict},
		{"/hosts/" + uuid.NewString() + "/security/check-now", http.StatusNotFound},
	}
	for _, c := range cases {
		if w := do(r, http.MethodPost, c.path, "", nil); w.Code != c.want {
			t.Errorf("%s: %d, want %d", c.path, w.Code, c.want)
		}
	}
	for _, body := range []string{`{}`, `{"host_ids":[]}`, `{"all":true,"host_ids":["a"]}`, `not json`} {
		if w := do(r, http.MethodPost, "/security/check-now", body, nil); w.Code != http.StatusBadRequest {
			t.Errorf("body %s: %d, want 400", body, w.Code)
		}
	}
	for _, role := range []string{"readonly", ""} {
		w := do(x.checkRouter(role), http.MethodPost, "/hosts/"+x.host+"/security/check-now", "", nil)
		if w.Code != http.StatusForbidden && w.Code != http.StatusUnauthorized {
			t.Errorf("role %q: %d", role, w.Code)
		}
	}
	x.h.checkNow = nil
	if w := do(r, http.MethodPost, "/hosts/"+x.host+"/security/check-now", "", nil); w.Code != http.StatusServiceUnavailable {
		t.Errorf("without a queue: %d", w.Code)
	}
}

func TestSecurityCheckNowBulk(t *testing.T) {
	x := newCheckNowHarness(t)
	r := x.checkRouter("admin")
	unknown := uuid.NewString()
	body, _ := json.Marshal(map[string]any{"host_ids": []string{x.host, x.offline, x.disabled, unknown, x.host}})
	w := do(r, http.MethodPost, "/security/check-now", string(body), nil)
	if w.Code != http.StatusOK {
		t.Fatalf("%d %s", w.Code, w.Body.String())
	}
	var out struct {
		Results []CheckNowResult `json:"results"`
		Skipped []string         `json:"skipped"`
		Queued  int              `json:"queued"`
		Offline int              `json:"offline"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	got := map[string]string{}
	for _, res := range out.Results {
		got[res.HostID] = res.Status
	}
	if len(out.Results) != 2 || got[x.host] != checkNowQueued || got[x.offline] != checkNowOffline {
		t.Errorf("results %+v", out.Results)
	}
	slices.Sort(out.Skipped)
	wantSkipped := []string{x.disabled, unknown}
	slices.Sort(wantSkipped)
	if !slices.Equal(out.Skipped, wantSkipped) || out.Queued != 1 || out.Offline != 1 {
		t.Errorf("skipped %v queued %d offline %d", out.Skipped, out.Queued, out.Offline)
	}
	a := x.lastAudit(t)
	if a.Event != auditEventSecurityCheckNow || a.Details["queued"] != float64(1) || a.Details["skipped"] != float64(2) {
		t.Errorf("audit %+v", a)
	}

	// all: every watchdog host, ours included; the disabled one is not.
	w = do(r, http.MethodPost, "/security/check-now", `{"all":true}`, nil)
	out.Results = nil
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	ids := map[string]string{}
	for _, res := range out.Results {
		ids[res.HostID] = res.Status
	}
	if ids[x.host] != checkNowAlreadyQueued || ids[x.offline] != checkNowOffline {
		t.Errorf("all: %+v", out.Results)
	}
	if _, ok := ids[x.disabled]; ok {
		t.Error("all included a host with monitoring off")
	}
}

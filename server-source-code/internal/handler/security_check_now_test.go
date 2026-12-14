package handler

import (
	"context"
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/PatchMon/PatchMon/server-source-code/internal/middleware"
	"github.com/PatchMon/PatchMon/server-source-code/internal/queue"
	"github.com/PatchMon/PatchMon/server-source-code/internal/store"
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
	// Agents new enough to run check-now, unless a test says otherwise.
	if _, err := x.d.Exec(ctx, `UPDATE hosts SET agent_version = $2 WHERE id = ANY($1)`,
		[]string{x.host, offline, disabled}, store.MinSecurityCheckNowAgentVersion); err != nil {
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

func (x *checkNowHarness) setAgentVersion(t *testing.T, host string, v any) {
	t.Helper()
	if _, err := x.d.Exec(context.Background(), `UPDATE hosts SET agent_version = $2 WHERE id = $1`, host, v); err != nil {
		t.Fatal(err)
	}
}

// An old agent ignores the request, so nothing is queued and the answer says
// why, even when the agent is online.
func TestSecurityCheckNowUnsupportedAgent(t *testing.T) {
	x := newCheckNowHarness(t)
	r := x.checkRouter("admin")
	path := "/hosts/" + x.host + "/security/check-now"
	for _, v := range []any{"2.1.20", nil} {
		x.setAgentVersion(t, x.host, v)
		w := do(r, http.MethodPost, path, "", nil)
		if w.Code != http.StatusOK {
			t.Fatalf("version %v: %d %s", v, w.Code, w.Body.String())
		}
		var res CheckNowResult
		_ = json.Unmarshal(w.Body.Bytes(), &res)
		if res.Status != checkNowUnsupported || res.HostID != x.host {
			t.Fatalf("version %v: %+v", v, res)
		}
		if _, err := x.inspector.GetTaskInfo(queue.QueueAgentCommands, queue.SecurityCheckNowTaskID(x.host)); err == nil {
			t.Fatalf("version %v: a request was queued for an agent that cannot run it", v)
		}
		a := x.lastAudit(t)
		if a.Event != auditEventSecurityCheckNow || a.Success || a.Details["status"] != checkNowUnsupported {
			t.Errorf("version %v: audit %+v", v, a)
		}
	}

	// Updated: the same host queues again.
	x.setAgentVersion(t, x.host, "v"+store.MinSecurityCheckNowAgentVersion)
	w := do(r, http.MethodPost, path, "", nil)
	var res CheckNowResult
	_ = json.Unmarshal(w.Body.Bytes(), &res)
	if res.Status != checkNowQueued {
		t.Fatalf("after update: %+v", res)
	}
}

func TestSecurityCheckNowBulkCountsUnsupported(t *testing.T) {
	x := newCheckNowHarness(t)
	r := x.checkRouter("admin")
	// The offline host is also old: old wins, since asking it would do nothing
	// even once it is back.
	x.setAgentVersion(t, x.offline, "2.0.0")
	body, _ := json.Marshal(map[string]any{"host_ids": []string{x.host, x.offline}})
	w := do(r, http.MethodPost, "/security/check-now", string(body), nil)
	if w.Code != http.StatusOK {
		t.Fatalf("%d %s", w.Code, w.Body.String())
	}
	var out struct {
		Results     []CheckNowResult `json:"results"`
		Queued      int              `json:"queued"`
		Offline     int              `json:"offline"`
		Unsupported int              `json:"unsupported"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, res := range out.Results {
		got[res.HostID] = res.Status
	}
	if got[x.host] != checkNowQueued || got[x.offline] != checkNowUnsupported || out.Queued != 1 || out.Offline != 0 || out.Unsupported != 1 {
		t.Fatalf("%+v", out)
	}
	a := x.lastAudit(t)
	if a.Details["unsupported"] != float64(1) || a.Details["queued"] != float64(1) || a.Details["offline"] != float64(0) {
		t.Errorf("audit %+v", a)
	}
}

// The summary says, per host, whether check-now can work right now.
func TestSecuritySummaryCheckNowFields(t *testing.T) {
	x := newCheckNowHarness(t)
	old := "sec-" + uuid.NewString()
	ctx := context.Background()
	if _, err := x.d.Exec(ctx, `INSERT INTO hosts (id, friendly_name, os_type, os_version, updated_at, api_id, api_key, security_enabled, agent_version)
		VALUES ($1, $1, 'linux', '1', now(), $1, 'key-' || $1, true, '2.1.20')`, old); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = x.d.Exec(ctx, `DELETE FROM hosts WHERE id = $1`, old) })

	read := func() (map[string]store.FleetSecurityHost, string) {
		t.Helper()
		w := do(x.router("readonly"), http.MethodGet, "/security/summary?days=7", "", nil)
		if w.Code != http.StatusOK {
			t.Fatalf("%d %s", w.Code, w.Body.String())
		}
		var sum store.FleetSecuritySummary
		if err := json.Unmarshal(w.Body.Bytes(), &sum); err != nil {
			t.Fatal(err)
		}
		hosts := map[string]store.FleetSecurityHost{}
		for _, h := range sum.Hosts {
			hosts[h.HostID] = h
		}
		return hosts, w.Body.String()
	}
	hosts, raw := read()
	want := map[string][2]bool{ // online, supported
		x.host:    {true, true},
		x.offline: {false, true},
		old:       {false, false},
	}
	for id, w := range want {
		h, ok := hosts[id]
		if !ok || h.AgentOnline != w[0] || h.CheckNowSupported != w[1] {
			t.Errorf("host %s: %+v, want online %v supported %v", id, h, w[0], w[1])
		}
	}
	if _, ok := hosts[x.disabled]; ok {
		t.Error("summary lists a host with monitoring off")
	}
	for _, field := range []string{`"agent_online"`, `"check_now_supported"`} {
		if !strings.Contains(raw, field) {
			t.Errorf("summary has no %s", field)
		}
	}
	if strings.Contains(raw, "api_id") || strings.Contains(raw, "ApiID") {
		t.Error("summary sends the agent api id")
	}

	// Without the queue nothing is known to be online.
	x.h.checkNow = nil
	hosts, _ = read()
	if hosts[x.host].AgentOnline {
		t.Error("online without a connection view")
	}
}

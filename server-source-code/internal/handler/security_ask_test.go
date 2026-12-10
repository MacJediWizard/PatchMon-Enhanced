package handler

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"testing"

	"github.com/PatchMon/PatchMon/server-source-code/internal/ai"
	"github.com/PatchMon/PatchMon/server-source-code/internal/ai/insights"
	hostctx "github.com/PatchMon/PatchMon/server-source-code/internal/context"
	"github.com/PatchMon/PatchMon/server-source-code/internal/models"
	"github.com/PatchMon/PatchMon/server-source-code/internal/notifications"
	"github.com/PatchMon/PatchMon/server-source-code/internal/queue"
	"github.com/PatchMon/PatchMon/server-source-code/internal/security/askcat"
	"github.com/hibiken/asynq"
	"github.com/redis/go-redis/v9"
)

// askGen is a provider that records every request and replies in turn.
type askGen struct {
	mu    sync.Mutex
	reply string
	reqs  []ai.Request
}

func (g *askGen) Generate(_ context.Context, _ *models.Settings, req ai.Request) (ai.Result, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.reqs = append(g.reqs, req)
	return ai.Result{Text: g.reply, PromptTokens: 10, CompletionTokens: 5, Provider: "openai", Model: "m"}, nil
}

func (g *askGen) calls() int {
	g.mu.Lock()
	defer g.mu.Unlock()
	return len(g.reqs)
}

func (e *secAIEnv) askOn() {
	e.t.Helper()
	e.sql(`UPDATE settings SET ai_enabled = true, ai_provider = 'openai', ai_api_key = 'stored', ai_insights_enabled = true, ai_security_ask_enabled = true`)
}

func (e *secAIEnv) rdb() *hostctx.RedisResolver {
	c := redis.NewClient(&redis.Options{Addr: e.mr.Addr()})
	e.t.Cleanup(func() { _ = c.Close() })
	return &hostctx.RedisResolver{Default: c}
}

// newAskEnv is the security AI env with the real AI insights queue in front
// of a recording provider, so aliasing, caching and the pick are real.
func newAskEnv(t *testing.T) (*secAIEnv, *askGen) {
	t.Helper()
	e := newSecAIEnv(t)
	c := e.rdb().Default
	client := asynq.NewClientFromRedisClient(c)
	gen := &askGen{}
	a := queue.NewAIInsights(e.d, nil, c, client, notifications.NewEmitter(client, c, nil), gen, slog.New(slog.NewTextHandler(io.Discard, nil)))
	e.h.WithAdvisor(a)
	e.askOn()
	return e, gen
}

func askBody(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func (e *secAIEnv) interpret(question, hostID string) *map[string]any {
	e.t.Helper()
	body := map[string]any{"question": question}
	if hostID != "" {
		body["host_id"] = hostID
	}
	rec := e.req(e.h.AskInterpret, "POST", "/security/ask/interpret", askBody(e.t, body), nil, nil)
	if rec.Code != http.StatusOK {
		e.t.Fatalf("interpret %q: %d %s", question, rec.Code, rec.Body.String())
	}
	v := decode[map[string]any](e.t, rec)
	return &v
}

func TestAskCatalogueWorksWithAIOff(t *testing.T) {
	e := newSecAIEnv(t)
	rec := e.req(e.sec.AskCatalogue, "GET", "/security/ask/catalogue", "", nil, nil)
	v := decode[struct {
		Version     string            `json:"version"`
		AIAvailable bool              `json:"ai_available"`
		Queries     []json.RawMessage `json:"queries"`
	}](t, rec)
	if rec.Code != http.StatusOK || v.AIAvailable || len(v.Queries) != 24 || v.Version != askcat.Version {
		t.Fatalf("%d %+v", rec.Code, v)
	}
}

func TestAskCatalogueAIAvailableNeedsInsightsAndConfigured(t *testing.T) {
	e := newSecAIEnv(t)
	available := func(mod func(context.Context) context.Context) bool {
		rec := e.req(e.sec.AskCatalogue, "GET", "/", "", nil, mod)
		return decode[map[string]any](t, rec)["ai_available"] == true
	}
	e.askOn()
	if !available(nil) {
		t.Fatal("not available with everything on")
	}
	if available(asToken) || available(noAIModule) {
		t.Error("available to a token or without the ai module")
	}
	e.sql(`UPDATE settings SET ai_insights_enabled = false`)
	if available(nil) {
		t.Error("available with insights off")
	}
	e.sql(`UPDATE settings SET ai_insights_enabled = true, ai_api_key = ''`)
	if available(nil) {
		t.Error("available with no provider configured")
	}
	e.sql(`UPDATE settings SET ai_api_key = 'stored', ai_security_ask_enabled = false`)
	if available(nil) {
		t.Error("available with Questions off")
	}
}

func TestAskRunWorksWithAIOff(t *testing.T) {
	e := newSecAIEnv(t)
	e.sql(`INSERT INTO host_security_listeners (host_id, proto, addr, port, proc) VALUES ('h1', 'tcp', '0.0.0.0', 22, 'sshd')`)
	rec := e.req(e.sec.AskRun, "POST", "/", `{"query_id":"listeners_on_port","params":{"port":22}}`, nil, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("%d %s", rec.Code, rec.Body.String())
	}
	v := decode[map[string]any](t, rec)
	rows, _ := v["rows"].([]any)
	if len(rows) != 1 || !strings.Contains(rec.Body.String(), `"host_id":"h1"`) {
		t.Fatalf("rows %s", rec.Body.String())
	}
	if e.adv.asks+e.adv.explain+e.adv.story+e.adv.hints+e.adv.note != 0 {
		t.Fatalf("advisor called %+v", e.adv)
	}
	// A token runs it too.
	if rec := e.req(e.sec.AskRun, "POST", "/", `{"query_id":"listeners_on_port","params":{"port":22}}`, nil, asToken); rec.Code != http.StatusOK {
		t.Fatalf("token: %d", rec.Code)
	}
}

func TestAskRunUnknownQuery400(t *testing.T) {
	e := newSecAIEnv(t)
	rec := e.req(e.sec.AskRun, "POST", "/", `{"query_id":"drop_hosts","params":{}}`, nil, nil)
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "unknown query") || strings.Contains(rec.Body.String(), "drop_hosts") {
		t.Fatalf("%d %s", rec.Code, rec.Body.String())
	}
}

func TestAskRunInvalidParam400(t *testing.T) {
	e := newSecAIEnv(t)
	for _, body := range []string{
		`{"query_id":"listeners_on_port","params":{"port":70000}}`,
		`{"query_id":"listeners_on_port","params":{"port":"22"}}`,
		`{"query_id":"pending_package","params":{"package":"nginx'; DROP TABLE hosts;--"}}`,
		`{"query_id":"listeners_on_port","params":{"port":22,"sql":"x"}}`,
		`{"query_id":"listeners_on_port","params":{"port":22},"extra":1}`,
		`{"query_id":"listeners_on_port","params":{}}`,
		`not json`,
	} {
		rec := e.req(e.sec.AskRun, "POST", "/", body, nil, nil)
		if rec.Code != http.StatusBadRequest {
			t.Errorf("%s: %d", body, rec.Code)
		}
		if s := rec.Body.String(); strings.Contains(s, "DROP") || strings.Contains(s, "70000") || strings.Contains(s, `"sql"`) {
			t.Errorf("%s: echoes input %s", body, s)
		}
	}
	rec := e.req(e.sec.AskRun, "POST", "/", `{"query_id":"listeners_on_port","params":{"port":70000}}`, nil, nil)
	if v := decode[map[string]string](t, rec); v["error"] != "invalid parameter" || v["param"] != "port" || v["reason"] == "" {
		t.Fatalf("%v", v)
	}
}

func TestAskRunBodyTooLarge400(t *testing.T) {
	e := newSecAIEnv(t)
	body := `{"query_id":"listeners_by_program","params":{"program":"` + strings.Repeat("a", 5000) + `"}}`
	if rec := e.req(e.sec.AskRun, "POST", "/", body, nil, nil); rec.Code != http.StatusBadRequest {
		t.Fatalf("%d", rec.Code)
	}
}

func TestAskRunRateLimitedPerUserAndToken(t *testing.T) {
	e := newSecAIEnv(t)
	e.sec.WithRedis(e.rdb())
	const body = `{"query_id":"hosts_not_reporting","params":{}}`
	for i := range 30 {
		if rec := e.req(e.sec.AskRun, "POST", "/", body, nil, nil); rec.Code != http.StatusOK {
			t.Fatalf("user run %d: %d %s", i, rec.Code, rec.Body.String())
		}
	}
	if rec := e.req(e.sec.AskRun, "POST", "/", body, nil, nil); rec.Code != http.StatusTooManyRequests {
		t.Fatalf("user run 31: %d", rec.Code)
	}
	// A token has its own count, even when the user is the same.
	for i := range 30 {
		if rec := e.req(e.sec.AskRun, "POST", "/", body, nil, asToken); rec.Code != http.StatusOK {
			t.Fatalf("token run %d: %d", i, rec.Code)
		}
	}
	if rec := e.req(e.sec.AskRun, "POST", "/", body, nil, asToken); rec.Code != http.StatusTooManyRequests {
		t.Fatalf("token run 31: %d", rec.Code)
	}
	// Redis down: the run goes through.
	e.mr.Close()
	if rec := e.req(e.sec.AskRun, "POST", "/", body, nil, nil); rec.Code != http.StatusOK {
		t.Fatalf("redis down: %d", rec.Code)
	}
}

func TestAskInterpret409WhenOff(t *testing.T) {
	e := newSecAIEnv(t)
	rec := e.req(e.h.AskInterpret, "POST", "/", `{"question":"which hosts expose ssh?"}`, nil, nil)
	if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "Ask is turned off") {
		t.Fatalf("%d %s", rec.Code, rec.Body.String())
	}
	if e.adv.asks != 1 || e.adv.gotQuestion != "which hosts expose ssh?" {
		t.Fatalf("advisor %d %q", e.adv.asks, e.adv.gotQuestion)
	}
}

func TestAskInterpretNoAIForToken(t *testing.T) {
	e := newSecAIEnv(t)
	for _, mod := range []func(context.Context) context.Context{asToken, noAIModule} {
		if rec := e.req(e.h.AskInterpret, "POST", "/", `{"question":"which hosts expose ssh?"}`, nil, mod); rec.Code != http.StatusForbidden {
			t.Fatalf("%d", rec.Code)
		}
	}
	if e.adv.asks != 0 {
		t.Fatal("advisor called for a token")
	}
}

func TestAskInterpretQuestionTooLong400(t *testing.T) {
	e := newSecAIEnv(t)
	for _, q := range []string{"", "   ", strings.Repeat("é", 301)} {
		if rec := e.req(e.h.AskInterpret, "POST", "/", askBody(t, map[string]string{"question": q}), nil, nil); rec.Code != http.StatusBadRequest {
			t.Errorf("%d runes: %d", len([]rune(q)), rec.Code)
		}
	}
	if rec := e.req(e.h.AskInterpret, "POST", "/", `{"question":"x","sql":"y"}`, nil, nil); rec.Code != http.StatusBadRequest {
		t.Errorf("unknown field: %d", rec.Code)
	}
	if e.adv.asks != 0 {
		t.Fatal("advisor called for a bad question")
	}
	// 300 runes is fine (then 409, since the fake is off).
	if rec := e.req(e.h.AskInterpret, "POST", "/", askBody(t, map[string]string{"question": strings.Repeat("é", 300)}), nil, nil); rec.Code != http.StatusConflict {
		t.Errorf("300 runes: %d", rec.Code)
	}
}

func TestAskInterpretNeverReturnsRows(t *testing.T) {
	e := newSecAIEnv(t)
	e.sql(`INSERT INTO host_security_listeners (host_id, proto, addr, port, proc) VALUES ('h1', 'tcp', '0.0.0.0', 22, 'zz-row-marker')`)
	pick := &insights.Output{Items: []insights.Item{}, Query: &insights.QueryPick{QueryID: "listeners_on_port", Params: map[string]any{"port": 22}}}
	for _, run := range []insights.Run{
		{Status: insights.StatusOK, Output: pick},
		{Status: insights.StatusOK, Output: &insights.Output{Items: []insights.Item{}}},
		{Status: insights.StatusDropped, Error: "unknown query"},
		{Status: insights.StatusFailed, Error: "provider error"},
		{Status: insights.StatusBudget},
		{Status: insights.StatusDisabled},
	} {
		e.adv.ask = &insights.AskInterpretation{Run: &run}
		rec := e.req(e.h.AskInterpret, "POST", "/", `{"question":"which hosts listen on 22"}`, nil, nil)
		v := decode[map[string]json.RawMessage](t, rec)
		if rec.Code != http.StatusOK {
			t.Fatalf("%s: %d", run.Status, rec.Code)
		}
		if _, ok := v["rows"]; ok {
			t.Errorf("%s: has rows", run.Status)
		}
		if _, ok := v["run"]; ok {
			t.Errorf("%s: has run", run.Status)
		}
		if _, ok := v["ai_run"]; !ok {
			t.Errorf("%s: no ai_run", run.Status)
		}
		// Nothing was run: no row value reaches the response.
		if strings.Contains(rec.Body.String(), "zz-row-marker") {
			t.Errorf("%s: response carries a row", run.Status)
		}
	}
}

func TestAskInterpretNotMappedMessage(t *testing.T) {
	e := newSecAIEnv(t)
	for _, c := range []struct {
		run            insights.Run
		reason, copyOf string
	}{
		{insights.Run{Status: insights.StatusDropped, Error: "unknown query"}, "not_mapped", askNotMappedCopy},
		{insights.Run{Status: insights.StatusOK, Output: &insights.Output{Items: []insights.Item{}}}, "not_mapped", askNotMappedCopy},
		{insights.Run{Status: insights.StatusBudget}, "budget", askBudgetCopy},
		{insights.Run{Status: insights.StatusFailed, Error: "provider error"}, "unavailable", askUnavailableCopy},
		{insights.Run{Status: insights.StatusDisabled}, "unavailable", askUnavailableCopy},
	} {
		run := c.run
		e.adv.ask = &insights.AskInterpretation{Run: &run}
		v := *e.interpret("which hosts listen on 22", "")
		if v["mapped"] != false || v["reason"] != c.reason || v["message"] != c.copyOf {
			t.Errorf("%s: %v", run.Status, v)
		}
		if _, ok := v["query"]; ok {
			t.Errorf("%s: has query", run.Status)
		}
	}
	if askNotMappedCopy != "PatchMon could not map this question to a saved query. Pick one below." {
		t.Error("copy changed")
	}
}

func TestAskInterpretHostIDInjected(t *testing.T) {
	e, gen := newAskEnv(t)
	e.sql(`INSERT INTO host_groups (id, name, updated_at) VALUES ('g1', 'Production', now())`)

	gen.reply = `{"query_id":"ssh_keys_on_host","params":{}}`
	v := *e.interpret("which ssh keys are on this host", "h1")
	q, _ := v["query"].(map[string]any)
	params, _ := q["params"].(map[string]any)
	if v["mapped"] != true || params["host"] != "h1" {
		t.Fatalf("%v", v)
	}
	if names, _ := q["host_names"].(map[string]any); names["h1"] != "web1" {
		t.Errorf("host_names %v", q["host_names"])
	}
	if w, _ := q["words"].(string); !strings.Contains(w, "web1") {
		t.Errorf("words %q", w)
	}

	gen.reply = `{"query_id":"events_open","params":{"group":"group_01"}}`
	v = *e.interpret("open alerts in Production", "h1")
	q, _ = v["query"].(map[string]any)
	params, _ = q["params"].(map[string]any)
	if v["mapped"] != true || params["host"] != "h1" || params["group"] != nil {
		t.Fatalf("%v", v)
	}
	// The group the question named is now unused.
	if um, _ := q["unused_mentions"].([]any); len(um) != 1 || um[0] != "Production" {
		t.Errorf("unused %v", q["unused_mentions"])
	}

	// Without the Host tab the same group pick stands, and a missing
	// required host is not mapped.
	v = *e.interpret("open alerts in Production", "")
	q, _ = v["query"].(map[string]any)
	params, _ = q["params"].(map[string]any)
	if params["group"] != "g1" || params["host"] != nil {
		t.Fatalf("%v", v)
	}
	gen.reply = `{"query_id":"ssh_keys_on_host","params":{}}`
	if v := *e.interpret("which ssh keys exist", ""); v["mapped"] != false || v["reason"] != "not_mapped" {
		t.Fatalf("%v", v)
	}

	// PatchMon has no per-user host list, so out of scope is a host that
	// does not exist.
	calls := gen.calls()
	if rec := e.req(e.h.AskInterpret, "POST", "/", `{"question":"keys","host_id":"nope"}`, nil, nil); rec.Code != http.StatusNotFound {
		t.Fatalf("%d", rec.Code)
	}
	if gen.calls() != calls {
		t.Fatal("provider called for a missing host")
	}
}

func TestAskInterpretUnusedMentions(t *testing.T) {
	e, gen := newAskEnv(t)
	gen.reply = `{"query_id":"listeners_on_port","params":{"port":3306}}`
	v := *e.interpret("is web1 listening on 3306", "")
	q, _ := v["query"].(map[string]any)
	if um, _ := q["unused_mentions"].([]any); len(um) != 1 || um[0] != "web1" {
		t.Fatalf("unused %v", v)
	}
	gen.reply = `{"query_id":"listeners_on_port","params":{"port":3306,"host":"host_01"}}`
	v = *e.interpret("is web1 listening on port 3306", "")
	q, _ = v["query"].(map[string]any)
	um, ok := q["unused_mentions"].([]any)
	if !ok || len(um) != 0 {
		t.Fatalf("unused %v", v)
	}
	if params, _ := q["params"].(map[string]any); params["host"] != "h1" {
		t.Fatalf("params %v", q["params"])
	}
}

func TestAskResultsNeverSentToProvider(t *testing.T) {
	e, gen := newAskEnv(t)
	e.sql(`INSERT INTO host_security_listeners (host_id, proto, addr, port, proc) VALUES
		('h1', 'tcp', '0.0.0.0', 22, 'zz-marker-nginx'), ('h2', 'tcp', '10.9.8.7', 22, 'zz-marker-nginx')`)
	e.sql(`INSERT INTO host_security_peers (host_id, exe, comm, raddr, rport, last_seen) VALUES ('h2', '/usr/bin/zz-marker-nginx', 'zz-marker-nginx', '10.7.7.7', 443, now())`)
	gen.reply = `{"query_id":"listeners_on_port","params":{"port":22}}`
	v := *e.interpret("which hosts listen on 22", "")
	q, _ := v["query"].(map[string]any)
	if v["mapped"] != true {
		t.Fatalf("%v", v)
	}
	body := askBody(t, map[string]any{"query_id": q["query_id"], "params": q["params"]})
	rec := e.req(e.sec.AskRun, "POST", "/", body, nil, nil)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "zz-marker-nginx") || !strings.Contains(rec.Body.String(), "web2") {
		t.Fatalf("run %d %s", rec.Code, rec.Body.String())
	}
	if gen.calls() != 1 {
		t.Fatalf("provider calls %d", gen.calls())
	}
	for _, r := range gen.reqs {
		all := fmt.Sprintf("%s\n%s", r.System, r.User)
		for _, bad := range []string{"zz-marker-nginx", "web2", "10.9.8.7", "10.7.7.7", "0.0.0.0"} {
			if strings.Contains(all, bad) {
				t.Errorf("provider saw %q", bad)
			}
		}
	}
}

func TestAskInterpretRateLimited429(t *testing.T) {
	e := newSecAIEnv(t)
	for i := range 30 {
		if rec := e.req(e.h.AskInterpret, "POST", "/", `{"question":"which hosts expose ssh?"}`, nil, nil); rec.Code != http.StatusConflict {
			t.Fatalf("call %d: %d", i, rec.Code)
		}
	}
	if rec := e.req(e.h.AskInterpret, "POST", "/", `{"question":"which hosts expose ssh?"}`, nil, nil); rec.Code != http.StatusTooManyRequests {
		t.Fatalf("call 31: %d", rec.Code)
	}
	if e.adv.asks != 30 {
		t.Fatalf("advisor calls %d", e.adv.asks)
	}
}

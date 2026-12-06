package handler

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/PatchMon/PatchMon/server-source-code/internal/ai/insights"
	hostctx "github.com/PatchMon/PatchMon/server-source-code/internal/context"
	"github.com/PatchMon/PatchMon/server-source-code/internal/database"
	"github.com/PatchMon/PatchMon/server-source-code/internal/middleware"
	"github.com/PatchMon/PatchMon/server-source-code/internal/pgtest"
	"github.com/PatchMon/PatchMon/server-source-code/internal/store"
	"github.com/alicebob/miniredis/v2"
	"github.com/go-chi/chi/v5"
	"github.com/redis/go-redis/v9"
)

type fakeBriefer struct {
	run   *insights.Run
	calls int
	got   *store.SecurityBrief
	subj  [2]string
}

func (f *fakeBriefer) Brief(_ context.Context, _ *database.DB, _ string, b *store.SecurityBrief, subjectType, subjectID string) *insights.Run {
	f.calls++
	f.got = b
	f.subj = [2]string{subjectType, subjectID}
	return f.run
}

type aiTestEnv struct {
	t   *testing.T
	ctx context.Context
	d   *database.DB
	h   *AIHandler
	br  *fakeBriefer
	mr  *miniredis.Miniredis
}

func newAITestEnv(t *testing.T) *aiTestEnv {
	t.Helper()
	ctx := context.Background()
	d := pgtest.OpenEmpty(t)
	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	t.Cleanup(func() { _ = rdb.Close() })
	br := &fakeBriefer{}
	h := NewAIHandler(store.NewSettingsStore(d), nil, nil, &hostctx.RedisResolver{Default: rdb}).
		WithInsights(store.NewAIInsightsStore(d), store.NewSecurityStore(d), d, br)
	return &aiTestEnv{t: t, ctx: ctx, d: d, h: h, br: br, mr: mr}
}

func (e *aiTestEnv) sql(q string, args ...any) {
	e.t.Helper()
	if _, err := e.d.Exec(e.ctx, q, args...); err != nil {
		e.t.Fatal(err)
	}
}

// call runs a handler as user u1, with an optional {id} route value.
func (e *aiTestEnv) call(fn http.HandlerFunc, method, target, body, id string) *httptest.ResponseRecorder {
	e.t.Helper()
	ctx := context.WithValue(e.ctx, middleware.UserIDKey, "u1")
	if id != "" {
		rc := chi.NewRouteContext()
		rc.URLParams.Add("id", id)
		ctx = context.WithValue(ctx, chi.RouteCtxKey, rc)
	}
	var req *http.Request
	if body == "" {
		req = httptest.NewRequest(method, target, nil)
	} else {
		req = httptest.NewRequest(method, target, strings.NewReader(body))
	}
	rec := httptest.NewRecorder()
	fn(rec, req.WithContext(ctx))
	return rec
}

func decode[T any](t *testing.T, rec *httptest.ResponseRecorder) T {
	t.Helper()
	var v T
	if err := json.Unmarshal(rec.Body.Bytes(), &v); err != nil {
		t.Fatalf("body %s: %v", rec.Body.String(), err)
	}
	return v
}

func TestAIListRuns(t *testing.T) {
	e := newAITestEnv(t)
	e.sql(`INSERT INTO ai_runs (id, feature, status, subject_type, subject_id, output) VALUES
		('r1', 'triage', 'ok', 'host', 'h1', '{"items":[]}'), ('r2', 'brief', 'failed', 'brief', 'u1', NULL)`)

	for _, q := range []string{"feature=nope", "status=nope", "subject_type=nope", "subject_id=" + strings.Repeat("x", 65), "limit=0", "limit=201", "limit=abc"} {
		if rec := e.call(e.h.ListRuns, http.MethodGet, "/ai/runs?"+q, "", ""); rec.Code != http.StatusBadRequest {
			t.Errorf("%s: status %d, want 400", q, rec.Code)
		}
	}
	rec := e.call(e.h.ListRuns, http.MethodGet, "/ai/runs?feature=triage&subject_type=host&subject_id=h1&limit=5", "", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d: %s", rec.Code, rec.Body.String())
	}
	got := decode[struct{ Runs []store.AIRunView }](t, rec)
	if len(got.Runs) != 1 || got.Runs[0].ID != "r1" {
		t.Fatalf("runs: %+v", got.Runs)
	}
	if !strings.Contains(rec.Body.String(), `"output":{"items":[]}`) {
		t.Errorf("output not sent as JSON: %s", rec.Body.String())
	}
}

func TestAIUsage(t *testing.T) {
	e := newAITestEnv(t)
	e.sql(`UPDATE settings SET ai_daily_token_budget = 50000`)
	e.sql(`INSERT INTO ai_runs (id, feature, status, prompt_tokens, completion_tokens) VALUES ('r1', 'triage', 'ok', 100, 20)`)
	rec := e.call(e.h.GetUsage, http.MethodGet, "/ai/usage", "", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d: %s", rec.Code, rec.Body.String())
	}
	got := decode[struct {
		DailyTokenBudget int                 `json:"daily_token_budget"`
		Last24h          []store.AIRunTotals `json:"last_24h"`
		Budget           []json.RawMessage   `json:"budget"`
	}](t, rec)
	if got.DailyTokenBudget != 50000 || len(got.Last24h) != 1 || got.Last24h[0].PromptTokens != 100 || len(got.Budget) == 0 {
		t.Fatalf("usage: %s", rec.Body.String())
	}
}

func TestAISecurityReviews(t *testing.T) {
	e := newAITestEnv(t)
	e.sql(`INSERT INTO users (id, username, email, role, updated_at) VALUES ('u1', 'u1', 'u1@example.test', 'admin', now())`)
	e.sql(`INSERT INTO hosts (id, friendly_name, os_type, os_version, updated_at, api_id, api_key) VALUES ('h1', 'web1', 'linux', '1', now(), 'a1', 'k1')`)
	e.sql(`INSERT INTO ai_runs (id, feature, status) VALUES ('r1', 'review', 'ok')`)
	e.sql(`INSERT INTO security_ai_reviews (id, host_id, run_id, observation) VALUES ('v1', 'h1', 'r1', 'odd listener')`)

	if rec := e.call(e.h.ListSecurityReviews, http.MethodGet, "/security/ai-reviews?limit=999", "", ""); rec.Code != http.StatusBadRequest {
		t.Errorf("bad limit: %d", rec.Code)
	}
	rec := e.call(e.h.ListSecurityReviews, http.MethodGet, "/security/ai-reviews", "", "")
	list := decode[struct{ Reviews []store.SecurityAIReviewView }](t, rec)
	if len(list.Reviews) != 1 || list.Reviews[0].HostName != "web1" {
		t.Fatalf("reviews: %s", rec.Body.String())
	}

	if rec := e.call(e.h.DismissSecurityReview, http.MethodPost, "/", "", "v1"); rec.Code != http.StatusOK {
		t.Fatalf("dismiss: %d %s", rec.Code, rec.Body.String())
	}
	if rec := e.call(e.h.DismissSecurityReview, http.MethodPost, "/", "", "v1"); rec.Code != http.StatusNotFound {
		t.Errorf("second dismiss: %d", rec.Code)
	}
	if rec := e.call(e.h.DismissSecurityReview, http.MethodPost, "/", "", "missing"); rec.Code != http.StatusNotFound {
		t.Errorf("missing: %d", rec.Code)
	}
	rec = e.call(e.h.ListSecurityReviews, http.MethodGet, "/security/ai-reviews", "", "")
	if list := decode[struct{ Reviews []store.SecurityAIReviewView }](t, rec); len(list.Reviews) != 0 {
		t.Errorf("dismissed still listed: %s", rec.Body.String())
	}
	rec = e.call(e.h.ListSecurityReviews, http.MethodGet, "/security/ai-reviews?include_dismissed=true", "", "")
	list = decode[struct{ Reviews []store.SecurityAIReviewView }](t, rec)
	if len(list.Reviews) != 1 || list.Reviews[0].DismissedBy == nil || *list.Reviews[0].DismissedBy != "u1" {
		t.Errorf("with dismissed: %s", rec.Body.String())
	}
}

func TestAIBriefNow(t *testing.T) {
	e := newAITestEnv(t)
	for _, body := range []string{`{"hours":-1}`, `{"hours":169}`, `not json`} {
		if rec := e.call(e.h.BriefNow, http.MethodPost, "/", body, ""); rec.Code != http.StatusBadRequest {
			t.Errorf("%s: %d, want 400", body, rec.Code)
		}
	}
	// No watched hosts: the model is not called.
	if rec := e.call(e.h.BriefNow, http.MethodPost, "/", "", ""); rec.Code != http.StatusConflict || e.br.calls != 0 {
		t.Fatalf("no hosts: %d, calls %d", rec.Code, e.br.calls)
	}

	e.sql(`INSERT INTO hosts (id, friendly_name, os_type, os_version, updated_at, api_id, api_key, security_enabled) VALUES ('h1', 'web1', 'linux', '1', now(), 'a1', 'k1', true)`)
	e.sql(`INSERT INTO host_security_state (host_id, last_report_at, sample_count, phase, posture) VALUES ('h1', now(), 60, 'learned', 'HEALTHY')`)
	// Brief turned off in settings: the briefer gives no run.
	if rec := e.call(e.h.BriefNow, http.MethodPost, "/", `{"hours":6}`, ""); rec.Code != http.StatusConflict || e.br.calls != 1 {
		t.Fatalf("brief off: %d, calls %d", rec.Code, e.br.calls)
	}
	if e.br.got.Hours != 6 || e.br.subj != [2]string{insights.SubjectBrief, "u1"} {
		t.Errorf("briefer got %d hours, subject %v", e.br.got.Hours, e.br.subj)
	}

	e.br.run = &insights.Run{ID: "run1", Feature: insights.FeatureBrief, Status: insights.StatusOK, SubjectType: insights.SubjectBrief, SubjectID: "u1",
		Output: &insights.Output{Items: []insights.Item{{Text: "All quiet.", CitedIDs: []string{"summary"}}}}}
	rec := e.call(e.h.BriefNow, http.MethodPost, "/", "", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("brief: %d %s", rec.Code, rec.Body.String())
	}
	got := decode[struct {
		Run   store.AIRunView
		Hours int
	}](t, rec)
	if got.Hours != 24 || got.Run.ID != "run1" || got.Run.SubjectID == nil || !strings.Contains(string(got.Run.Output), "All quiet.") {
		t.Fatalf("response: %s", rec.Body.String())
	}

	// No briefer (no Redis or queue): brief now is off.
	e.h.briefer = nil
	if rec := e.call(e.h.BriefNow, http.MethodPost, "/", "", ""); rec.Code != http.StatusConflict {
		t.Errorf("no briefer: %d", rec.Code)
	}
}

func TestAIBriefNowRateLimit(t *testing.T) {
	e := newAITestEnv(t)
	for range rateLimitMax {
		_ = e.call(e.h.BriefNow, http.MethodPost, "/", "", "")
	}
	if rec := e.call(e.h.BriefNow, http.MethodPost, "/", "", ""); rec.Code != http.StatusTooManyRequests {
		t.Fatalf("over the limit: %d", rec.Code)
	}
}

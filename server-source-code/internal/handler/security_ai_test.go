package handler

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/PatchMon/PatchMon/server-source-code/internal/ai"
	"github.com/PatchMon/PatchMon/server-source-code/internal/ai/insights"
	hostctx "github.com/PatchMon/PatchMon/server-source-code/internal/context"
	"github.com/PatchMon/PatchMon/server-source-code/internal/database"
	"github.com/PatchMon/PatchMon/server-source-code/internal/middleware"
	"github.com/PatchMon/PatchMon/server-source-code/internal/store"
	"github.com/go-chi/chi/v5"
)

type fakeAdvisor struct {
	run         *insights.Run
	cached      bool
	hints, note int
	gotDigest   string
}

func (f *fakeAdvisor) AcceptHint(_ context.Context, _ *database.DB, _ string, c *store.SecurityEventContext) (*insights.Run, bool) {
	f.hints++
	f.gotDigest = c.Digest
	return f.run, f.cached
}

func (f *fakeAdvisor) PatchNote(_ context.Context, _ *database.DB, _ string, p *store.HostPatchPriority) (*insights.Run, bool) {
	f.note++
	f.gotDigest = p.Digest
	return f.run, f.cached
}

const outboundEvidence = `{"ip":"93.184.216.34","port":443,"proto":"tcp","comm":"curl","exe":"/usr/bin/curl","key":"curl:443","count":1}`

// secAIEnv is the AI test env plus a security handler that attaches AI runs.
type secAIEnv struct {
	*aiTestEnv
	sec *SecurityHandler
	adv *fakeAdvisor
}

func newSecAIEnv(t *testing.T) *secAIEnv {
	t.Helper()
	e := newAITestEnv(t)
	adv := &fakeAdvisor{}
	e.h.WithAdvisor(adv)
	sec := NewSecurityHandler(store.NewSecurityStore(e.d), store.NewHostsStore(e.d), store.NewReportStore(e.d)).
		WithAuditLog(store.NewAuditLogsStore(e.d)).
		WithAIRuns(store.NewAIInsightsStore(e.d), store.NewSettingsStore(e.d))
	e.sql(`INSERT INTO hosts (id, friendly_name, os_type, os_version, updated_at, api_id, api_key, security_enabled)
		VALUES ('h1', 'web1', 'linux', '1', now(), 'a1', 'k1', true), ('h2', 'web2', 'linux', '1', now(), 'a2', 'k2', true)`)
	e.sql(`INSERT INTO host_security_state (host_id, last_report_at, sample_count, phase, risk_score, posture) VALUES ('h1', now(), 60, 'learned', 25, 'HEALTHY')`)
	return &secAIEnv{aiTestEnv: e, sec: sec, adv: adv}
}

func (e *secAIEnv) aiOn(hints, notes bool) {
	e.t.Helper()
	e.sql(`UPDATE settings SET ai_enabled = true, ai_provider = 'openai', ai_api_key = 'stored', ai_insights_enabled = true,
		ai_accept_hints_enabled = $1, ai_patch_priority_enabled = $2`, hints, notes)
}

func (e *secAIEnv) event(id, typ, evidence string) {
	e.t.Helper()
	e.sql(`INSERT INTO host_security_events (id, host_id, type, severity, condition_key, evidence) VALUES ($1, 'h1', $2, 'warning', $1, $3::jsonb)`, id, typ, evidence)
}

// req runs fn as user u1 with route params; mod can change the context.
func (e *secAIEnv) req(fn http.HandlerFunc, method, target, body string, params map[string]string, mod func(context.Context) context.Context) *httptest.ResponseRecorder {
	e.t.Helper()
	ctx := context.WithValue(e.ctx, middleware.UserIDKey, "u1")
	rc := chi.NewRouteContext()
	for k, v := range params {
		rc.URLParams.Add(k, v)
	}
	ctx = context.WithValue(ctx, chi.RouteCtxKey, rc)
	if mod != nil {
		ctx = mod(ctx)
	}
	r := httptest.NewRequest(method, target, strings.NewReader(body))
	rec := httptest.NewRecorder()
	fn(rec, r.WithContext(ctx))
	return rec
}

func ev(host, id string) map[string]string { return map[string]string{"hostId": host, "eventId": id} }

func noAIModule(ctx context.Context) context.Context {
	m := "patching,compliance"
	return hostctx.WithEntry(ctx, &hostctx.Entry{Modules: &m})
}

func TestEventContextNotFoundOnOtherHost(t *testing.T) {
	e := newSecAIEnv(t)
	e.event("e1", "new_outbound", outboundEvidence)
	if rec := e.req(e.sec.EventContext, "GET", "/", "", ev("h2", "e1"), nil); rec.Code != http.StatusNotFound {
		t.Fatalf("other host: %d %s", rec.Code, rec.Body.String())
	}
	if rec := e.req(e.sec.EventContext, "GET", "/", "", ev("h1", "nope"), nil); rec.Code != http.StatusNotFound {
		t.Fatalf("missing event: %d", rec.Code)
	}
	if rec := e.req(e.h.AcceptHintNow, "POST", "/", "", ev("h2", "e1"), nil); rec.Code != http.StatusNotFound || e.adv.hints != 0 {
		t.Fatalf("hint on other host: %d", rec.Code)
	}
	rec := e.req(e.sec.EventContext, "GET", "/", "", ev("h1", "e1"), nil)
	got := decode[store.SecurityEventContext](t, rec)
	if rec.Code != http.StatusOK || !got.Eligible || !got.HintEligible || len(got.Facts) == 0 {
		t.Fatalf("own host: %d %s", rec.Code, rec.Body.String())
	}
}

func TestEventContextWithoutAIModule(t *testing.T) {
	e := newSecAIEnv(t)
	e.aiOn(true, true)
	e.event("e1", "new_outbound", outboundEvidence)
	rec := e.req(e.sec.EventContext, "GET", "/", "", ev("h1", "e1"), noAIModule)
	if rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), `"ai_`) || !strings.Contains(rec.Body.String(), `"facts":[{`) {
		t.Fatalf("facts without ai keys: %d %s", rec.Code, rec.Body.String())
	}
	rec = e.req(e.sec.PatchPriority, "GET", "/", "", map[string]string{"hostId": "h1"}, noAIModule)
	if rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), `"ai_`) {
		t.Fatalf("patch priority without ai keys: %d %s", rec.Code, rec.Body.String())
	}
}

func TestEventContextHidesHintWhenSwitchOff(t *testing.T) {
	e := newSecAIEnv(t)
	e.event("e1", "new_outbound", outboundEvidence)
	c, err := store.NewSecurityStore(e.d).EventContext(e.ctx, "h1", "e1")
	if err != nil {
		t.Fatal(err)
	}
	e.sql(`INSERT INTO ai_runs (id, feature, status, subject_type, subject_id, output, input_digest)
		VALUES ('r1', 'accept_hint', 'ok', 'security_event', 'e1', '{"verdict":"investigate","items":[]}', $1)`, c.Digest)

	type reply struct {
		Available *bool            `json:"ai_hint_available"`
		Stale     *bool            `json:"ai_hint_stale"`
		Hint      *store.AIRunView `json:"ai_hint"`
	}
	get := func() (reply, string) {
		rec := e.req(e.sec.EventContext, "GET", "/", "", ev("h1", "e1"), nil)
		if rec.Code != http.StatusOK {
			t.Fatalf("%d %s", rec.Code, rec.Body.String())
		}
		return decode[reply](t, rec), rec.Body.String()
	}

	// Hints switched off: available is false and the stored run is not sent.
	e.aiOn(false, false)
	if got, body := get(); got.Available == nil || *got.Available || got.Hint != nil || strings.Contains(body, "r1") {
		t.Fatalf("switch off: %s", body)
	}
	e.aiOn(true, false)
	if got, body := get(); got.Available == nil || !*got.Available || got.Hint == nil || got.Hint.ID != "r1" || got.Stale == nil || *got.Stale {
		t.Fatalf("switch on: %s", body)
	}
	// Facts changed since the run: it is marked stale.
	e.sql(`UPDATE ai_runs SET input_digest = 'old' WHERE id = 'r1'`)
	if got, body := get(); got.Hint == nil || got.Stale == nil || !*got.Stale {
		t.Fatalf("stale: %s", body)
	}
	// A persistence event never carries a hint run.
	e.event("e2", "unit_change", `{"path":"/etc/systemd/system/x.service","sha256":"`+strings.Repeat("a", 64)+`"}`)
	e.sql(`INSERT INTO ai_runs (id, feature, status, subject_type, subject_id, output) VALUES ('r2', 'accept_hint', 'ok', 'security_event', 'e2', '{}')`)
	rec := e.req(e.sec.EventContext, "GET", "/", "", ev("h1", "e2"), nil)
	if strings.Contains(rec.Body.String(), `"ai_hint":`) {
		t.Fatalf("persistence event: %s", rec.Body.String())
	}
}

func TestAcceptHintNowPersistenceType409(t *testing.T) {
	e := newSecAIEnv(t)
	e.aiOn(true, false)
	e.event("e1", "unit_change", `{"path":"/etc/systemd/system/x.service","sha256":"`+strings.Repeat("a", 64)+`"}`)
	rec := e.req(e.h.AcceptHintNow, "POST", "/", "", ev("h1", "e1"), nil)
	if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "only offered for new connections") || e.adv.hints != 0 {
		t.Fatalf("%d %s", rec.Code, rec.Body.String())
	}
}

func TestAcceptHintNowIneligibleEvent(t *testing.T) {
	e := newSecAIEnv(t)
	e.aiOn(true, false)
	e.event("e1", "new_outbound", outboundEvidence)
	e.sql(`UPDATE host_security_events SET resolved_at = now() WHERE id = 'e1'`)
	rec := e.req(e.h.AcceptHintNow, "POST", "/", "", ev("h1", "e1"), nil)
	if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "closed or cannot be accepted") || e.adv.hints != 0 {
		t.Fatalf("closed: %d %s", rec.Code, rec.Body.String())
	}
	// Evidence that cannot be accepted.
	e.event("e2", "new_outbound", `{"ip":"93.184.216.34","port":0,"comm":"curl"}`)
	if rec := e.req(e.h.AcceptHintNow, "POST", "/", "", ev("h1", "e2"), nil); rec.Code != http.StatusConflict || e.adv.hints != 0 {
		t.Fatalf("bad evidence: %d %s", rec.Code, rec.Body.String())
	}
}

func TestAcceptHintNowOff(t *testing.T) {
	e := newSecAIEnv(t)
	e.event("e1", "new_outbound", outboundEvidence)
	rec := e.req(e.h.AcceptHintNow, "POST", "/", "", ev("h1", "e1"), nil)
	if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "accept hints are off") || e.adv.hints != 1 {
		t.Fatalf("advisor gives nothing: %d %s", rec.Code, rec.Body.String())
	}
	e.h.advisor = nil
	if rec := e.req(e.h.AcceptHintNow, "POST", "/", "", ev("h1", "e1"), nil); rec.Code != http.StatusConflict {
		t.Fatalf("no advisor: %d", rec.Code)
	}
}

func TestAcceptHintNowRateLimited(t *testing.T) {
	e := newSecAIEnv(t)
	e.event("e1", "new_outbound", outboundEvidence)
	e.adv.run = &insights.Run{ID: "run1", Feature: insights.FeatureAcceptHint, Status: insights.StatusOK}
	for range rateLimitMax {
		_ = e.req(e.h.AcceptHintNow, "POST", "/", "", ev("h1", "e1"), nil)
	}
	calls := e.adv.hints
	if rec := e.req(e.h.AcceptHintNow, "POST", "/", "", ev("h1", "e1"), nil); rec.Code != http.StatusTooManyRequests || e.adv.hints != calls {
		t.Fatalf("over the limit: %d, calls %d -> %d", rec.Code, calls, e.adv.hints)
	}
}

func TestAcceptHintNowReturnsRun(t *testing.T) {
	e := newSecAIEnv(t)
	e.event("e1", "new_outbound", outboundEvidence)
	e.adv.run = &insights.Run{ID: "run1", Feature: insights.FeatureAcceptHint, Status: insights.StatusOK, SubjectType: insights.SubjectEvent, SubjectID: "e1",
		Output: &insights.Output{Verdict: insights.VerdictInvestigate, Items: []insights.Item{{Text: "Check it.", CitedIDs: []string{"fact:accept_scope"}}}}}
	e.adv.cached = true
	rec := e.req(e.h.AcceptHintNow, "POST", "/", "", ev("h1", "e1"), nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("%d %s", rec.Code, rec.Body.String())
	}
	got := decode[struct {
		Run    store.AIRunView
		Cached bool
	}](t, rec)
	if got.Run.ID != "run1" || !got.Cached || !strings.Contains(string(got.Run.Output), `"verdict":"investigate"`) || e.adv.gotDigest == "" {
		t.Fatalf("%s", rec.Body.String())
	}
}

func TestAcceptEventIgnoresVerdictField(t *testing.T) {
	e := newSecAIEnv(t)
	e.sql(`INSERT INTO users (id, username, email, role, updated_at) VALUES ('u1', 'u1', 'u1@example.test', 'admin', now())`)
	e.event("e1", "new_outbound", outboundEvidence)
	rec := e.req(e.sec.AcceptEvent, "POST", "/", `{"verdict":"likely_expected","kind":"ip","key":"0.0.0.0/0"}`, ev("h1", "e1"), nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("%d %s", rec.Code, rec.Body.String())
	}
	got := decode[store.SecurityAcceptResult](t, rec)
	if got.Kind != "outbound" || got.Key != "curl:443" {
		t.Fatalf("accept result %+v", got)
	}
	var keys string
	if err := e.d.RawQueryRow(e.ctx, `SELECT string_agg(kind || '=' || key, ',' ORDER BY kind, key) FROM host_security_baseline_keys WHERE host_id = 'h1'`).Scan(&keys); err != nil {
		t.Fatal(err)
	}
	if keys != "outbound=curl:443" {
		t.Fatalf("baseline %s", keys)
	}
}

func TestPatchNoteNowNoUpdates(t *testing.T) {
	e := newSecAIEnv(t)
	e.aiOn(false, true)
	if rec := e.req(e.h.PatchNoteNow, "POST", "/", "", map[string]string{"hostId": "nope"}, nil); rec.Code != http.StatusNotFound {
		t.Fatalf("missing host: %d", rec.Code)
	}
	rec := e.req(e.h.PatchNoteNow, "POST", "/", "", map[string]string{"hostId": "h1"}, nil)
	if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "no pending updates") || e.adv.note != 0 {
		t.Fatalf("%d %s", rec.Code, rec.Body.String())
	}
	e.sql(`INSERT INTO packages (id, name, updated_at) VALUES ('p1', 'nginx', now())`)
	e.sql(`INSERT INTO host_packages (id, host_id, package_id, current_version, needs_update, is_security_update) VALUES ('hp1', 'h1', 'p1', '1.0', true, true)`)
	if rec := e.req(e.h.PatchNoteNow, "POST", "/", "", map[string]string{"hostId": "h1"}, nil); rec.Code != http.StatusConflict || e.adv.note != 1 {
		t.Fatalf("advisor off: %d", rec.Code)
	}
	e.adv.run = &insights.Run{ID: "n1", Feature: insights.FeaturePatchPriority, Status: insights.StatusOK}
	if rec := e.req(e.h.PatchNoteNow, "POST", "/", "", map[string]string{"hostId": "h1"}, nil); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"n1"`) {
		t.Fatalf("note: %d %s", rec.Code, rec.Body.String())
	}

	// The read carries the latest note for session callers.
	e.sql(`INSERT INTO ai_runs (id, feature, status, subject_type, subject_id, output) VALUES ('n2', 'patch_priority', 'ok', 'host', 'h1', '{"items":[]}')`)
	rec = e.req(e.sec.PatchPriority, "GET", "/", "", map[string]string{"hostId": "h1"}, nil)
	body := rec.Body.String()
	if rec.Code != http.StatusOK || !strings.Contains(body, `"ai_note_available":true`) || !strings.Contains(body, `"n2"`) || !strings.Contains(body, `"ai_note_stale":true`) {
		t.Fatalf("patch priority: %d %s", rec.Code, body)
	}
}

func TestListRunsAcceptsNewFeaturesAndSubject(t *testing.T) {
	e := newAITestEnv(t)
	e.sql(`INSERT INTO ai_runs (id, feature, status, subject_type, subject_id) VALUES
		('r1', 'accept_hint', 'ok', 'security_event', 'e1'), ('r2', 'patch_priority', 'ok', 'host', 'h1')`)
	for q, want := range map[string]string{
		"feature=accept_hint&subject_type=security_event&subject_id=e1": "r1",
		"feature=patch_priority&subject_type=host":                      "r2",
	} {
		rec := e.call(e.h.ListRuns, http.MethodGet, "/ai/runs?"+q, "", "")
		got := decode[struct{ Runs []store.AIRunView }](t, rec)
		if rec.Code != http.StatusOK || len(got.Runs) != 1 || got.Runs[0].ID != want {
			t.Errorf("%s: %d %s", q, rec.Code, rec.Body.String())
		}
	}
	if strings.Contains(e.call(e.h.ListRuns, http.MethodGet, "/ai/runs", "", "").Body.String(), "input_digest") {
		t.Error("the digest is internal")
	}
}

func TestUpdateSettingsNewAIToggles(t *testing.T) {
	e := newAITestEnv(t)
	e.h.aiSvc = ai.NewService(nil)
	rec := e.call(e.h.GetSettings, http.MethodGet, "/ai/settings", "", "")
	got := decode[map[string]any](t, rec)
	if got["ai_accept_hints_enabled"] != false || got["ai_patch_priority_enabled"] != false {
		t.Fatalf("defaults: %+v", got)
	}
	rec = e.call(e.h.UpdateSettings, http.MethodPut, "/ai/settings", `{"ai_accept_hints_enabled":true,"ai_patch_priority_enabled":true}`, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("%d %s", rec.Code, rec.Body.String())
	}
	got = decode[map[string]any](t, rec)
	if got["ai_accept_hints_enabled"] != true || got["ai_patch_priority_enabled"] != true || got["ai_triage_enabled"] != true {
		t.Fatalf("saved: %+v", got)
	}
	rec = e.call(e.h.UpdateSettings, http.MethodPut, "/ai/settings", `{"ai_patch_priority_enabled":false}`, "")
	got = decode[map[string]any](t, rec)
	if got["ai_accept_hints_enabled"] != true || got["ai_patch_priority_enabled"] != false {
		t.Fatalf("partial update: %+v", got)
	}
}

func TestAIOverviewNewFlags(t *testing.T) {
	e := newAITestEnv(t)
	e.sql(`UPDATE settings SET ai_enabled = true, ai_insights_enabled = true, ai_accept_hints_enabled = true, ai_patch_priority_enabled = false`)
	got := decode[aiOverviewReply](t, e.call(e.h.AIOverview, http.MethodGet, "/security/ai-overview", "", ""))
	if v, ok := got.AI["accept_hints_enabled"]; !ok || !v {
		t.Errorf("accept_hints_enabled %v", got.AI)
	}
	if v, ok := got.AI["patch_priority_enabled"]; !ok || v {
		t.Errorf("patch_priority_enabled %v", got.AI)
	}
}

func TestFleetPatchPriorityLimitBounds(t *testing.T) {
	e := newSecAIEnv(t)
	for _, q := range []string{"limit=0", "limit=201", "limit=-1", "limit=abc"} {
		if rec := e.req(e.sec.FleetPatchPriority, "GET", "/security/patch-priority?"+q, "", nil, nil); rec.Code != http.StatusBadRequest ||
			!strings.Contains(rec.Body.String(), "between 1 and 200") {
			t.Errorf("%s: %d %s", q, rec.Code, rec.Body.String())
		}
	}
	for _, q := range []string{"", "?limit=1", "?limit=200"} {
		rec := e.req(e.sec.FleetPatchPriority, "GET", "/security/patch-priority"+q, "", nil, nil)
		if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"items":[]`) || strings.Contains(rec.Body.String(), `"ai_`) {
			t.Errorf("%q: %d %s", q, rec.Code, rec.Body.String())
		}
	}
}

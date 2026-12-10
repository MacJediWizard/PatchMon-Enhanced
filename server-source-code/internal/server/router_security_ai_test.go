package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"reflect"
	"runtime"
	"strings"
	"testing"

	hostctx "github.com/PatchMon/PatchMon/server-source-code/internal/context"
	"github.com/PatchMon/PatchMon/server-source-code/internal/middleware"
	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
)

// aiRunFixture adds a host with an open new_outbound event, a stored accept
// hint and patch note, and turns both AI features on. It restores settings.
func aiRunFixture(t *testing.T, e *apiTokenEnv) (hostID, eventID string) {
	t.Helper()
	ctx := context.Background()
	hostID, eventID = uuid.NewString(), uuid.NewString()
	run := func(q string, args ...any) {
		t.Helper()
		if _, err := e.d.Exec(ctx, q, args...); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	var enabled, insightsOn, hints, notes bool
	var provider, key *string
	if err := e.d.RawQueryRow(ctx, `SELECT ai_enabled, ai_insights_enabled, ai_accept_hints_enabled, ai_patch_priority_enabled, ai_provider, ai_api_key FROM settings LIMIT 1`).
		Scan(&enabled, &insightsOn, &hints, &notes, &provider, &key); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = e.d.Exec(ctx, `UPDATE settings SET ai_enabled = $1, ai_insights_enabled = $2, ai_accept_hints_enabled = $3, ai_patch_priority_enabled = $4, ai_provider = $5, ai_api_key = $6`,
			enabled, insightsOn, hints, notes, provider, key)
		_, _ = e.d.Exec(ctx, `DELETE FROM ai_runs WHERE subject_id IN ($1, $2)`, hostID, eventID)
		_, _ = e.d.Exec(ctx, `DELETE FROM host_security_events WHERE host_id = $1`, hostID)
		_, _ = e.d.Exec(ctx, `DELETE FROM hosts WHERE id = $1`, hostID)
	})
	run(`UPDATE settings SET ai_enabled = true, ai_provider = 'openai', ai_api_key = 'stored', ai_insights_enabled = true,
		ai_accept_hints_enabled = true, ai_patch_priority_enabled = true`)
	run(`INSERT INTO hosts (id, friendly_name, os_type, os_version, updated_at, api_id, api_key, security_enabled)
		VALUES ($1, 'tok-ai', 'linux', '1', now(), $1, $1, true)`, hostID)
	run(`INSERT INTO host_security_events (id, host_id, type, severity, condition_key, evidence)
		VALUES ($1, $2, 'new_outbound', 'warning', $1, '{"ip":"93.184.216.34","port":443,"proto":"tcp","comm":"curl","exe":"/usr/bin/curl","key":"curl:443","count":1}')`, eventID, hostID)
	run(`INSERT INTO ai_runs (id, feature, status, subject_type, subject_id, output) VALUES
		($1, 'accept_hint', 'ok', 'security_event', $2, '{"verdict":"likely_expected","items":[]}'),
		($3, 'patch_priority', 'ok', 'host', $4, '{"items":[]}')`, uuid.NewString(), eventID, uuid.NewString(), hostID)
	return hostID, eventID
}

func TestEventContextOmitsAIForAPIToken(t *testing.T) {
	e := newApiTokenEnv(t)
	admin := e.user("superadmin")
	hostID, eventID := aiRunFixture(t, e)
	path := "/hosts/" + hostID + "/security/events/" + eventID + "/context"

	// A session sees the hint; this proves the token check below is not vacuous.
	e.want(e.do("GET", path, e.login(admin), ""), 200, `"ai_hint":{`)

	rec := e.do("GET", path, e.token(admin.ID, "can_view_hosts"), "")
	e.want(rec, 200, `"facts":[{`)
	if strings.Contains(rec.Body.String(), `"ai_`) || strings.Contains(rec.Body.String(), "likely_expected") {
		t.Fatalf("token body carries AI output: %s", rec.Body.String())
	}
}

func TestPatchPriorityOmitsAIForAPIToken(t *testing.T) {
	e := newApiTokenEnv(t)
	admin := e.user("superadmin")
	hostID, _ := aiRunFixture(t, e)
	path := "/hosts/" + hostID + "/security/patch-priority"

	e.want(e.do("GET", path, e.login(admin), ""), 200, `"ai_note_available":true`)

	rec := e.do("GET", path, e.token(admin.ID, "can_view_hosts"), "")
	e.want(rec, 200, `"items":`)
	if strings.Contains(rec.Body.String(), `"ai_`) {
		t.Fatalf("token body carries AI keys: %s", rec.Body.String())
	}
	fleet := e.do("GET", "/security/patch-priority", e.token(admin.ID, "can_view_hosts"), "")
	e.want(fleet, 200, `"items":`)
	if strings.Contains(fleet.Body.String(), `"ai_`) {
		t.Fatalf("fleet token body carries AI keys: %s", fleet.Body.String())
	}
}

// routeMiddlewares returns the middlewares chi runs for method and route.
func routeMiddlewares(t *testing.T, e *apiTokenEnv, method, route string) []func(http.Handler) http.Handler {
	t.Helper()
	var found []func(http.Handler) http.Handler
	ok := false
	if err := chi.Walk(e.h.(chi.Routes), func(m, r string, _ http.Handler, mws ...func(http.Handler) http.Handler) error {
		if m == method && r == "/api/v1"+route {
			found, ok = mws, true
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if !ok {
		t.Fatalf("no route %s %s", method, route)
	}
	return found
}

// requiresAIModule checks that a route runs the module gate and that the gate
// refuses a tenant without the ai module and lets one with it through.
func requiresAIModule(t *testing.T, method, route string) {
	t.Helper()
	e := newApiTokenEnv(t)
	gates := 0
	for _, mw := range routeMiddlewares(t, e, method, route) {
		if !strings.Contains(runtime.FuncForPC(reflect.ValueOf(mw).Pointer()).Name(), "RequireModule") {
			continue
		}
		gates++
		reached := false
		h := mw(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { reached = true }))
		for _, c := range []struct {
			modules string
			allowed bool
		}{{"patching,compliance", false}, {"patching,ai", true}} {
			reached = false
			mods := c.modules
			req := httptest.NewRequest(method, "/", nil)
			req = req.WithContext(hostctx.WithEntry(req.Context(), &hostctx.Entry{Modules: &mods}))
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if reached != c.allowed || (!c.allowed && (rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "module_not_available"))) {
				t.Errorf("%s %s modules %q: reached %v, %d %s", method, route, c.modules, reached, rec.Code, rec.Body.String())
			}
		}
	}
	if gates != 1 {
		t.Fatalf("%s %s has %d module gates", method, route, gates)
	}
}

func TestRouteAIExplainRequiresAIModule(t *testing.T) {
	requiresAIModule(t, "POST", "/hosts/{hostId}/security/events/{eventId}/ai-explain")
}

func TestRouteAIStoryRequiresAIModule(t *testing.T) {
	requiresAIModule(t, "POST", "/security/incidents/{id}/ai-story")
}

func TestRouteIncidentTimelineViewPermission(t *testing.T) {
	e := newApiTokenEnv(t)
	admin := e.user("superadmin")
	path := "/security/incidents/" + uuid.NewString() + "/timeline"
	e.want(e.do("GET", path, e.login(admin), ""), 404, "Incident not found")
	e.want(e.do("GET", path, e.token(admin.ID, "can_view_hosts"), ""), 404, "Incident not found")
	e.want(e.do("GET", path, e.token(admin.ID, "can_view_reports"), ""), 403, tokenScopeRefused)
	e.want(e.do("GET", path, "", ""), 401, "")
}

// incidentFixture adds a host, an event and an incident with AI text.
func incidentFixture(t *testing.T, e *apiTokenEnv) (incidentID string) {
	t.Helper()
	ctx := context.Background()
	hostID, eventID := aiRunFixture(t, e)
	incidentID = uuid.NewString()
	var story bool
	if err := e.d.RawQueryRow(ctx, `SELECT ai_incident_story_enabled FROM settings LIMIT 1`).Scan(&story); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = e.d.Exec(ctx, `UPDATE settings SET ai_incident_story_enabled = $1`, story)
		_, _ = e.d.Exec(ctx, `DELETE FROM ai_runs WHERE subject_id = $1`, incidentID)
		_, _ = e.d.Exec(ctx, `DELETE FROM security_incidents WHERE id = $1`, incidentID)
	})
	if _, err := e.d.Exec(ctx, `UPDATE settings SET ai_incident_story_enabled = true`); err != nil {
		t.Fatal(err)
	}
	if _, err := e.d.Exec(ctx, `INSERT INTO ai_runs (id, feature, status, subject_type, subject_id, output) VALUES ($1, 'incident_story', 'ok', 'security_incident', $2, '{"items":[]}')`,
		uuid.NewString(), incidentID); err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{
		`INSERT INTO security_incidents (id, kind, indicator, host_ids, event_ids, first_seen, last_seen, ai_title, ai_summary)
			VALUES ($1, 'source_ip', $1, ARRAY[$2], ARRAY[$3], now() - interval '5 minutes', now(), 'Router AI Title', 'Router AI Summary')`,
	} {
		if _, err := e.d.Exec(ctx, q, incidentID, hostID, eventID); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	return incidentID
}

func TestAPITokenAllowsIncidentTimeline(t *testing.T) {
	if !middleware.ApiTokenRouteAllowed("GET", "/security/incidents/{id}/timeline") {
		t.Fatal("timeline not on the token allowlist")
	}
	e := newApiTokenEnv(t)
	admin := e.user("superadmin")
	id := incidentFixture(t, e)
	path := "/security/incidents/" + id + "/timeline"

	// A session sees the AI text; this proves the token check is not vacuous.
	session := e.do("GET", path, e.login(admin), "")
	e.want(session, 200, `"ai_story":{`)
	e.want(session, 200, "Router AI Title")

	rec := e.do("GET", path, e.token(admin.ID, "can_view_hosts"), "")
	e.want(rec, 200, `"entries":[{`)
	body := rec.Body.String()
	for _, bad := range []string{`"ai_story`, "Router AI Title", "Router AI Summary"} {
		if strings.Contains(body, bad) {
			t.Errorf("token body has %q: %s", bad, body)
		}
	}
	summary := e.do("GET", "/security/summary", e.token(admin.ID, "can_view_hosts"), "")
	e.want(summary, 200, id)
	if strings.Contains(summary.Body.String(), "Router AI Title") || strings.Contains(summary.Body.String(), "Router AI Summary") {
		t.Errorf("token summary carries AI text: %s", summary.Body.String())
	}
}

func TestAPITokenDeniesAIExplainAndStory(t *testing.T) {
	e := newApiTokenEnv(t)
	admin := e.user("superadmin")
	id := uuid.NewString()
	tok := e.token(admin.ID, append([]string{"can_manage_settings"}, middleware.ApiTokenScopes...)...)
	for _, p := range []string{"/hosts/" + id + "/security/events/" + id + "/ai-explain", "/security/incidents/" + id + "/ai-story"} {
		if middleware.ApiTokenRouteAllowed("POST", routeParam.ReplaceAllString(p, "{x}")) {
			t.Errorf("%s allowlisted", p)
		}
		e.want(e.do("POST", p, tok, "{}"), 403, tokenRouteRefused)
	}
}

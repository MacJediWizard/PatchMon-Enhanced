package handler

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	hostctx "github.com/PatchMon/PatchMon/server-source-code/internal/context"
	"github.com/PatchMon/PatchMon/server-source-code/internal/store"
)

type aiOverviewReply struct {
	AI          map[string]bool              `json:"ai"`
	LatestBrief *store.AIRunView             `json:"latest_brief"`
	Reviews     []store.SecurityAIReviewView `json:"reviews"`
}

// A tenant without the ai module learns that AI is unavailable, without the
// handler touching the database.
func TestAIOverviewModuleOff(t *testing.T) {
	modules := "patching,compliance"
	h := NewAIHandler(nil, nil, nil, nil)
	req := httptest.NewRequest(http.MethodGet, "/security/ai-overview", nil)
	req = req.WithContext(hostctx.WithEntry(context.Background(), &hostctx.Entry{Modules: &modules}))
	rec := httptest.NewRecorder()
	h.AIOverview(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d: %s", rec.Code, rec.Body.String())
	}
	if got := strings.TrimSpace(rec.Body.String()); got != `{"ai":{"available":false}}` {
		t.Errorf("body %s", got)
	}
}

func TestAIOverviewEmpty(t *testing.T) {
	e := newAITestEnv(t)
	rec := e.call(e.h.AIOverview, http.MethodGet, "/security/ai-overview", "", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d: %s", rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	if !strings.Contains(body, `"latest_brief":null`) || !strings.Contains(body, `"reviews":[]`) {
		t.Errorf("want a null brief and an empty review list: %s", body)
	}
	got := decode[aiOverviewReply](t, rec)
	if !got.AI["available"] {
		t.Errorf("ai: %v", got.AI)
	}
}

func TestAIOverview(t *testing.T) {
	e := newAITestEnv(t)
	e.sql(`UPDATE settings SET ai_enabled = true, ai_insights_enabled = true, ai_brief_enabled = true,
		ai_review_enabled = false, ai_triage_enabled = false, ai_correlation_enabled = true, ai_api_key = 'stored-key-ciphertext', ai_daily_token_budget = 777`)
	e.sql(`INSERT INTO hosts (id, friendly_name, os_type, os_version, updated_at, api_id, api_key) VALUES ('h1', 'web1', 'linux', '1', now(), 'a1', 'k1')`)
	e.sql(`INSERT INTO ai_runs (id, feature, status, output, created_at) VALUES
		('b-old', 'brief', 'ok', '{"items":[]}', now() - interval '2 hours'),
		('b-new', 'brief', 'ok', '{"title":"Quiet day","items":[]}', now() - interval '1 hour'),
		('t1', 'triage', 'ok', NULL, now()),
		('r1', 'review', 'ok', NULL, now())`)
	e.sql(`INSERT INTO security_ai_reviews (id, host_id, run_id, observation) VALUES ('v1', 'h1', 'r1', 'odd listener')`)
	e.sql(`INSERT INTO security_ai_reviews (id, host_id, run_id, observation, dismissed_at) VALUES ('v2', 'h1', 'r1', 'seen it', now())`)

	rec := e.call(e.h.AIOverview, http.MethodGet, "/security/ai-overview", "", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d: %s", rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	for _, secret := range []string{"stored-key-ciphertext", "777", "provider\":\"open", "api_key", "budget"} {
		if strings.Contains(body, secret) {
			t.Errorf("overview leaks %q: %s", secret, body)
		}
	}
	got := decode[aiOverviewReply](t, rec)
	want := map[string]bool{
		"available": true, "enabled": true, "insights_enabled": true, "brief_enabled": true,
		"review_enabled": false, "triage_enabled": false, "correlation_enabled": true,
		"accept_hints_enabled": false, "patch_priority_enabled": false,
		"config_explain_enabled": false, "incident_story_enabled": false,
		"security_ask_enabled": false,
		// No encryption key in the test, so the stored key cannot be read.
		"configured": false,
	}
	if len(got.AI) != len(want) {
		t.Errorf("ai keys %v, want %v", got.AI, want)
	}
	for k, v := range want {
		if got.AI[k] != v {
			t.Errorf("ai.%s = %v, want %v", k, got.AI[k], v)
		}
	}
	if got.LatestBrief == nil || got.LatestBrief.ID != "b-new" {
		t.Fatalf("latest_brief: %s", body)
	}
	var out struct{ Title string }
	if err := json.Unmarshal(got.LatestBrief.Output, &out); err != nil || out.Title != "Quiet day" {
		t.Errorf("brief output %s", got.LatestBrief.Output)
	}
	if len(got.Reviews) != 1 || got.Reviews[0].ID != "v1" || got.Reviews[0].HostName != "web1" {
		t.Errorf("reviews (dismissed ones must be left out): %s", body)
	}
}

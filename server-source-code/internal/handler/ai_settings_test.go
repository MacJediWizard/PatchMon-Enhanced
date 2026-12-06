package handler

import (
	"net/http"
	"testing"

	"github.com/PatchMon/PatchMon/server-source-code/internal/ai"
)

func TestAIUpdateSettingsInsights(t *testing.T) {
	e := newAITestEnv(t)
	e.h.aiSvc = ai.NewService(nil)
	put := func(body string) (int, map[string]any) {
		t.Helper()
		rec := e.call(e.h.UpdateSettings, http.MethodPut, "/ai/settings", body, "")
		if rec.Code != http.StatusOK {
			return rec.Code, nil
		}
		return rec.Code, decode[map[string]any](t, rec)
	}

	for _, body := range []string{
		`{"ai_provider":"nope"}`,
		`{"ai_daily_token_budget":9999}`,
		`{"ai_daily_token_budget":50000001}`,
		`{"ai_base_url":"ftp://10.0.0.5/v1"}`,
		`{"ai_base_url":"http://10.0.0.5/v1?x=1"}`,
		`{"ai_base_url":"http://169.254.169.254/v1"}`,
		`{"ai_provider":"` + ai.OpenAICompatible + `","ai_insights_enabled":true}`,
	} {
		if code, _ := put(body); code != http.StatusBadRequest {
			t.Errorf("%s: %d, want 400", body, code)
		}
	}

	code, out := put(`{"ai_provider":"` + ai.OpenAICompatible + `","ai_base_url":" http://10.0.0.5:11434/v1/ ","ai_model":"llama3",
		"ai_insights_enabled":true,"ai_triage_enabled":false,"ai_daily_token_budget":20000}`)
	if code != http.StatusOK {
		t.Fatalf("self-hosted: %d", code)
	}
	if out["ai_base_url"] != "http://10.0.0.5:11434/v1" || out["ai_insights_enabled"] != true || out["ai_triage_enabled"] != false ||
		out["ai_brief_enabled"] != true || out["ai_daily_token_budget"] != float64(20000) || out["ai_configured"] != true {
		t.Fatalf("saved: %+v", out)
	}

	rec := e.call(e.h.GetSettings, http.MethodGet, "/ai/settings", "", "")
	got := decode[map[string]any](t, rec)
	if got["ai_provider"] != ai.OpenAICompatible || got["ai_base_url"] != "http://10.0.0.5:11434/v1" || got["ai_configured"] != true || got["ai_api_key_set"] != false {
		t.Fatalf("read back: %+v", got)
	}

	// A blank address clears it, which a self-hosted provider in use refuses.
	if code, _ := put(`{"ai_base_url":""}`); code != http.StatusBadRequest {
		t.Errorf("clearing the address in use: %d", code)
	}
	code, out = put(`{"ai_provider":"openai","ai_base_url":"","ai_api_key_clear":true}`)
	if code != http.StatusOK || out["ai_base_url"] != nil || out["ai_configured"] != false {
		t.Fatalf("back to a hosted provider without a key: %d %+v", code, out)
	}
}

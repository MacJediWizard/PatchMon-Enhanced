package store

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/PatchMon/PatchMon/server-source-code/internal/pgtest"
)

func TestAIInsightsStore(t *testing.T) {
	ctx := context.Background()
	d := pgtest.OpenEmpty(t)
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := d.Exec(ctx, q, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec(`INSERT INTO hosts (id, friendly_name, hostname, os_type, os_version, updated_at, api_id, api_key)
		VALUES ('h1', '', 'web1.example.com', 'linux', '1', now(), 'a1', 'k1')`)
	exec(`INSERT INTO ai_runs (id, feature, status, provider, model, prompt_tokens, completion_tokens, subject_type, subject_id, output, created_at) VALUES
		('r1', 'triage', 'ok', 'openai', 'm', 100, 20, 'host', 'h1', '{"items":[{"text":"t","cited_ids":["e1"]}]}', now() - interval '2 hours'),
		('r2', 'brief', 'failed', 'openai', 'm', 0, 0, 'brief', 'u1', NULL, now() - interval '1 hour'),
		('r3', 'review', 'ok', 'openai', 'm', 50, 10, 'host', 'h1', '{"items":[]}', now() - interval '30 hours')`)
	exec(`INSERT INTO security_ai_reviews (id, host_id, run_id, observation, cited_ids, created_at) VALUES
		('v1', 'h1', 'r3', 'odd listener', '{e1}', now() - interval '2 hours'),
		('v2', 'h1', 'r3', 'new cron', '{}', now() - interval '1 hour')`)
	s := NewAIInsightsStore(d)

	runs, err := s.ListRuns(ctx, AIRunFilter{})
	if err != nil {
		t.Fatal(err)
	}
	if len(runs) != 3 || runs[0].ID != "r2" || runs[2].ID != "r3" {
		t.Fatalf("all runs, newest first: %+v", runs)
	}
	if runs[0].Output != nil || runs[1].PromptTokens != 100 || *runs[1].SubjectID != "h1" {
		t.Fatalf("run fields: %+v", runs[:2])
	}
	var out struct {
		Items []struct{ Text string } `json:"items"`
	}
	if err := json.Unmarshal(runs[1].Output, &out); err != nil || len(out.Items) != 1 {
		t.Fatalf("output: %s %v", runs[1].Output, err)
	}
	host, err := s.ListRuns(ctx, AIRunFilter{SubjectType: "host", SubjectID: "h1", Feature: "triage"})
	if err != nil || len(host) != 1 || host[0].ID != "r1" {
		t.Fatalf("host triage: %+v %v", host, err)
	}
	if one, _ := s.ListRuns(ctx, AIRunFilter{Limit: 1}); len(one) != 1 {
		t.Fatalf("limit: %d", len(one))
	}
	if failed, _ := s.ListRuns(ctx, AIRunFilter{Status: "failed"}); len(failed) != 1 || failed[0].ID != "r2" {
		t.Fatalf("status: %+v", failed)
	}

	totals, err := s.RunTotalsSince(ctx, time.Now().UTC().Add(-24*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if len(totals) != 2 {
		t.Fatalf("last day totals: %+v", totals)
	}
	for _, x := range totals {
		if x.Feature == "triage" && (x.Runs != 1 || x.PromptTokens != 100 || x.CompletionTokens != 20) {
			t.Fatalf("triage totals: %+v", x)
		}
	}

	reviews, err := s.ListReviews(ctx, false, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(reviews) != 2 || reviews[0].ID != "v2" || reviews[0].HostName != "web1.example.com" || reviews[0].CitedIDs == nil {
		t.Fatalf("reviews: %+v", reviews)
	}
	ok, err := s.DismissReview(ctx, "v2", "", time.Now())
	if err != nil || !ok {
		t.Fatalf("dismiss: %v %v", ok, err)
	}
	if again, _ := s.DismissReview(ctx, "v2", "", time.Now()); again {
		t.Fatal("dismissed twice")
	}
	if missing, _ := s.DismissReview(ctx, "nope", "", time.Now()); missing {
		t.Fatal("dismissed a missing observation")
	}
	open, _ := s.ListReviews(ctx, false, 0)
	all, _ := s.ListReviews(ctx, true, 0)
	if len(open) != 1 || open[0].ID != "v1" || len(all) != 2 || all[1].DismissedAt == nil {
		t.Fatalf("after dismiss: open %+v all %+v", open, all)
	}
}

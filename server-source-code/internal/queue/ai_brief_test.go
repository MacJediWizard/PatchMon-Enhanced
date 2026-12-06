package queue

import (
	"testing"
	"time"

	"github.com/PatchMon/PatchMon/server-source-code/internal/ai/insights"
	"github.com/PatchMon/PatchMon/server-source-code/internal/store"
)

func TestAIBrief(t *testing.T) {
	e := newAIEnv(t)
	b, err := store.NewSecurityStore(e.d).Brief(e.ctx, 24, nil, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	if b.Input.WatchedHosts != 1 || len(b.Input.Events) != 1 {
		t.Fatalf("brief input: %+v", b.Input)
	}
	e.gen.reply = `{"items":[{"text":"host_01 had 12 failed logins from ip_01.","cited_ids":["ev1"]}]}`

	run := e.a.Brief(e.ctx, e.d, "", b, insights.SubjectReport, "rep1")
	if run == nil || run.Status != insights.StatusOK || run.Output == nil || len(run.Output.Items) != 1 {
		t.Fatalf("run: %+v", run)
	}
	if got := run.Output.Items[0].Text; got != "web1 had 12 failed logins from 203.0.113.9." {
		t.Errorf("names not put back: %q", got)
	}
	if got := e.scalar(`SELECT feature || '|' || status || '|' || subject_type || '|' || subject_id FROM ai_runs WHERE id = $1`, run.ID); got != "brief|ok|scheduled_report|rep1" {
		t.Errorf("saved run = %s", got)
	}

	if e.a.Brief(e.ctx, e.d, "", nil, insights.SubjectReport, "rep1") != nil {
		t.Error("nil brief must give no run")
	}
	e.sql(`UPDATE settings SET ai_brief_enabled = false`)
	if e.a.Brief(e.ctx, e.d, "", b, insights.SubjectReport, "rep1") != nil || e.gen.calls != 1 {
		t.Errorf("brief off still called the model; calls = %d", e.gen.calls)
	}
	e.sql(`UPDATE settings SET ai_brief_enabled = true, ai_insights_enabled = false`)
	if e.a.Brief(e.ctx, e.d, "", b, insights.SubjectReport, "rep1") != nil {
		t.Error("AI Insights off must give no run")
	}
}

func TestReportPeriodHours(t *testing.T) {
	now := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	for _, c := range []struct {
		name string
		last time.Time
		ran  bool
		want int
	}{
		{"never ran", time.Time{}, false, 24},
		{"last run in the future", now.Add(time.Hour), true, 24},
		{"half an hour ago", now.Add(-30 * time.Minute), true, 1},
		{"daily", now.Add(-24 * time.Hour), true, 24},
		{"a little over a day", now.Add(-25*time.Hour - time.Minute), true, 26},
		{"weekly", now.Add(-7 * 24 * time.Hour), true, 168},
		{"monthly is capped at a week", now.Add(-30 * 24 * time.Hour), true, 168},
	} {
		if got := reportPeriodHours(c.last, c.ran, now); got != c.want {
			t.Errorf("%s: %d, want %d", c.name, got, c.want)
		}
	}
}

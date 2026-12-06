package notifications

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/PatchMon/PatchMon/server-source-code/internal/ai/insights"
	"github.com/PatchMon/PatchMon/server-source-code/internal/pgtest"
	"github.com/PatchMon/PatchMon/server-source-code/internal/store"
)

const securityDef = `{"version":1,"sections":["security_watchdog"]}`

func TestSecuritySectionNoWatchedHosts(t *testing.T) {
	ctx := context.Background()
	d := pgtest.OpenEmpty(t)
	called := false
	opts := ReportOptions{SecurityBrief: func(context.Context, *store.SecurityBrief) *insights.Run {
		called = true
		return nil
	}}
	_, html, csvOut, err := BuildScheduledReport(ctx, d, "Weekly", []byte(securityDef), ReportBranding{}, opts)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(html, "Security Watchdog") || !strings.Contains(html, "not on for any host") {
		t.Fatalf("html: %s", html)
	}
	if !strings.Contains(csvOut, "security_watchdog,watched_hosts,0") {
		t.Fatalf("csv: %s", csvOut)
	}
	if called {
		t.Fatal("AI brief asked for with no watched hosts")
	}
}

func TestSecuritySection(t *testing.T) {
	ctx := context.Background()
	d := pgtest.OpenEmpty(t)
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := d.Exec(ctx, q, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec(`INSERT INTO hosts (id, friendly_name, hostname, os_type, os_version, updated_at, api_id, api_key, security_enabled) VALUES
		('h1', 'web1', 'web1.example.com', 'linux', '1', now(), 'a1', 'k1', true),
		('h2', 'db1', 'db1.example.com', 'linux', '1', now(), 'a2', 'k2', true)`)
	exec(`INSERT INTO host_security_state (host_id, last_report_at, sample_count, phase, risk_score, posture) VALUES
		('h1', now(), 60, 'learned', 70, 'HIGH'), ('h2', now(), 60, 'learned', 5, 'HEALTHY')`)
	exec(`INSERT INTO host_security_events (id, host_id, type, severity, condition_key, evidence, last_seen) VALUES
		('e1', 'h1', 'brute_force', 'critical', 'bf:h1', '{"ip":"203.0.113.9"}', now()),
		('e2', 'h2', 'brute_force', 'warning', 'bf:h2', '{"ip":"203.0.113.9"}', now())`)
	exec(`INSERT INTO security_incidents (id, kind, indicator, host_ids, event_ids, ai_title) VALUES
		('i1', 'source_ip', '203.0.113.9', '{h1,h2}', '{e1,e2}', 'One address guessing passwords on two hosts')`)

	var got *store.SecurityBrief
	opts := ReportOptions{Hours: 48, Now: time.Now().UTC(), SecurityBrief: func(_ context.Context, b *store.SecurityBrief) *insights.Run {
		got = b
		return &insights.Run{ID: "run1", Status: insights.StatusOK, Output: &insights.Output{Items: []insights.Item{
			{Text: "web1 <b>needs</b> a look.", CitedIDs: []string{"e1"}},
		}}}
	}}
	_, html, csvOut, err := BuildScheduledReport(ctx, d, "Weekly", []byte(securityDef), ReportBranding{ServerURL: "https://pm.example.com"}, opts)
	if err != nil {
		t.Fatal(err)
	}
	if got == nil || got.Hours != 48 || got.Input.WatchedHosts != 2 || got.Input.AttentionHosts != 1 || len(got.Input.Events) != 2 {
		t.Fatalf("brief input: %+v", got)
	}
	for _, want := range []string{
		"Last 2 days.", "Watched Hosts", "Need a Look", aiBriefHeading,
		"web1 &lt;b&gt;needs&lt;/b&gt; a look.", // AI text is escaped
		`href="https://pm.example.com/hosts/h1"`, "Brute force",
		"Problems on Several Hosts", "One address guessing passwords on two hosts (AI name)",
	} {
		if !strings.Contains(html, want) {
			t.Errorf("html is missing %q", want)
		}
	}
	if strings.Contains(html, "<b>needs</b>") {
		t.Error("AI text not escaped")
	}
	for _, want := range []string{
		"security_watchdog,watched_hosts,2", "security_watchdog,need_a_look,1", "security_watchdog,critical_events,1",
		"security_ai_brief,run1,", "security_incident,source_ip|203.0.113.9,open",
	} {
		if !strings.Contains(csvOut, want) {
			t.Errorf("csv is missing %q:\n%s", want, csvOut)
		}
	}

	// A failed or empty AI run adds no AI box.
	opts.SecurityBrief = func(context.Context, *store.SecurityBrief) *insights.Run {
		return &insights.Run{ID: "run2", Status: insights.StatusFailed}
	}
	_, html, _, err = BuildScheduledReport(ctx, d, "Weekly", []byte(securityDef), ReportBranding{}, opts)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(html, aiBriefHeading) || strings.Contains(html, "<a href") {
		t.Error("failed run shown, or host links without a server URL")
	}
}

func TestPeriodText(t *testing.T) {
	for h, want := range map[int]string{1: "hour", 6: "6 hours", 24: "24 hours", 30: "30 hours", 48: "2 days", 168: "7 days"} {
		if got := periodText(h); got != want {
			t.Errorf("periodText(%d) = %q, want %q", h, got, want)
		}
	}
	if eventLabel("new_listener") != "New listener" || eventLabel("") != "" {
		t.Error("eventLabel")
	}
}

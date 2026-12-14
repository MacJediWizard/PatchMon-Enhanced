package store

import (
	"context"
	"fmt"
	"testing"
)

func TestComplianceForAI(t *testing.T) {
	cs, run, newest := frameworkFixture(t)
	ctx := context.Background()
	q := cs.db.DB(ctx).Queries
	run(`UPDATE compliance_scans SET score = 72.5, passed = 1, failed = 1 WHERE id = 's-h1-new'`)
	// Twelve more failed high rules on the newest scan; only ten may show, and
	// the critical one must come first.
	for i := range 12 {
		sev := "high"
		if i == 11 {
			sev = "critical"
		}
		id := fmt.Sprintf("r-x%02d", i)
		run(`INSERT INTO compliance_rules (id, profile_id, rule_ref, title, severity) VALUES ($1, 'p-os', $1, 'Rule ' || $1, $2)`, id, sev)
		run(`INSERT INTO compliance_results (scan_id, rule_id, status) VALUES ('s-h1-new', $1, 'failed')`, id)
	}

	got, err := ComplianceForAI(ctx, q, []string{"h1", "h2", "h3", "h5", "nope"})
	if err != nil {
		t.Fatal(err)
	}
	h1, ok := got["h1"]
	if !ok {
		t.Fatal("h1 has a completed OpenSCAP scan")
	}
	if h1.ScanID != "s-h1-new" || h1.Score == nil || *h1.Score != 72.5 || !h1.ScannedAt.Equal(newest) {
		t.Errorf("h1 must use its newest completed OpenSCAP scan: %+v", h1)
	}
	if len(h1.FailedRules) != complianceRulesForAI {
		t.Fatalf("%d rules, want %d", len(h1.FailedRules), complianceRulesForAI)
	}
	if h1.FailedRules[0].Severity != "critical" {
		t.Errorf("worst rule first, got %+v", h1.FailedRules[0])
	}
	for _, r := range h1.FailedRules {
		if r.Severity == "low" || r.Ref == "xccdf_org.ssgproject.content_rule_b" {
			t.Errorf("only failed critical, high and medium rules: %+v", r)
		}
	}
	if h3, ok := got["h3"]; !ok || len(h3.FailedRules) != 0 {
		t.Errorf("h3's scan only warns, so it has no failed rules: %+v", h3)
	}
	for _, id := range []string{"h2", "h5", "nope"} {
		if _, ok := got[id]; ok {
			t.Errorf("%s has no completed OpenSCAP scan", id)
		}
	}

	list, err := ComplianceList(ctx, q, []string{"h3", "h1", "h3"})
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 2 || list[0].HostID != "h3" || list[1].HostID != "h1" {
		t.Errorf("list keeps the given order, once per host: %+v", list)
	}
	if empty, err := ComplianceForAI(ctx, q, nil); err != nil || len(empty) != 0 {
		t.Errorf("no hosts: %v %v", empty, err)
	}
}

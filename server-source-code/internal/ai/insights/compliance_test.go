package insights

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"
)

// promptData decodes the <data> block of a request sent to the provider.
func promptData(t *testing.T, user string) map[string]any {
	t.Helper()
	start, end := strings.Index(user, "<data>\n"), strings.Index(user, "\n</data>")
	if start < 0 || end < start {
		t.Fatalf("no data block in %q", user)
	}
	var m map[string]any
	if err := json.Unmarshal([]byte(user[start+len("<data>\n"):end]), &m); err != nil {
		t.Fatal(err)
	}
	return m
}

func pct(f float64) *float64 { return &f }

func scan(host, id string, score *float64, rules int) Compliance {
	c := Compliance{
		HostID: host, ScanID: id, Profile: "CIS Level 1 Server", Score: score, Passed: 200, Failed: rules,
		ScannedAt: time.Date(2026, 12, 1, 3, 0, 0, 0, time.UTC),
	}
	for i := range rules {
		c.FailedRules = append(c.FailedRules, ComplianceRule{
			Ref: fmt.Sprintf("xccdf_rule_%02d", i), Title: "Disable SSH root login on web-1.corp.example from 203.0.113.7", Severity: "high",
		})
	}
	return c
}

func TestReviewSeesComplianceAliasedAndCapped(t *testing.T) {
	g := &fakeGen{reply: `{"items":[{"text":"host_01 fails 12 high rules and is seeing password guessing.","cited_ids":["compliance:scan-1"]}]}`}
	e, _ := engine(t, g)
	_, host := triageInput()
	c := scan("h1", "scan-1", pct(61.234), 12)
	host.Compliance = &c
	r := e.Review(context.Background(), settings(), host, "rep-1", testAliaser())
	if r.Status != StatusOK || len(r.Output.Items) != 1 {
		t.Fatalf("a compliance citation must be accepted: %#v", r)
	}
	user := g.calls[0].User
	for _, leak := range []string{"web-1.corp.example", "203.0.113.7"} {
		if strings.Contains(user, leak) {
			t.Errorf("%q leaked through a rule title", leak)
		}
	}
	comp := promptData(t, user)["host"].(map[string]any)["compliance"].(map[string]any)
	if comp["id"] != "compliance:scan-1" || comp["host"] != "host_01" || comp["score_percent"] != 61.23 {
		t.Errorf("compliance block %v", comp)
	}
	if n := len(comp["worst_failed_rules"].([]any)); n != maxComplianceRules {
		t.Errorf("%d rules shown, want %d", n, maxComplianceRules)
	}
	if comp["scanned_at"] != "2026-12-01T03:00:00Z" {
		t.Errorf("scanned_at %v", comp["scanned_at"])
	}
}

func TestReviewWithoutComplianceHasNoBlock(t *testing.T) {
	g := &fakeGen{reply: `{"items":[]}`}
	e, _ := engine(t, g)
	_, host := triageInput()
	e.Review(context.Background(), settings(), host, "", testAliaser())
	if _, ok := promptData(t, g.calls[0].User)["host"].(map[string]any)["compliance"]; ok {
		t.Error("a host with no scan must have no compliance block")
	}
}

func TestBriefShowsLowestComplianceFirst(t *testing.T) {
	g := &fakeGen{reply: `{"items":[{"text":"Quiet.","cited_ids":["summary"]}]}`}
	e, _ := engine(t, g)
	var cs []Compliance
	cs = append(cs, scan("h3", "scan-none", nil, 0))
	for i := range 11 {
		cs = append(cs, scan("h1", fmt.Sprintf("scan-%02d", i), pct(float64(90-i)), 1))
	}
	e.Brief(context.Background(), settings(), BriefInput{Hours: 24, Compliance: cs}, testAliaser())
	list := promptData(t, g.calls[0].User)["compliance"].([]any)
	if len(list) != maxBriefCompliance {
		t.Fatalf("%d scans shown, want %d", len(list), maxBriefCompliance)
	}
	if first := list[0].(map[string]any); first["id"] != "compliance:scan-10" {
		t.Errorf("lowest score must come first, got %v", first["id"])
	}
	for _, x := range list {
		if x.(map[string]any)["id"] == "compliance:scan-none" {
			t.Error("a scan without a score must sort last and fall off the cap")
		}
	}
}

func TestNameIncidentCitesCompliance(t *testing.T) {
	g := &fakeGen{reply: `{"title":"Guessing on weak hosts","items":[{"text":"Both fail SSH rules.","cited_ids":["compliance:scan-2"]}]}`}
	e, _ := engine(t, g)
	r := e.NameIncident(context.Background(), settings(), Incident{
		ID: "inc-1", Kind: "source_ip", HostIDs: []string{"h1", "h2"},
		Compliance: []Compliance{scan("h2", "scan-2", pct(40), 2)},
	}, testAliaser())
	if r.Status != StatusOK {
		t.Fatalf("%#v", r)
	}
	if !strings.Contains(g.calls[0].User, `"compliance:scan-2"`) {
		t.Error("incident prompt is missing the scan")
	}
}

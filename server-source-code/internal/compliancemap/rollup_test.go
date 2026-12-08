package compliancemap

import (
	"encoding/json"
	"strings"
	"testing"
)

// fakeLookup is a RuleLookup over a fixed map.
type fakeLookup struct {
	controls map[Source]map[string][]string
	rules    map[string]*RuleRefs
}

func (f fakeLookup) RulesForControl(src Source, c string) []string { return f.controls[src][c] }
func (f fakeLookup) Rule(r string) (*RuleRefs, bool) {
	v, ok := f.rules[r]
	return v, ok
}

func newFake(m map[Source]map[string][]string) fakeLookup {
	f := fakeLookup{controls: m, rules: map[string]*RuleRefs{}}
	for _, byCtl := range m {
		for _, rules := range byCtl {
			for _, r := range rules {
				f.rules[r] = &RuleRefs{Title: r}
			}
		}
	}
	return f
}

func testFramework(basis Source, ctls ...Control) Framework {
	return Framework{ID: "t", Basis: basis, ProfileType: ProfileTypeOpenSCAP, Controls: ctls}
}

func ctl(id, fam string, refs ...string) Control {
	return Control{ID: id, RefIDs: refs, Family: fam, FamilyName: fam + " family"}
}

func controlByID(t *testing.T, r FrameworkRollup, id string) ControlRollup {
	t.Helper()
	for _, c := range r.Controls {
		if c.Control.ID == id {
			return c
		}
	}
	t.Fatalf("control %s missing", id)
	return ControlRollup{}
}

func TestClassify(t *testing.T) {
	scap := map[string]ResultClass{
		"pass": ClassPass, "passed": ClassPass, "fail": ClassFail, "failed": ClassFail, "failure": ClassFail,
		"warn": ClassReview, "warning": ClassReview, "warned": ClassReview, "informational": ClassReview, "error": ClassReview,
		"skip": ClassNone, "skipped": ClassNone, "notapplicable": ClassNone, "not_applicable": ClassNone, "na": ClassNone,
		"notselected": ClassNone, "": ClassNone, "PASS": ClassPass,
	}
	for s, want := range scap {
		if got := ClassifyOpenSCAP(s); got != want {
			t.Errorf("ClassifyOpenSCAP(%q) = %d, want %d", s, got, want)
		}
	}
	docker := map[string]ResultClass{"pass": ClassPass, "warn": ClassReview, "info": ClassNone, "note": ClassNone, "skip": ClassNone, "fail": ClassNone}
	for s, want := range docker {
		if got := ClassifyDockerBench(s); got != want {
			t.Errorf("ClassifyDockerBench(%q) = %d, want %d", s, got, want)
		}
	}
	if Classify(ProfileTypeDockerBench, "warn") != ClassReview || Classify(ProfileTypeOpenSCAP, "fail") != ClassFail {
		t.Error("Classify does not dispatch on profile type")
	}
}

func TestRollupStatuses(t *testing.T) {
	ix := newFake(map[Source]map[string][]string{SourceNIST800171: {
		"3.1.1": {"r1", "r2"},
		"3.1.2": {"r3"},
		"3.1.3": {"r4"},
		"3.1.4": {"r5"},
		"3.1.5": {"r6"},
	}})
	fw := testFramework(SourceNIST800171,
		ctl("3.1.1", "AC", "3.1.1"),   // h1 passes r1, fails r2 -> failing
		ctl("3.1.2", "AC", "3.1.2"),   // review
		ctl("3.1.3", "AC", "3.1.3"),   // passing on h1 only -> partial
		ctl("3.1.4", "AC", "3.1.4"),   // only skipped/notapplicable -> not_assessed
		ctl("3.1.5", "AC", "3.1.5"),   // mapped, no results -> not_assessed
		ctl("3.10.1", "PE", "3.10.1"), // nothing maps -> no_automated_check
	)
	rs := []HostRuleResult{
		{"h1", "r1", ClassPass},
		{"h1", "r2", ClassFail},
		{"h2", "r1", ClassPass},
		{"h1", "r3", ClassReview},
		{"h2", "r3", ClassPass},
		{"h1", "r4", ClassPass},
		{"h1", "r5", ClassNone},
		{"h2", "r5", ClassNone},
		{"h1", "unknown_rule", ClassFail},
	}
	r := Rollup(fw, ix, rs, []string{"h1", "h2", "h3"})

	want := map[string]ControlStatus{
		"3.1.1": StatusFailing, "3.1.2": StatusReview, "3.1.3": StatusPassing,
		"3.1.4": StatusNotAssessed, "3.1.5": StatusNotAssessed, "3.10.1": StatusNoAutomatedCheck,
	}
	for id, st := range want {
		if got := controlByID(t, r, id).Status; got != st {
			t.Errorf("%s = %s, want %s", id, got, st)
		}
	}
	c := controlByID(t, r, "3.1.1")
	if c.RulesMapped != 2 || c.RulesWithResults != 2 || c.HostsFailing != 1 || c.HostsPassing != 1 || c.HostsAssessed != 2 || c.HostsInScope != 3 {
		t.Errorf("3.1.1 = %+v", c)
	}
	if c.PartialHostCoverage {
		t.Error("a failing control must not carry the partial flag")
	}
	if p := controlByID(t, r, "3.1.3"); !p.PartialHostCoverage || p.HostsAssessed != 1 {
		t.Errorf("3.1.3 = %+v", p)
	}
	if n := controlByID(t, r, "3.1.4"); n.RulesMapped != 1 || n.RulesWithResults != 0 || n.HostsAssessed != 0 {
		t.Errorf("3.1.4 = %+v", n)
	}
	if n := controlByID(t, r, "3.10.1"); n.RulesMapped != 0 {
		t.Errorf("3.10.1 = %+v", n)
	}

	wantSum := Summary{Failing: 1, Review: 1, Passing: 1, NotAssessed: 2, NoAutomatedCheck: 1}
	if r.Summary != wantSum {
		t.Errorf("summary = %+v, want %+v", r.Summary, wantSum)
	}
	if r.ControlsTotal != 6 || r.AutomatedCoveragePct != 50 {
		t.Errorf("total %d coverage %v", r.ControlsTotal, r.AutomatedCoveragePct)
	}
	if r.HostsInScope != 3 || r.HostsAssessed != 2 || r.UnmappedRules != 1 {
		t.Errorf("hosts in scope %d assessed %d unmapped %d", r.HostsInScope, r.HostsAssessed, r.UnmappedRules)
	}
	if len(r.Families) != 2 || r.Families[0].ID != "AC" || r.Families[1].Summary.NoAutomatedCheck != 1 || r.Families[0].Name != "AC family" {
		t.Errorf("families = %+v", r.Families)
	}
}

func TestRollupWorstOfAcrossProfiles(t *testing.T) {
	ix := newFake(map[Source]map[string][]string{SourceNIST80053: {"AC-2": {"r1"}}})
	fw := testFramework(SourceNIST80053, ctl("AC-2", "AC", "AC-2"))
	// Two latest scans (say CIS and STIG profiles) both ran r1 on h1.
	for _, order := range [][]ResultClass{{ClassPass, ClassFail}, {ClassFail, ClassPass}, {ClassReview, ClassPass}} {
		rs := []HostRuleResult{{"h1", "r1", order[0]}, {"h1", "r1", order[1]}}
		r := Rollup(fw, ix, rs, []string{"h1"})
		want := statusOf(max(order[0], order[1]))
		if got := r.Controls[0].Status; got != want {
			t.Errorf("%v: status %s, want %s", order, got, want)
		}
		if r.Controls[0].HostsAssessed != 1 {
			t.Errorf("%v: host counted twice: %+v", order, r.Controls[0])
		}
	}
}

func TestRollupEnhancementMatchesExactly(t *testing.T) {
	ix := newFake(map[Source]map[string][]string{SourceNIST80053: {"AC-2(1)": {"r_enh"}, "AC-17": {"r_base"}}})
	fw := testFramework(SourceNIST80053,
		ctl("AC-2", "AC", "AC-2"),
		ctl("AC-2(1)", "AC", "AC-2(1)"),
		ctl("AC-17", "AC", "AC-17"),
		ctl("AC-17(1)", "AC", "AC-17(1)"),
	)
	rs := []HostRuleResult{{"h1", "r_enh", ClassFail}, {"h1", "r_base", ClassFail}}
	r := Rollup(fw, ix, rs, []string{"h1"})
	want := map[string]ControlStatus{"AC-2": StatusNoAutomatedCheck, "AC-2(1)": StatusFailing, "AC-17": StatusFailing, "AC-17(1)": StatusNoAutomatedCheck}
	for id, st := range want {
		if got := controlByID(t, r, id).Status; got != st {
			t.Errorf("%s = %s, want %s", id, got, st)
		}
	}
}

func TestRollupCoverageRounding(t *testing.T) {
	ix := newFake(map[Source]map[string][]string{SourceNIST800171: {"a": {"r1"}}})
	fw := testFramework(SourceNIST800171, ctl("a", "X", "a"), ctl("b", "X", "b"), ctl("c", "X", "c"))
	r := Rollup(fw, ix, []HostRuleResult{{"h1", "r1", ClassPass}}, []string{"h1"})
	if r.AutomatedCoveragePct != 33.3 {
		t.Errorf("coverage = %v, want 33.3", r.AutomatedCoveragePct)
	}
	empty := Rollup(testFramework(SourceNIST800171), ix, nil, nil)
	if empty.AutomatedCoveragePct != 0 || empty.ControlsTotal != 0 {
		t.Errorf("empty = %+v", empty)
	}
}

func TestRollupHostWithResultsCountsAsInScope(t *testing.T) {
	ix := newFake(map[Source]map[string][]string{SourceNIST800171: {"a": {"r1"}}})
	fw := testFramework(SourceNIST800171, ctl("a", "X", "a"))
	r := Rollup(fw, ix, []HostRuleResult{{"h9", "r1", ClassPass}}, []string{"h1"})
	if r.HostsInScope != 2 || r.HostsAssessed != 1 || r.Controls[0].HostsInScope != 2 {
		t.Errorf("rollup = %+v", r)
	}
}

func TestRollupEmptyIndex(t *testing.T) {
	// While the index builds the handler rolls up against an empty lookup: no
	// control can be failing or passing, and nothing is reported unmapped as
	// if it were version skew.
	ix := NewIndex("")
	fw := mustFramework(t, FrameworkCMMCL1)
	r := Rollup(fw, ix, []HostRuleResult{{"h1", "r1", ClassFail}}, []string{"h1"})
	if r.Summary.NoAutomatedCheck != 17 || r.AutomatedCoveragePct != 0 {
		t.Fatalf("summary = %+v", r.Summary)
	}
}

func TestRollupDocker(t *testing.T) {
	ctls := DockerControls([]DockerRule{{RuleRef: "1.1.1", Section: "Host Configuration"}, {RuleRef: "2.1"}})
	fw, _ := FrameworkByID(FrameworkCISDocker)
	fw.Controls = ctls
	rs := []HostRuleResult{
		{"h1", "1.1.1", ClassifyDockerBench("warn")},
		{"h2", "1.1.1", ClassifyDockerBench("pass")},
		{"h1", "2.1", ClassifyDockerBench("pass")},
	}
	r := Rollup(fw, nil, rs, []string{"h1", "h2"})
	if got := controlByID(t, r, "1.1.1"); got.Status != StatusReview || got.RulesMapped != 1 || got.RulesWithResults != 1 {
		t.Errorf("1.1.1 = %+v", got)
	}
	if got := controlByID(t, r, "2.1"); got.Status != StatusPassing || !got.PartialHostCoverage {
		t.Errorf("2.1 = %+v", got)
	}
	if r.Summary.NotAssessed != 0 || r.Summary.NoAutomatedCheck != 0 || r.UnmappedRules != 0 {
		t.Errorf("summary = %+v unmapped %d", r.Summary, r.UnmappedRules)
	}
}

func TestDetailControl(t *testing.T) {
	ix := newFake(map[Source]map[string][]string{SourceNIST80053: {"CM-6": {"r_b", "r_a"}, "CM-6(1)": {"r_c"}}})
	fw := testFramework(SourceNIST80053, ctl("CM-6", "CM", "CM-6", "CM-6(1)"))
	rs := []HostRuleResult{
		{"h1", "r_a", ClassPass},
		{"h1", "r_b", ClassFail},
		{"h2", "r_a", ClassPass},
		{"h2", "r_b", ClassPass},
	}
	d := DetailControl(fw, ix, fw.Controls[0], rs, []string{"h1", "h2", "h3"})
	if d.Status != StatusFailing || d.RulesMapped != 3 || d.RulesWithResults != 2 {
		t.Fatalf("detail = %+v", d.ControlRollup)
	}
	if len(d.Rules) != 3 || d.Rules[0].RuleRef != "r_b" || d.Rules[0].Status != StatusFailing ||
		d.Rules[0].HostsFailing != 1 || d.Rules[0].HostsPassing != 1 {
		t.Errorf("rules = %+v", d.Rules)
	}
	if d.Rules[1].RuleRef != "r_a" || d.Rules[1].Status != StatusPassing || d.Rules[1].HostsPassing != 2 {
		t.Errorf("rule r_a = %+v", d.Rules[1])
	}
	if d.Rules[2].RuleRef != "r_c" || d.Rules[2].Status != StatusNotAssessed || len(d.Rules[2].MatchedRefs) != 1 || d.Rules[2].MatchedRefs[0] != "CM-6(1)" {
		t.Errorf("rule r_c = %+v", d.Rules[2])
	}
	if len(d.Hosts) != 3 {
		t.Fatalf("hosts = %+v", d.Hosts)
	}
	if h := d.Hosts[0]; h.HostID != "h1" || h.Status != StatusFailing || h.RulesFailing != 1 || h.RulesPassing != 1 {
		t.Errorf("h1 = %+v", h)
	}
	if h := d.Hosts[1]; h.HostID != "h2" || h.Status != StatusPassing || h.RulesPassing != 2 {
		t.Errorf("h2 = %+v", h)
	}
	if h := d.Hosts[2]; h.HostID != "h3" || h.Status != StatusNotAssessed {
		t.Errorf("h3 = %+v", h)
	}
}

func TestRollupJSONHasNoCompliantOrScore(t *testing.T) {
	ix := newFake(map[Source]map[string][]string{SourceNIST800171: {"a": {"r1"}}})
	r := Rollup(testFramework(SourceNIST800171, ctl("a", "X", "a")), ix, []HostRuleResult{{"h1", "r1", ClassPass}}, []string{"h1"})
	b, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	s := strings.ToLower(string(b))
	if strings.Contains(s, "compliant") || strings.Contains(s, "score") {
		t.Fatalf("rollup JSON claims compliance: %s", s)
	}
}

func TestCanonicalRule(t *testing.T) {
	ix := newFake(map[Source]map[string][]string{SourceNIST80053: {"AC-2": {ruleIDPrefix + "x"}}})
	fw := testFramework(SourceNIST80053, ctl("AC-2", "AC", "AC-2"))
	r := Rollup(fw, ix, []HostRuleResult{{"h1", "x", ClassFail}}, []string{"h1"})
	if r.Controls[0].Status != StatusFailing || r.UnmappedRules != 0 {
		t.Fatalf("short rule ref not matched: %+v", r.Controls[0])
	}
}

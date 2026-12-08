package compliancemap

import (
	"math"
	"slices"
	"strings"
)

// ResultClass is one stored result reduced to what matters for a control.
// Higher is worse, so the worst of several is their maximum.
type ResultClass int

const (
	ClassNone   ResultClass = iota // skipped, not applicable, informational output
	ClassPass                      // the check passed
	ClassReview                    // the check needs a person to look
	ClassFail                      // the check failed
)

// ClassifyOpenSCAP maps a stored OpenSCAP result status. An "error" result is
// review, not fail: the check did not run to a verdict, and calling that a
// failure would overstate what is known. The agent already maps OpenSCAP's own
// error result to fail before it reaches the server.
func ClassifyOpenSCAP(status string) ResultClass {
	switch strings.ToLower(strings.TrimSpace(status)) {
	case "pass", "passed":
		return ClassPass
	case "fail", "failed", "failure":
		return ClassFail
	case "warn", "warning", "warned", "informational", "error":
		return ClassReview
	}
	return ClassNone
}

// ClassifyDockerBench maps a Docker Bench status. WARN is review, matching the
// compliance dashboard, which treats it as a warning rather than a failure.
func ClassifyDockerBench(status string) ResultClass {
	switch strings.ToLower(strings.TrimSpace(status)) {
	case "pass", "passed":
		return ClassPass
	case "warn", "warning", "warned":
		return ClassReview
	}
	return ClassNone
}

// Classify picks the classifier for a profile type.
func Classify(profileType, status string) ResultClass {
	if profileType == ProfileTypeDockerBench {
		return ClassifyDockerBench(status)
	}
	return ClassifyOpenSCAP(status)
}

// ControlStatus is a control's rolled-up state. There is deliberately no
// "compliant": passing automated checks are evidence, not certification.
type ControlStatus string

const (
	StatusFailing          ControlStatus = "failing"
	StatusReview           ControlStatus = "review"
	StatusPassing          ControlStatus = "passing"
	StatusNotAssessed      ControlStatus = "not_assessed"
	StatusNoAutomatedCheck ControlStatus = "no_automated_check"
)

func statusOf(c ResultClass) ControlStatus {
	switch c {
	case ClassFail:
		return StatusFailing
	case ClassReview:
		return StatusReview
	case ClassPass:
		return StatusPassing
	}
	return StatusNotAssessed
}

// StatusRank orders statuses worst first, for sorting.
func StatusRank(s ControlStatus) int {
	switch s {
	case StatusFailing:
		return 0
	case StatusReview:
		return 1
	case StatusPassing:
		return 2
	case StatusNotAssessed:
		return 3
	}
	return 4
}

// HostRuleResult is one latest result for a rule on a host.
type HostRuleResult struct {
	HostID  string
	RuleRef string
	Class   ResultClass
}

// Summary counts controls by status.
type Summary struct {
	Failing          int `json:"failing"`
	Review           int `json:"review"`
	Passing          int `json:"passing"`
	NotAssessed      int `json:"not_assessed"`
	NoAutomatedCheck int `json:"no_automated_check"`
}

func (s *Summary) add(st ControlStatus) {
	switch st {
	case StatusFailing:
		s.Failing++
	case StatusReview:
		s.Review++
	case StatusPassing:
		s.Passing++
	case StatusNotAssessed:
		s.NotAssessed++
	default:
		s.NoAutomatedCheck++
	}
}

// ControlRollup is one control's fleet-wide state.
type ControlRollup struct {
	Control          Control
	Status           ControlStatus
	RulesMapped      int // rules the index maps to the control
	RulesWithResults int // of those, rules with a pass, review or fail result
	HostsFailing     int
	HostsReview      int
	HostsPassing     int
	HostsAssessed    int // hosts with a pass, review or fail result on a mapped rule
	HostsInScope     int
	// PartialHostCoverage is set when the control is passing but some in-scope
	// hosts had no result for it, so "passing" covers only part of the fleet.
	PartialHostCoverage bool
}

// FamilyRollup summarises one control family.
type FamilyRollup struct {
	ID      string
	Name    string
	Summary Summary
}

// FrameworkRollup is a framework's state across the hosts in scope.
type FrameworkRollup struct {
	Framework     Framework
	Summary       Summary
	ControlsTotal int
	// AutomatedCoveragePct is the share of controls with any automated result
	// (failing, review or passing). It measures evidence, not compliance.
	AutomatedCoveragePct float64
	HostsInScope         int
	HostsAssessed        int
	// UnmappedRules counts rules with results that the server's SSG content does
	// not know, usually because a host runs a different SSG release. They cannot
	// be mapped to any control.
	UnmappedRules int
	Controls      []ControlRollup
	Families      []FamilyRollup
}

// results indexes classified results by rule, then host, keeping the worst.
type results struct {
	byRule map[string]map[string]ResultClass
	hosts  map[string]bool // hosts with at least one classified result
}

func indexResults(ix RuleLookup, rs []HostRuleResult) results {
	out := results{byRule: map[string]map[string]ResultClass{}, hosts: map[string]bool{}}
	for _, r := range rs {
		if r.Class == ClassNone || r.RuleRef == "" || r.HostID == "" {
			continue
		}
		ref := CanonicalRuleRef(ix, r.RuleRef)
		m := out.byRule[ref]
		if m == nil {
			m = map[string]ResultClass{}
			out.byRule[ref] = m
		}
		m[r.HostID] = max(m[r.HostID], r.Class)
		out.hosts[r.HostID] = true
	}
	return out
}

// CanonicalRuleRef maps a short rule ref to the full XCCDF id the index uses, so
// a result stored either way meets the index's rule lists.
func CanonicalRuleRef(ix RuleLookup, ref string) string {
	if ix == nil || strings.HasPrefix(ref, ruleIDPrefix) {
		return ref
	}
	if _, ok := ix.Rule(ruleIDPrefix + ref); ok {
		return ruleIDPrefix + ref
	}
	return ref
}

// MappedRule is a rule mapped to a control and the control ids it matched.
type MappedRule struct {
	RuleRef     string
	MatchedRefs []string
}

// MappedRules returns the rules behind a control. Matching is exact: an 800-53
// enhancement such as AC-2(1) does not count toward AC-2, nor AC-2 toward its
// enhancements. A cis_docker control is its own single rule.
func MappedRules(fw Framework, ix RuleLookup, c Control) []MappedRule {
	if fw.Basis == "" {
		out := make([]MappedRule, 0, len(c.RefIDs))
		for _, id := range c.RefIDs {
			out = append(out, MappedRule{RuleRef: id, MatchedRefs: []string{id}})
		}
		return out
	}
	if ix == nil {
		return nil
	}
	byRule := map[string][]string{}
	var order []string
	for _, ref := range c.RefIDs {
		for _, rule := range ix.RulesForControl(fw.Basis, ref) {
			if _, seen := byRule[rule]; !seen {
				order = append(order, rule)
			}
			byRule[rule] = append(byRule[rule], ref)
		}
	}
	slices.Sort(order)
	out := make([]MappedRule, len(order))
	for i, rule := range order {
		out[i] = MappedRule{RuleRef: rule, MatchedRefs: byRule[rule]}
	}
	return out
}

func scopeSet(hostsInScope []string, res results) map[string]bool {
	scope := make(map[string]bool, len(hostsInScope))
	for _, h := range hostsInScope {
		scope[h] = true
	}
	// A host with results is assessed, and an assessed host is in scope even if
	// its compliance settings have since changed, so hosts_assessed can never
	// exceed hosts_in_scope.
	for h := range res.hosts {
		scope[h] = true
	}
	return scope
}

// perHost returns each host's worst class over the given rules, and how many
// of the rules have any classified result.
func perHost(res results, rules []MappedRule) (map[string]ResultClass, int) {
	hosts := map[string]ResultClass{}
	withResults := 0
	for _, r := range rules {
		m := res.byRule[r.RuleRef]
		if len(m) == 0 {
			continue
		}
		withResults++
		for h, c := range m {
			hosts[h] = max(hosts[h], c)
		}
	}
	return hosts, withResults
}

func rollupControl(fw Framework, ix RuleLookup, c Control, res results, inScope int) ControlRollup {
	rules := MappedRules(fw, ix, c)
	hosts, withResults := perHost(res, rules)
	cr := ControlRollup{Control: c, RulesMapped: len(rules), RulesWithResults: withResults, HostsInScope: inScope}
	for _, cl := range hosts {
		switch cl {
		case ClassFail:
			cr.HostsFailing++
		case ClassReview:
			cr.HostsReview++
		case ClassPass:
			cr.HostsPassing++
		}
	}
	cr.HostsAssessed = cr.HostsFailing + cr.HostsReview + cr.HostsPassing
	switch {
	case cr.HostsFailing > 0:
		cr.Status = StatusFailing
	case cr.HostsReview > 0:
		cr.Status = StatusReview
	case cr.HostsPassing > 0:
		cr.Status = StatusPassing
		cr.PartialHostCoverage = cr.HostsAssessed < cr.HostsInScope
	case len(rules) > 0:
		cr.Status = StatusNotAssessed
	default:
		cr.Status = StatusNoAutomatedCheck
	}
	return cr
}

// Rollup computes every control's status for a framework from the latest
// results of the framework's profile type. hostsInScope lists the hosts the
// framework applies to.
func Rollup(fw Framework, ix RuleLookup, rs []HostRuleResult, hostsInScope []string) FrameworkRollup {
	res := indexResults(ix, rs)
	scope := scopeSet(hostsInScope, res)
	out := FrameworkRollup{
		Framework:     fw,
		ControlsTotal: len(fw.Controls),
		HostsInScope:  len(scope),
		HostsAssessed: len(res.hosts),
		Controls:      make([]ControlRollup, 0, len(fw.Controls)),
	}
	famIdx := map[string]int{}
	for _, c := range fw.Controls {
		cr := rollupControl(fw, ix, c, res, len(scope))
		out.Controls = append(out.Controls, cr)
		out.Summary.add(cr.Status)
		i, ok := famIdx[c.Family]
		if !ok {
			i = len(out.Families)
			famIdx[c.Family] = i
			out.Families = append(out.Families, FamilyRollup{ID: c.Family, Name: c.FamilyName})
		}
		out.Families[i].Summary.add(cr.Status)
	}
	if out.ControlsTotal > 0 {
		assessed := out.Summary.Failing + out.Summary.Review + out.Summary.Passing
		out.AutomatedCoveragePct = math.Round(float64(assessed)/float64(out.ControlsTotal)*1000) / 10
	}
	if fw.Basis != "" && ix != nil {
		for ref := range res.byRule {
			if _, ok := ix.Rule(ref); !ok {
				out.UnmappedRules++
			}
		}
	}
	return out
}

// RuleDetail is one mapped rule's state across hosts.
type RuleDetail struct {
	RuleRef      string
	MatchedRefs  []string
	Status       ControlStatus // failing, review, passing or not_assessed
	HostsFailing int
	HostsReview  int
	HostsPassing int
}

// HostDetail is one in-scope host's state for a control.
type HostDetail struct {
	HostID       string
	Status       ControlStatus // failing, review, passing or not_assessed
	RulesFailing int
	RulesReview  int
	RulesPassing int
}

// ControlDetail is a control's state broken down by rule and by host.
type ControlDetail struct {
	ControlRollup
	Rules []RuleDetail
	Hosts []HostDetail
}

// DetailControl explains one control: every mapped rule with its host counts,
// and every in-scope host with its rule counts. Rules and hosts are ordered
// worst first, then by id.
func DetailControl(fw Framework, ix RuleLookup, c Control, rs []HostRuleResult, hostsInScope []string) ControlDetail {
	res := indexResults(ix, rs)
	scope := scopeSet(hostsInScope, res)
	d := ControlDetail{ControlRollup: rollupControl(fw, ix, c, res, len(scope))}

	rules := MappedRules(fw, ix, c)
	hostRules := map[string]*HostDetail{}
	for h := range scope {
		hostRules[h] = &HostDetail{HostID: h}
	}
	for _, r := range rules {
		rd := RuleDetail{RuleRef: r.RuleRef, MatchedRefs: r.MatchedRefs}
		worst := ClassNone
		for h, cl := range res.byRule[r.RuleRef] {
			worst = max(worst, cl)
			hd := hostRules[h]
			switch cl {
			case ClassFail:
				rd.HostsFailing++
				hd.RulesFailing++
			case ClassReview:
				rd.HostsReview++
				hd.RulesReview++
			case ClassPass:
				rd.HostsPassing++
				hd.RulesPassing++
			}
		}
		rd.Status = statusOf(worst)
		d.Rules = append(d.Rules, rd)
	}
	for _, hd := range hostRules {
		switch {
		case hd.RulesFailing > 0:
			hd.Status = StatusFailing
		case hd.RulesReview > 0:
			hd.Status = StatusReview
		case hd.RulesPassing > 0:
			hd.Status = StatusPassing
		default:
			hd.Status = StatusNotAssessed
		}
		d.Hosts = append(d.Hosts, *hd)
	}
	slices.SortFunc(d.Rules, func(a, b RuleDetail) int {
		if r := StatusRank(a.Status) - StatusRank(b.Status); r != 0 {
			return r
		}
		return strings.Compare(a.RuleRef, b.RuleRef)
	})
	slices.SortFunc(d.Hosts, func(a, b HostDetail) int {
		if r := StatusRank(a.Status) - StatusRank(b.Status); r != 0 {
			return r
		}
		return strings.Compare(a.HostID, b.HostID)
	})
	return d
}

// FindControl returns the control with the given id, matching
// case-insensitively so a hand-typed "ac-2(1)" still resolves.
func FindControl(fw Framework, id string) (Control, bool) {
	for _, c := range fw.Controls {
		if c.ID == id {
			return c, true
		}
	}
	for _, c := range fw.Controls {
		if strings.EqualFold(c.ID, id) {
			return c, true
		}
	}
	return Control{}, false
}

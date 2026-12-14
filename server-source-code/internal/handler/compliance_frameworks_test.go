package handler

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/PatchMon/PatchMon/server-source-code/internal/compliancemap"
	"github.com/PatchMon/PatchMon/server-source-code/internal/db"
	"github.com/PatchMon/PatchMon/server-source-code/internal/store"
	"github.com/go-chi/chi/v5"
)

const (
	fwHostA = "11111111-1111-1111-1111-111111111111"
	fwHostB = "22222222-2222-2222-2222-222222222222"
	fwHostC = "33333333-3333-3333-3333-333333333333"

	fwRuleX       = "xccdf_org.ssgproject.content_rule_x"
	fwRuleUnknown = "xccdf_org.ssgproject.content_rule_not_in_index"
)

type fakeFrameworkInputs struct {
	byType   map[string]*store.FrameworkInputs
	err      error
	calls    []string
	watchdog *store.WatchdogEvidence
	wdErr    error
	wdHost   *string
	wdSince  time.Time
}

func (f *fakeFrameworkInputs) LoadWatchdogEvidence(_ context.Context, hostID *string, since time.Time) (*store.WatchdogEvidence, error) {
	f.calls = append(f.calls, "watchdog")
	f.wdHost, f.wdSince = hostID, since
	if f.wdErr != nil {
		return nil, f.wdErr
	}
	if f.watchdog == nil {
		return &store.WatchdogEvidence{Since: since, Signals: map[string]store.WatchdogSignalEvidence{}}, nil
	}
	return f.watchdog, nil
}

func (f *fakeFrameworkInputs) LoadFrameworkInputs(_ context.Context, profileType string, hostID *string) (*store.FrameworkInputs, error) {
	f.calls = append(f.calls, profileType)
	if f.err != nil {
		return nil, f.err
	}
	in := f.byType[profileType]
	if in == nil {
		in = &store.FrameworkInputs{}
	}
	if hostID == nil {
		return in, nil
	}
	out := &store.FrameworkInputs{}
	for _, r := range in.Results {
		if r.HostID == *hostID {
			out.Results = append(out.Results, r)
		}
	}
	for _, h := range in.Hosts {
		if h.HostID == *hostID {
			out.Hosts = append(out.Hosts, h)
		}
	}
	return out, nil
}

type fakeFrameworkIndex struct {
	status  compliancemap.IndexStatus
	rules   map[string]*compliancemap.RuleRefs
	control map[compliancemap.Source]map[string][]string
}

func (f *fakeFrameworkIndex) Snapshot() compliancemap.IndexSnapshot {
	return compliancemap.IndexSnapshot{Status: f.status, SSGVersion: "0.1.79", RulesIndexed: len(f.rules)}
}

func (f *fakeFrameworkIndex) RulesForControl(src compliancemap.Source, c string) []string {
	return f.control[src][c]
}

func (f *fakeFrameworkIndex) Rule(ref string) (*compliancemap.RuleRefs, bool) {
	r, ok := f.rules[ref]
	return r, ok
}

// newFrameworksTest wires the handler behind chi with the production routes.
// Rule x maps to 800-171 3.1.1 and 800-53 AC-2(1); host A fails it, host B
// passes it, host C is in scope without results, and host B also passes a
// rule the index does not know.
func newFrameworksTest(status compliancemap.IndexStatus) (http.Handler, *fakeFrameworkInputs) {
	scanned := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	inputs := &fakeFrameworkInputs{byType: map[string]*store.FrameworkInputs{
		compliancemap.ProfileTypeOpenSCAP: {
			Results: []db.GetFrameworkResultsFromScansRow{
				{HostID: fwHostB, RuleID: "rule-x-b", RuleRef: fwRuleX, Title: "Rule X", Severity: strp("medium"), ProfileType: "openscap", Status: "pass"},
				{HostID: fwHostA, RuleID: "rule-x-a", RuleRef: fwRuleX, Title: "Rule X", Severity: strp("high"), ProfileType: "openscap", Status: "fail"},
				{HostID: fwHostB, RuleID: "rule-u", RuleRef: fwRuleUnknown, Title: "Unknown", ProfileType: "openscap", Status: "pass"},
			},
			Hosts: []store.FrameworkHostRow{
				{HostID: fwHostA, Hostname: strp("a.example.com"), FriendlyName: "Alpha", InScope: true, LastScanAt: &scanned},
				{HostID: fwHostB, Hostname: strp("b.example.com"), FriendlyName: "Bravo", InScope: true, LastScanAt: &scanned},
				{HostID: fwHostC, Hostname: strp("c.example.com"), FriendlyName: "Charlie", InScope: true},
			},
		},
		compliancemap.ProfileTypeDockerBench: {
			Results: []db.GetFrameworkResultsFromScansRow{
				{HostID: fwHostA, RuleID: "d-214", RuleRef: "2.14", Title: "Restrict containers", Section: strp("Docker daemon configuration"), ProfileType: "docker-bench", Status: "warn"},
				{HostID: fwHostA, RuleID: "d-12", RuleRef: "1.2", Title: "Harden the host", Section: strp("Host Configuration"), ProfileType: "docker-bench", Status: "pass"},
				{HostID: fwHostA, RuleID: "d-210", RuleRef: "2.10", Title: "User namespaces", Section: strp("Docker daemon configuration"), ProfileType: "docker-bench", Status: "pass"},
			},
			Hosts: []store.FrameworkHostRow{{HostID: fwHostA, FriendlyName: "Alpha", InScope: true}},
		},
	}}
	ix := &fakeFrameworkIndex{
		status: status,
		rules:  map[string]*compliancemap.RuleRefs{fwRuleX: {Title: "Index title for X"}},
		control: map[compliancemap.Source]map[string][]string{
			compliancemap.SourceNIST800171: {"3.1.1": {fwRuleX}},
			compliancemap.SourceNIST80053:  {"AC-2(1)": {fwRuleX}},
		},
	}
	h := &ComplianceFrameworksHandler{inputs: inputs, index: ix}
	r := chi.NewRouter()
	r.Get("/compliance/frameworks", h.List)
	r.Get("/compliance/frameworks/{frameworkId}", h.Get)
	r.Get("/compliance/frameworks/{frameworkId}/controls/{controlId}", h.GetControl)
	return r, inputs
}

func doFrameworks(t *testing.T, h http.Handler, path string) (int, map[string]any) {
	t.Helper()
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
	var body map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("%s: decoding %q: %v", path, rec.Body.String(), err)
	}
	return rec.Code, body
}

// forbiddenKeys walks a decoded response for keys that would claim a verdict.
func forbiddenKeys(t *testing.T, path string, v any) {
	t.Helper()
	switch x := v.(type) {
	case map[string]any:
		for k, child := range x {
			if k == "compliant" || k == "score" || k == "compliance_score" {
				t.Errorf("%s: response carries %q", path, k)
			}
			forbiddenKeys(t, path, child)
		}
	case []any:
		for _, child := range x {
			forbiddenKeys(t, path, child)
		}
	}
}

func findFramework(t *testing.T, body map[string]any, id string) map[string]any {
	t.Helper()
	for _, f := range body["frameworks"].([]any) {
		if m := f.(map[string]any); m["id"] == id {
			return m
		}
	}
	t.Fatalf("framework %s missing", id)
	return nil
}

func findControl(t *testing.T, body map[string]any, id string) map[string]any {
	t.Helper()
	for _, c := range body["controls"].([]any) {
		if m := c.(map[string]any); m["id"] == id {
			return m
		}
	}
	t.Fatalf("control %s missing", id)
	return nil
}

func TestFrameworksListReady(t *testing.T) {
	h, inputs := newFrameworksTest(compliancemap.IndexReady)
	code, body := doFrameworks(t, h, "/compliance/frameworks")
	if code != http.StatusOK {
		t.Fatalf("status %d: %v", code, body)
	}
	forbiddenKeys(t, "list", body)
	if body["disclaimer"] != frameworkDisclaimer {
		t.Errorf("disclaimer = %v", body["disclaimer"])
	}
	if idx := body["index"].(map[string]any); idx["status"] != "ready" || idx["ssg_version"] != "0.1.79" {
		t.Errorf("index = %v", idx)
	}
	if scope := body["scope"].(map[string]any); scope["host_id"] != nil {
		t.Errorf("scope = %v", scope)
	}
	if n := len(body["frameworks"].([]any)); n != len(compliancemap.Frameworks()) {
		t.Errorf("%d frameworks", n)
	}
	// Each profile type is loaded once per request, not once per framework.
	if len(inputs.calls) != 2 {
		t.Errorf("store calls = %v", inputs.calls)
	}

	l2 := findFramework(t, body, compliancemap.FrameworkCMMCL2)
	sum := l2["summary"].(map[string]any)
	if sum["failing"] != 1.0 || sum["passing"] != 0.0 || sum["no_automated_check"] != 109.0 {
		t.Errorf("cmmc_l2 summary = %v", sum)
	}
	if l2["controls_total"] != 110.0 || l2["hosts_in_scope"] != 3.0 || l2["hosts_assessed"] != 2.0 || l2["unmapped_rules"] != 1.0 {
		t.Errorf("cmmc_l2 = %v", l2)
	}
	if l2["automated_coverage_pct"] != 0.9 {
		t.Errorf("coverage = %v, want 0.9 (1 of 110)", l2["automated_coverage_pct"])
	}
	if l2["basis"] != "nist_800_171" {
		t.Errorf("basis = %v", l2["basis"])
	}

	docker := findFramework(t, body, compliancemap.FrameworkCISDocker)
	if docker["basis"] != "" || docker["controls_total"] != 3.0 || docker["unmapped_rules"] != 0.0 {
		t.Errorf("cis_docker = %v", docker)
	}
	if s := docker["summary"].(map[string]any); s["review"] != 1.0 || s["passing"] != 2.0 {
		t.Errorf("cis_docker summary = %v", s)
	}
}

func TestFrameworksIndexNotReady(t *testing.T) {
	for _, st := range []compliancemap.IndexStatus{compliancemap.IndexBuilding, compliancemap.IndexUnavailable, compliancemap.IndexError} {
		t.Run(string(st), func(t *testing.T) {
			h, _ := newFrameworksTest(st)
			code, body := doFrameworks(t, h, "/compliance/frameworks")
			if code != http.StatusOK {
				t.Fatalf("status %d", code)
			}
			if body["index"].(map[string]any)["status"] != string(st) {
				t.Errorf("index = %v", body["index"])
			}
			l2 := findFramework(t, body, compliancemap.FrameworkCMMCL2)
			sum := l2["summary"].(map[string]any)
			// Without an index nothing maps, so nothing fails and nothing is
			// counted as unmapped: the results are not wrong, just unexplained.
			if sum["no_automated_check"] != 110.0 || sum["failing"] != 0.0 || l2["unmapped_rules"] != 0.0 {
				t.Errorf("cmmc_l2 = %v", l2)
			}
			// Docker Bench needs no index.
			if d := findFramework(t, body, compliancemap.FrameworkCISDocker); d["controls_total"] != 3.0 {
				t.Errorf("cis_docker = %v", d)
			}

			code, body = doFrameworks(t, h, "/compliance/frameworks/nist_800_53_r5/controls/AC-2%281%29")
			if code != http.StatusOK {
				t.Fatalf("control status %d", code)
			}
			if c := body["control"].(map[string]any); c["status"] != "no_automated_check" {
				t.Errorf("control = %v", c)
			}
		})
	}
}

func TestFrameworksNilIndexIsUnavailable(t *testing.T) {
	h := NewComplianceFrameworksHandler(nil, nil)
	if h.index != nil {
		t.Fatal("a nil *Index must leave the interface nil")
	}
	snap, lookup := h.lookup()
	if snap.Status != compliancemap.IndexUnavailable || lookup != nil {
		t.Fatalf("snapshot %v lookup %v", snap, lookup)
	}
}

func TestFrameworkDetail(t *testing.T) {
	h, _ := newFrameworksTest(compliancemap.IndexReady)
	code, body := doFrameworks(t, h, "/compliance/frameworks/nist_800_171_r2")
	if code != http.StatusOK {
		t.Fatalf("status %d: %v", code, body)
	}
	forbiddenKeys(t, "detail", body)
	if fw := body["framework"].(map[string]any); fw["id"] != "nist_800_171_r2" || fw["controls_total"] != 110.0 {
		t.Errorf("framework = %v", fw)
	}
	if n := len(body["families"].([]any)); n != 14 {
		t.Errorf("%d families, want 14", n)
	}
	c := findControl(t, body, "3.1.1")
	if c["status"] != "failing" || c["hosts_failing"] != 1.0 || c["hosts_passing"] != 1.0 ||
		c["hosts_assessed"] != 2.0 || c["hosts_in_scope"] != 3.0 || c["rules_mapped"] != 1.0 || c["family"] != "AC" {
		t.Errorf("3.1.1 = %v", c)
	}
	if _, ok := c["host_coverage"]; ok {
		t.Errorf("host_coverage set on a failing control: %v", c)
	}

	// Filters narrow the controls; the summary still covers the framework.
	code, body = doFrameworks(t, h, "/compliance/frameworks/nist_800_171_r2?status=failing")
	if code != http.StatusOK {
		t.Fatalf("status %d", code)
	}
	if ctrls := body["controls"].([]any); len(ctrls) != 1 {
		t.Errorf("status=failing returned %d controls", len(ctrls))
	}
	if s := body["framework"].(map[string]any)["summary"].(map[string]any); s["no_automated_check"] != 109.0 {
		t.Errorf("filtered summary = %v", s)
	}
	_, body = doFrameworks(t, h, "/compliance/frameworks/nist_800_171_r2?family=ia")
	for _, c := range body["controls"].([]any) {
		if c.(map[string]any)["family"] != "IA" {
			t.Fatalf("family=ia returned %v", c)
		}
	}
	if len(body["controls"].([]any)) == 0 {
		t.Error("family=ia returned nothing")
	}

	// Host scope: host B alone passes 3.1.1, so the control is passing but
	// only for the one host in scope, which is full coverage.
	_, body = doFrameworks(t, h, "/compliance/frameworks/nist_800_171_r2?host_id="+fwHostB)
	if c := findControl(t, body, "3.1.1"); c["status"] != "passing" || c["hosts_in_scope"] != 1.0 {
		t.Errorf("scoped 3.1.1 = %v", c)
	} else if _, ok := c["host_coverage"]; ok {
		t.Errorf("single-host passing control flagged partial: %v", c)
	}
	if s := body["scope"].(map[string]any); s["host_id"] != fwHostB {
		t.Errorf("scope = %v", s)
	}
}

func TestFrameworkDetailPartialCoverage(t *testing.T) {
	h, inputs := newFrameworksTest(compliancemap.IndexReady)
	// Drop host A's failure: B passes, C has nothing, so passing is partial.
	in := inputs.byType[compliancemap.ProfileTypeOpenSCAP]
	in.Results = in.Results[:1]
	_, body := doFrameworks(t, h, "/compliance/frameworks/cmmc_l1")
	c := findControl(t, body, "AC.L1-3.1.1")
	if c["status"] != "passing" || c["host_coverage"] != "partial" {
		t.Errorf("AC.L1-3.1.1 = %v", c)
	}
}

func TestFrameworkControl(t *testing.T) {
	h, _ := newFrameworksTest(compliancemap.IndexReady)
	for _, path := range []string{
		"/compliance/frameworks/nist_800_53_r5/controls/AC-2%281%29",
		"/compliance/frameworks/nist_800_53_r5/controls/ac-2%281%29",
		"/compliance/frameworks/fedramp_moderate/controls/AC-2(1)",
	} {
		code, body := doFrameworks(t, h, path)
		if code != http.StatusOK {
			t.Fatalf("%s: status %d: %v", path, code, body)
		}
		forbiddenKeys(t, path, body)
		c := body["control"].(map[string]any)
		if c["id"] != "AC-2(1)" || c["status"] != "failing" {
			t.Fatalf("%s: control = %v", path, c)
		}
		rules := body["rules"].([]any)
		if len(rules) != 1 {
			t.Fatalf("%s: rules = %v", path, rules)
		}
		r := rules[0].(map[string]any)
		// The failing host's row supplies the id and severity.
		if r["rule_id"] != "rule-x-a" || r["severity"] != "high" || r["title"] != "Rule X" ||
			r["status"] != "failing" || r["hosts_failing"] != 1.0 || r["hosts_passing"] != 1.0 {
			t.Errorf("%s: rule = %v", path, r)
		}
		hosts := body["hosts"].([]any)
		if len(hosts) != 3 {
			t.Fatalf("%s: hosts = %v", path, hosts)
		}
		first := hosts[0].(map[string]any)
		if first["host_id"] != fwHostA || first["status"] != "failing" || first["friendly_name"] != "Alpha" ||
			first["hostname"] != "a.example.com" || first["last_scan_at"] != "2026-12-01T10:00:00Z" {
			t.Errorf("%s: first host = %v", path, first)
		}
		last := hosts[2].(map[string]any)
		if last["host_id"] != fwHostC || last["status"] != "not_assessed" || last["last_scan_at"] != nil {
			t.Errorf("%s: last host = %v", path, last)
		}
	}
}

func TestFrameworkControlRuleWithoutResults(t *testing.T) {
	h, inputs := newFrameworksTest(compliancemap.IndexReady)
	inputs.byType[compliancemap.ProfileTypeOpenSCAP].Results = nil
	code, body := doFrameworks(t, h, "/compliance/frameworks/nist_800_171_r2/controls/3.1.1")
	if code != http.StatusOK {
		t.Fatalf("status %d", code)
	}
	r := body["rules"].([]any)[0].(map[string]any)
	if r["rule_id"] != nil || r["severity"] != nil || r["title"] != "Index title for X" || r["status"] != "not_assessed" {
		t.Errorf("rule = %v", r)
	}
	if c := body["control"].(map[string]any); c["status"] != "not_assessed" {
		t.Errorf("control = %v", c)
	}
}

func TestFrameworkDockerControl(t *testing.T) {
	h, _ := newFrameworksTest(compliancemap.IndexBuilding)
	code, body := doFrameworks(t, h, "/compliance/frameworks/cis_docker")
	if code != http.StatusOK {
		t.Fatalf("status %d", code)
	}
	ids := []string{}
	for _, c := range body["controls"].([]any) {
		ids = append(ids, c.(map[string]any)["id"].(string))
	}
	if strings.Join(ids, ",") != "1.2,2.10,2.14" {
		t.Errorf("docker controls = %v", ids)
	}
	code, body = doFrameworks(t, h, "/compliance/frameworks/cis_docker/controls/2.14")
	if code != http.StatusOK {
		t.Fatalf("status %d", code)
	}
	c := body["control"].(map[string]any)
	if c["status"] != "review" || c["family_name"] != "Docker daemon configuration" {
		t.Errorf("control = %v", c)
	}
	if r := body["rules"].([]any)[0].(map[string]any); r["rule_id"] != "d-214" || r["rule_ref"] != "2.14" {
		t.Errorf("rule = %v", r)
	}
}

func TestFrameworksErrors(t *testing.T) {
	h, inputs := newFrameworksTest(compliancemap.IndexReady)
	cases := []struct {
		path string
		want int
	}{
		{"/compliance/frameworks/nope", http.StatusNotFound},
		{"/compliance/frameworks/nope/controls/3.1.1", http.StatusNotFound},
		{"/compliance/frameworks/nist_800_171_r2/controls/9.9.9", http.StatusNotFound},
		{"/compliance/frameworks/cis_docker/controls/9.9", http.StatusNotFound},
		{"/compliance/frameworks?host_id=not-a-uuid", http.StatusBadRequest},
		{"/compliance/frameworks/cmmc_l1?host_id=not-a-uuid", http.StatusBadRequest},
		{"/compliance/frameworks/cmmc_l1/controls/AC.L1-3.1.1?host_id=x", http.StatusBadRequest},
		{"/compliance/frameworks/cmmc_l1?status=compliant", http.StatusBadRequest},
		{"/compliance/frameworks?host_id=44444444-4444-4444-4444-444444444444", http.StatusNotFound},
	}
	for _, tc := range cases {
		code, body := doFrameworks(t, h, tc.path)
		if code != tc.want {
			t.Errorf("%s: status %d, want %d (%v)", tc.path, code, tc.want, body)
		}
		if _, ok := body["error"]; !ok {
			t.Errorf("%s: no error message: %v", tc.path, body)
		}
	}

	inputs.err = errors.New("db down")
	if code, _ := doFrameworks(t, h, "/compliance/frameworks"); code != http.StatusInternalServerError {
		t.Errorf("store error: status %d", code)
	}
}

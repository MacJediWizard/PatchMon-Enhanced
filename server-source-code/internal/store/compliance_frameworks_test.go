package store

import (
	"context"
	"slices"
	"testing"
	"time"

	"github.com/PatchMon/PatchMon/server-source-code/internal/pgtest"
)

// frameworkFixture seeds a fresh database:
//
//	h1  compliance + openscap on; completed scans on two openscap profiles,
//	    plus a failed and a running scan that must be ignored
//	h2  compliance + openscap on, never scanned
//	h3  compliance off, but has an openscap scan
//	h4  compliance off, no scans
//	h5  compliance + docker bench on, one docker-bench scan
func frameworkFixture(t *testing.T) (*ComplianceStore, func(string, ...any), time.Time) {
	t.Helper()
	d := pgtest.OpenEmpty(t)
	ctx := context.Background()
	write := d.Exec
	run := func(sql string, args ...any) {
		t.Helper()
		if _, err := write(ctx, sql, args...); err != nil {
			t.Fatalf("%s: %v", sql, err)
		}
	}
	for _, h := range []struct {
		id                         string
		compliance, oscap, dockerB bool
	}{
		{"h1", true, true, false},
		{"h2", true, true, false},
		{"h3", false, false, false},
		{"h4", false, false, false},
		{"h5", true, false, true},
	} {
		run(`INSERT INTO hosts (id, friendly_name, hostname, os_type, os_version, updated_at, api_id, api_key,
			compliance_enabled, compliance_openscap_enabled, compliance_docker_bench_enabled)
			VALUES ($1, $1 || '-name', $1 || '.example.com', 'linux', '1', now(), $1, $1, $2, $3, $4)`,
			h.id, h.compliance, h.oscap, h.dockerB)
	}
	run(`INSERT INTO compliance_profiles (id, name, type, updated_at) VALUES
		('p-os', 'xccdf_org.ssgproject.content_profile_cis', 'openscap', now()),
		('p-os2', 'xccdf_org.ssgproject.content_profile_stig', 'openscap', now()),
		('p-db', 'docker-bench', 'docker-bench', now())`)
	run(`INSERT INTO compliance_rules (id, profile_id, rule_ref, title, severity, section) VALUES
		('r-a', 'p-os', 'xccdf_org.ssgproject.content_rule_a', 'Rule A', 'high', NULL),
		('r-b', 'p-os', 'xccdf_org.ssgproject.content_rule_b', 'Rule B', 'low', NULL),
		('r-c', 'p-os', 'xccdf_org.ssgproject.content_rule_c', 'Rule C', 'medium', NULL),
		('r-e', 'p-os2', 'xccdf_org.ssgproject.content_rule_e', 'Rule E', 'low', NULL),
		('r-d', 'p-db', '2.14', 'Restrict containers', NULL, 'Docker daemon configuration')`)

	newest := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	run(`INSERT INTO compliance_scans (id, host_id, profile_id, started_at, completed_at, status, updated_at) VALUES
		('s-h1-old', 'h1', 'p-os', $1, $1, 'failed', now()),
		('s-h1-p2', 'h1', 'p-os2', $1, $1, 'completed', now()),
		('s-h1-new', 'h1', 'p-os', $2, $2, 'completed', now()),
		('s-h1-run', 'h1', 'p-os', $3, NULL, 'running', now()),
		('s-h3', 'h3', 'p-os', $1, $1, 'completed', now()),
		('s-h5', 'h5', 'p-db', $2, $2, 'completed', now())`,
		newest.Add(-48*time.Hour), newest, newest.Add(time.Hour))
	run(`INSERT INTO compliance_results (scan_id, rule_id, status) VALUES
		('s-h1-old', 'r-a', 'fail'),
		('s-h1-p2', 'r-e', 'informational'),
		('s-h1-new', 'r-a', 'pass'),
		('s-h1-new', 'r-b', 'notapplicable'),
		('s-h1-new', 'r-c', 'fail'),
		('s-h1-run', 'r-b', 'fail'),
		('s-h3', 'r-a', 'warn'),
		('s-h5', 'r-d', 'warn')`)

	// The cache is process-wide and keyed by tenant, which is empty here, so a
	// previous test's entries must not leak in.
	invalidateFrameworkInputs(ctx)
	t.Cleanup(func() { invalidateFrameworkInputs(context.Background()) })
	return NewComplianceStore(d), run, newest
}

func resultKeys(in *FrameworkInputs) []string {
	out := make([]string, 0, len(in.Results))
	for _, r := range in.Results {
		out = append(out, r.HostID+"/"+r.RuleRef+"/"+r.Status+"/"+r.ProfileType)
	}
	slices.Sort(out)
	return out
}

func frameworkHostIDs(in *FrameworkInputs) []string {
	out := make([]string, 0, len(in.Hosts))
	for _, h := range in.Hosts {
		out = append(out, h.HostID)
	}
	slices.Sort(out)
	return out
}

func TestLoadFrameworkInputsOpenSCAP(t *testing.T) {
	s, _, newest := frameworkFixture(t)
	ctx := context.Background()

	in, err := s.LoadFrameworkInputs(ctx, "openscap", nil)
	if err != nil {
		t.Fatal(err)
	}
	// The latest completed scan of each openscap profile; notapplicable is
	// dropped by the query; the failed and running scans contribute nothing.
	want := []string{
		"h1/xccdf_org.ssgproject.content_rule_a/pass/openscap",
		"h1/xccdf_org.ssgproject.content_rule_c/fail/openscap",
		"h1/xccdf_org.ssgproject.content_rule_e/informational/openscap",
		"h3/xccdf_org.ssgproject.content_rule_a/warn/openscap",
	}
	if got := resultKeys(in); !slices.Equal(got, want) {
		t.Fatalf("results = %v, want %v", got, want)
	}
	if got := frameworkHostIDs(in); !slices.Equal(got, []string{"h1", "h2", "h3"}) {
		t.Fatalf("hosts = %v, want h1 h2 h3 (h3 is in scope through its scan)", got)
	}
	for _, h := range in.Hosts {
		if !h.InScope {
			t.Errorf("%s: InScope false in an unscoped load", h.HostID)
		}
		switch h.HostID {
		case "h1":
			// The newer of its two profiles' scans.
			if h.LastScanAt == nil || !h.LastScanAt.Equal(newest) {
				t.Errorf("h1 LastScanAt = %v, want %v", h.LastScanAt, newest)
			}
			if h.Hostname == nil || *h.Hostname != "h1.example.com" || h.FriendlyName != "h1-name" {
				t.Errorf("h1 names = %v %q", h.Hostname, h.FriendlyName)
			}
		case "h2":
			if h.LastScanAt != nil {
				t.Errorf("h2 was never scanned, LastScanAt = %v", h.LastScanAt)
			}
		}
	}
	for _, r := range in.Results {
		if r.RuleRef == "xccdf_org.ssgproject.content_rule_a" && r.HostID == "h1" {
			if r.RuleID != "r-a" || r.Title != "Rule A" || r.Severity == nil || *r.Severity != "high" {
				t.Errorf("row metadata = %+v", r)
			}
		}
	}
}

func TestLoadFrameworkInputsDockerBench(t *testing.T) {
	s, _, _ := frameworkFixture(t)
	in, err := s.LoadFrameworkInputs(context.Background(), "docker-bench", nil)
	if err != nil {
		t.Fatal(err)
	}
	if got := resultKeys(in); !slices.Equal(got, []string{"h5/2.14/warn/docker-bench"}) {
		t.Fatalf("results = %v", got)
	}
	if got := frameworkHostIDs(in); !slices.Equal(got, []string{"h5"}) {
		t.Fatalf("hosts = %v, want only h5", got)
	}
	if r := in.Results[0]; r.Section == nil || *r.Section != "Docker daemon configuration" || r.Severity != nil {
		t.Fatalf("row = %+v", r)
	}
}

func TestLoadFrameworkInputsHostScope(t *testing.T) {
	s, _, _ := frameworkFixture(t)
	ctx := context.Background()

	h3 := "h3"
	in, err := s.LoadFrameworkInputs(ctx, "openscap", &h3)
	if err != nil {
		t.Fatal(err)
	}
	if got := resultKeys(in); !slices.Equal(got, []string{"h3/xccdf_org.ssgproject.content_rule_a/warn/openscap"}) {
		t.Fatalf("results = %v", got)
	}
	if got := frameworkHostIDs(in); !slices.Equal(got, []string{"h3"}) {
		t.Fatalf("hosts = %v", got)
	}

	// A host the framework does not apply to is still returned, out of scope.
	h4 := "h4"
	in, err = s.LoadFrameworkInputs(ctx, "openscap", &h4)
	if err != nil {
		t.Fatal(err)
	}
	if len(in.Results) != 0 || len(in.Hosts) != 1 || in.Hosts[0].InScope {
		t.Fatalf("h4: results %v hosts %+v", resultKeys(in), in.Hosts)
	}

	missing := "00000000-0000-0000-0000-000000000000"
	in, err = s.LoadFrameworkInputs(ctx, "openscap", &missing)
	if err != nil {
		t.Fatal(err)
	}
	if len(in.Results) != 0 || len(in.Hosts) != 0 {
		t.Fatalf("missing host: results %v hosts %+v", resultKeys(in), in.Hosts)
	}
}

func TestLoadFrameworkInputsCacheInvalidation(t *testing.T) {
	s, run, _ := frameworkFixture(t)
	ctx := context.Background()

	first, err := s.LoadFrameworkInputs(ctx, "openscap", nil)
	if err != nil {
		t.Fatal(err)
	}
	run(`UPDATE compliance_results SET status = 'fail' WHERE scan_id = 's-h1-new' AND rule_id = 'r-b'`)

	cached, err := s.LoadFrameworkInputs(ctx, "openscap", nil)
	if err != nil {
		t.Fatal(err)
	}
	if cached != first {
		t.Fatal("second load within the TTL should come from the cache")
	}

	// Scan submission clears the dashboard cache, which must clear this one too.
	invalidateDashboardCache(ctx)
	fresh, err := s.LoadFrameworkInputs(ctx, "openscap", nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(fresh.Results) != len(first.Results)+1 {
		t.Fatalf("after invalidation: %v, want one more than %v", resultKeys(fresh), resultKeys(first))
	}
}

func TestInvalidateFrameworkInputsIsTenantScoped(t *testing.T) {
	frameworkInputsMu.Lock()
	frameworkInputsCache["tenant-a|openscap|"] = frameworkInputsEntry{exp: time.Now().Add(time.Minute)}
	frameworkInputsCache["tenant-ab|openscap|"] = frameworkInputsEntry{exp: time.Now().Add(time.Minute)}
	frameworkInputsMu.Unlock()
	t.Cleanup(func() {
		frameworkInputsMu.Lock()
		delete(frameworkInputsCache, "tenant-a|openscap|")
		delete(frameworkInputsCache, "tenant-ab|openscap|")
		frameworkInputsMu.Unlock()
	})

	// An empty tenant (single-context mode) has prefix "|", which matches
	// neither key, and the delimiter keeps tenant-a from matching tenant-ab.
	invalidateFrameworkInputs(context.Background())
	frameworkInputsMu.Lock()
	_, a := frameworkInputsCache["tenant-a|openscap|"]
	_, ab := frameworkInputsCache["tenant-ab|openscap|"]
	frameworkInputsMu.Unlock()
	if !a || !ab {
		t.Fatalf("another tenant's entries were dropped: a=%v ab=%v", a, ab)
	}
}

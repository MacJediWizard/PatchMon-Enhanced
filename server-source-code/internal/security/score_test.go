package security

import (
	"encoding/json"
	"math"
	"testing"
	"time"
)

const learnedN = WelfordSamples + 1

func codes(fs []Factor) map[string]int {
	m := map[string]int{}
	for _, f := range fs {
		m[f.Code] = f.Points
	}
	return m
}

// Figures from the c-sentinel README (tasks/csentinel-readme.md:158-167).
func TestScoreCSentinelGoldens(t *testing.T) {
	tests := []struct {
		name string
		in   Input
		want int
	}{
		{"6 failures", Input{AuthFailures: 6}, 18},
		{"10 failures", Input{AuthFailures: 10}, 30},
		{"10 failures, brute force, 2 files", Input{
			AuthFailures:   10,
			FailureSources: []SourceFailures{{IP: "203.0.113.9", Failures: 10}},
			SensitiveFiles: []string{"/etc/shadow", "/etc/passwd"},
		}, 44},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got, fs := Score(tt.in); got != tt.want {
				t.Fatalf("risk %d, want %d (%+v)", got, tt.want, fs)
			}
		})
	}
}

func TestScoreCapsAndDedup(t *testing.T) {
	in := Input{
		SampleCount:    learnedN,
		AuthFailures:   500,
		SensitiveFiles: []string{"/a", "/a", "/b"},
		TmpExecs:       []string{"s1", "s2", "s3", "s1"},
		NewAuthSources: []string{"1.1.1.1", "2.2.2.2", "3.3.3.3"},
		NewListeners:   []Listener{{"tcp", 1, "", ""}, {"tcp", 2, "", ""}, {"tcp", 3, "", ""}, {"tcp", 4, "", ""}},
		HighFDProcs:    []string{"a", "b", "c", "d", "e", "f"},
		Zombies:        40,
		Collectors:     map[string]string{"a": CollectorError, "b": CollectorUnavailable, "c": CollectorError, "d": CollectorError, "e": CollectorUnsupported},
	}
	risk, fs := Score(in)
	c := codes(fs)
	want := map[string]int{
		CodeAuthFailures: 30, CodeSensitiveFile: 4, CodeTmpExec: 30, CodeNewAuthSource: 10,
		CodeNewListener: 24, CodeHighFD: 10, CodeZombies: 5, CodeCoverageGap: 15, CodeLikelyCompromise: 20,
	}
	for k, v := range want {
		if c[k] != v {
			t.Errorf("%s = %d, want %d", k, c[k], v)
		}
	}
	if risk != MaxRisk {
		t.Fatalf("risk %d, want capped at %d", risk, MaxRisk)
	}
}

func TestScoreLearnedGates(t *testing.T) {
	stats := Stats{}
	for range learnedN {
		stats = stats.Update(1)
	}
	base := Input{
		NewAuthSources: []string{"198.51.100.4"},
		NewListeners:   []Listener{{"tcp", 8080, "node", ""}},
		PrivescEvents:  40,
		PrivescStats:   stats,
	}
	for _, n := range []int{0, LearningSamples, WelfordSamples} {
		in := base
		in.SampleCount = n
		if risk, fs := Score(in); risk != 0 {
			t.Fatalf("n=%d: baseline factors must wait for the learned phase, got %d %+v", n, risk, fs)
		}
	}
	in := base
	in.SampleCount = learnedN
	c := codes(must(Score(in)))
	if c[CodeNewAuthSource] != 5 || c[CodeNewListener] != 8 || c[CodePrivescAnomaly] != 15 {
		t.Fatalf("learned host must score all three: %+v", c)
	}
}

func must(_ int, fs []Factor) []Factor { return fs }

func TestScoreContextCancels(t *testing.T) {
	in := Input{
		SampleCount:   learnedN,
		NewListeners:  []Listener{{"tcp", 8443, "docker-proxy", ""}},
		ConfigChanges: []ConfigChange{{Path: "/etc/nginx/nginx.conf", Pkg: "nginx"}},
		Context: Context{
			ContainerPorts:  map[string]bool{"tcp:8443": true},
			UpdatedPackages: map[string]bool{"nginx": true},
		},
	}
	risk, fs := Score(in)
	c := codes(fs)
	if risk != 0 {
		t.Fatalf("container port and package update must cancel, got %d %+v", risk, fs)
	}
	if _, ok := c[CodeDockerExpected]; !ok {
		t.Fatal("missing DOCKER_PUBLISHED_EXPECTED explanation")
	}
	if _, ok := c[CodeDriftByUpdate]; !ok {
		t.Fatal("missing DRIFT_EXPLAINED_BY_UPDATE explanation")
	}
}

func TestScoreConfigDriftAndPassword(t *testing.T) {
	_, fs := Score(Input{ConfigChanges: []ConfigChange{{Path: "/etc/shadow"}, {Path: "/etc/hosts"}}})
	c := codes(fs)
	if c[CodeConfigDrift] != 15 || c[CodePasswordChange] != 10 {
		t.Fatalf("shadow (10) + hosts (5) drift and a password change: %+v", c)
	}
	_, fs = Score(Input{ConfigChanges: []ConfigChange{{Path: "/etc/sudoers"}, {Path: "/etc/ssh/sshd_config"}, {Path: "/etc/x"}}})
	if codes(fs)[CodeConfigDrift] != 20 {
		t.Fatalf("drift must cap at 20: %+v", fs)
	}
	// FreeBSD keeps password hashes in /etc/master.passwd and sudo under /usr/local.
	_, fs = Score(Input{ConfigChanges: []ConfigChange{{Path: "/etc/master.passwd"}}})
	if c := codes(fs); c[CodeConfigDrift] != 10 || c[CodePasswordChange] != 10 {
		t.Fatalf("master.passwd is critical and a password change: %+v", c)
	}
	_, fs = Score(Input{ConfigChanges: []ConfigChange{{Path: "/usr/local/etc/sudoers"}}})
	if c := codes(fs); c[CodeConfigDrift] != 10 || c[CodePasswordChange] != 0 {
		t.Fatalf("FreeBSD sudoers is critical, not a password change: %+v", c)
	}
}

func TestIsPasswordFile(t *testing.T) {
	for path, want := range map[string]bool{
		"/etc/shadow": true, "/etc/master.passwd": true,
		"/etc/passwd": false, "/etc/gshadow": false, "C:/Windows/System32/drivers/etc/hosts": false,
	} {
		if IsPasswordFile(path) != want {
			t.Errorf("IsPasswordFile(%q) = %v", path, !want)
		}
	}
}

func TestScorePatchMonFactors(t *testing.T) {
	in := Input{
		SampleCount:    learnedN,
		AuthFailures:   2,
		FailureSources: []SourceFailures{{IP: "203.0.113.7", Failures: 2}},
		TmpExecs:       []string{"abc"},
		NewListeners:   []Listener{{"tcp", 4444, "nc", "netcat-openbsd"}, {"tcp", 4445, "nc", ""}},
		Context: Context{
			VulnerablePkgs: map[string]bool{"netcat-openbsd": true},
			FleetAttackers: map[string]bool{"203.0.113.7": true},
		},
	}
	c := codes(must(Score(in)))
	if c[CodeVulnExposed] != 10 || c[CodeLikelyCompromise] != 20 || c[CodeFleetAttacker] != 10 {
		t.Fatalf("patchmon factors: %+v", c)
	}
	if _, ok := c[CodeBruteForce]; ok {
		t.Fatal("2 failures is below the default brute force threshold")
	}
	in.Context.BruteForceHits = 2
	if _, ok := codes(must(Score(in)))[CodeBruteForce]; !ok {
		t.Fatal("configured brute force threshold ignored")
	}
}

func TestScoreVulnExposedCoversKnownListeners(t *testing.T) {
	sshd := Listener{"tcp", 22, "sshd", "openssh-server"}
	ctx := Context{VulnerablePkgs: map[string]bool{"openssh-server": true}}
	for _, n := range []int{0, learnedN} {
		risk, fs := Score(Input{SampleCount: n, Listeners: []Listener{sshd}, Context: ctx})
		f := codes(fs)
		if f[CodeVulnExposed] != 10 || risk != 10 {
			t.Fatalf("n=%d: a known vulnerable listener must score 10, got risk=%d %+v", n, risk, f)
		}
		if _, ok := f[CodeNewListener]; ok {
			t.Fatalf("n=%d: a known listener is not new", n)
		}
	}
	// Listed in both sets: one evidence entry.
	_, fs := Score(Input{SampleCount: learnedN, Listeners: []Listener{sshd}, NewListeners: []Listener{sshd}, Context: ctx})
	for _, f := range fs {
		if f.Code == CodeVulnExposed && len(f.Evidence) != 1 {
			t.Fatalf("evidence must be deduplicated: %v", f.Evidence)
		}
	}
	if _, fs := Score(Input{SampleCount: learnedN, Listeners: []Listener{{"tcp", 22, "sshd", ""}}, Context: ctx}); len(fs) != 0 {
		t.Fatalf("a listener without a package cannot match: %+v", fs)
	}
}

func TestScoreDeterministicJSON(t *testing.T) {
	in := Input{
		Collectors:     map[string]string{"z": CollectorError, "a": CollectorError, "m": CollectorUnavailable},
		FailureSources: []SourceFailures{{"9.9.9.9", 9}, {"1.1.1.1", 9}},
	}
	first, _ := json.Marshal(must(Score(in)))
	for range 20 {
		again, _ := json.Marshal(must(Score(in)))
		if string(again) != string(first) {
			t.Fatalf("factors must be stable:\n%s\n%s", first, again)
		}
	}
}

func TestStatsMatchesDirectComputation(t *testing.T) {
	xs := []float64{3, 7, 7, 19, 2, 0, 11, 5}
	var s Stats
	for _, x := range xs {
		s = s.Update(x)
	}
	var sum float64
	for _, x := range xs {
		sum += x
	}
	mean := sum / float64(len(xs))
	var ss float64
	for _, x := range xs {
		ss += (x - mean) * (x - mean)
	}
	if math.Abs(s.Mu()-mean) > 1e-9 || math.Abs(s.Sigma()-math.Sqrt(ss/float64(len(xs)-1))) > 1e-9 {
		t.Fatalf("mu %v sigma %v, want %v %v", s.Mu(), s.Sigma(), mean, math.Sqrt(ss/float64(len(xs)-1)))
	}
	if s.Update(math.NaN()) != s || s.Update(math.Inf(1)) != s {
		t.Fatal("NaN/Inf must be ignored")
	}
}

func TestStatsEWMAFollowsShift(t *testing.T) {
	var s Stats
	for range WelfordSamples {
		s = s.Update(10)
	}
	if s.Mu() != 10 || s.Sigma() != 0 {
		t.Fatalf("seeded baseline %v/%v", s.Mu(), s.Sigma())
	}
	if s.EffectiveSigma() != 2.5 { // 0.25*mu beats 1 and 0
		t.Fatalf("effective sigma %v", s.EffectiveSigma())
	}
	if s.Excess(1000) != 0 {
		t.Fatal("n=50 is still calibrating; Excess must be 0")
	}
	s = s.Update(10)
	if s.Excess(17) != 0 || s.Excess(18) != 1 { // threshold 10 + 3*2.5 = 17.5
		t.Fatalf("threshold %v", s.Threshold())
	}
	for range 400 {
		s = s.Update(30)
	}
	if math.Abs(s.Mu()-30) > 0.1 {
		t.Fatalf("EWMA should have followed the shift to 30, got %v", s.Mu())
	}
}

func TestPhaseAndPosture(t *testing.T) {
	now := time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)
	fresh := now.Add(-time.Minute)
	for _, tc := range []struct {
		in   PostureInput
		want string
	}{
		{PostureInput{Risk: 50, SampleCount: learnedN, Supported: false, LastReport: fresh}, PostureUnsupported},
		{PostureInput{Risk: 0, SampleCount: learnedN, Supported: true, LastReport: now.Add(-16 * time.Minute)}, PostureStale},
		{PostureInput{Risk: 0, SampleCount: learnedN, Supported: true}, PostureStale},
		{PostureInput{Risk: 80, SampleCount: 3, Supported: true, LastReport: fresh}, PostureLearning},
		{PostureInput{Risk: 80, SampleCount: 30, Supported: true, LastReport: fresh}, PostureCalibrating},
		{PostureInput{Risk: 0, SampleCount: learnedN, Supported: true, LastReport: fresh}, PostureHealthy},
		{PostureInput{Risk: 15, SampleCount: learnedN, Supported: true, LastReport: fresh}, PostureLow},
		{PostureInput{Risk: 16, SampleCount: learnedN, Supported: true, LastReport: fresh}, PostureElevated},
		{PostureInput{Risk: 40, SampleCount: learnedN, Supported: true, LastReport: fresh}, PostureHigh},
		{PostureInput{Risk: 70, SampleCount: learnedN, Supported: true, LastReport: fresh}, PostureCritical},
	} {
		tc.in.Now, tc.in.Interval = now, 5*time.Minute
		if got := Posture(tc.in); got != tc.want {
			t.Errorf("%+v: got %s want %s", tc.in, got, tc.want)
		}
	}
	if PhaseFor(9) != PhaseLearning || PhaseFor(10) != PhaseCalibrating || PhaseFor(50) != PhaseCalibrating || PhaseFor(51) != PhaseLearned {
		t.Fatal("phase boundaries")
	}
	if !AutoLearnKeys(50) || AutoLearnKeys(51) {
		t.Fatal("auto-learn must stop after calibration")
	}
}

func TestRiskHighHysteresis(t *testing.T) {
	active, below := false, 0
	steps := []struct {
		risk       int
		wantActive bool
	}{
		{15, false}, {16, true}, {11, true}, {13, true}, {11, true}, {5, false}, {12, false}, {20, true},
	}
	for i, s := range steps {
		active, below = NextRiskHigh(active, below, s.risk)
		if active != s.wantActive {
			t.Fatalf("step %d risk %d: active=%v want %v", i, s.risk, active, s.wantActive)
		}
	}
}

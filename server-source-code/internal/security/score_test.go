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
		NewListeners:   []Listener{{Proto: "tcp", Port: 1, Proc: "", Pkg: ""}, {Proto: "tcp", Port: 2, Proc: "", Pkg: ""}, {Proto: "tcp", Port: 3, Proc: "", Pkg: ""}, {Proto: "tcp", Port: 4, Proc: "", Pkg: ""}},
		HighFDProcs:    []string{"a", "b", "c", "d", "e", "f"},
		Zombies:        40,
		Collectors:     map[string]string{"a": CollectorError, "b": CollectorUnavailable, "c": CollectorError, "d": CollectorError, "e": CollectorUnsupported},
	}
	risk, fs := Score(in)
	c := codes(fs)
	want := map[string]int{
		// SensitiveFile: 2 per path plus 5 per path, since a temp-folder
		// program in the same report makes every access suspicious.
		CodeAuthFailures: 30, CodeSensitiveFile: 14, CodeTmpExec: 30, CodeNewAuthSource: 10,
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
		NewListeners:   []Listener{{Proto: "tcp", Port: 8080, Proc: "node", Pkg: ""}},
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
		NewListeners:  []Listener{{Proto: "tcp", Port: 8443, Proc: "docker-proxy", Pkg: ""}},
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
		NewListeners:   []Listener{{Proto: "tcp", Port: 4444, Proc: "nc", Pkg: "netcat-openbsd"}, {Proto: "tcp", Port: 4445, Proc: "nc", Pkg: ""}},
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
	sshd := Listener{Proto: "tcp", Port: 22, Proc: "sshd", Pkg: "openssh-server"}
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
	if _, fs := Score(Input{SampleCount: learnedN, Listeners: []Listener{{Proto: "tcp", Port: 22, Proc: "sshd", Pkg: ""}}, Context: ctx}); len(fs) != 0 {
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

func TestScoreSuspiciousProcess(t *testing.T) {
	crit := func(k string) SuspiciousProc {
		return SuspiciousProc{Pattern: "web_shell", Severity: ProcCritical, Key: k}
	}
	warn := func(k string) SuspiciousProc {
		return SuspiciousProc{Pattern: "cron_downloader", Severity: ProcWarning, Key: k}
	}
	tests := []struct {
		name  string
		procs []SuspiciousProc
		want  int
	}{
		{"one critical", []SuspiciousProc{crit("web_shell:sh>nginx")}, 15},
		{"one warning", []SuspiciousProc{warn("cron_downloader:curl>cron")}, 5},
		{"duplicate keys count once", []SuspiciousProc{crit("web_shell:sh>nginx"), crit("web_shell:sh>nginx")}, 15},
		{"2 critical and 1 warning cap at 30", []SuspiciousProc{crit("a"), crit("b"), warn("c")}, 30},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			risk, fs := Score(Input{SuspiciousProcs: tt.procs})
			if c := codes(fs); c[CodeSuspiciousProcess] != tt.want || risk != tt.want {
				t.Fatalf("points %d risk %d, want %d (%+v)", c[CodeSuspiciousProcess], risk, tt.want, fs)
			}
		})
	}

	_, fs := Score(Input{SuspiciousProcs: []SuspiciousProc{warn("z"), crit("a")}})
	if len(fs) != 1 || fs[0].Label != "2 suspicious programs" || fs[0].Origin != OriginCSentinel ||
		len(fs[0].Evidence) != 2 || fs[0].Evidence[0] != "a" || fs[0].Evidence[1] != "z" {
		t.Fatalf("factor: %+v", fs)
	}
}

func TestScoreSuspiciousProcessOrder(t *testing.T) {
	_, fs := Score(Input{
		Zombies:         1,
		SuspiciousProcs: []SuspiciousProc{{Pattern: "miner_name", Severity: ProcCritical, Key: "miner_name:/tmp/x"}},
		Collectors:      map[string]string{"auth": CollectorError},
	})
	var got []string
	for _, f := range fs {
		got = append(got, f.Code)
	}
	want := []string{CodeZombies, CodeSuspiciousProcess, CodeCoverageGap}
	if len(got) != len(want) {
		t.Fatalf("order %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("order %v, want %v", got, want)
		}
	}
}

func TestScoreLikelyCompromiseWithCriticalProcess(t *testing.T) {
	listener := []Listener{{Proto: "tcp", Port: 4444, Proc: "sh", Pkg: ""}}
	crit := []SuspiciousProc{{Pattern: "web_shell", Severity: ProcCritical, Key: "web_shell:sh>nginx"}}
	warn := []SuspiciousProc{{Pattern: "cron_downloader", Severity: ProcWarning, Key: "cron_downloader:curl>cron"}}

	if c := codes(must(Score(Input{SampleCount: learnedN, SuspiciousProcs: crit, NewListeners: listener}))); c[CodeLikelyCompromise] != 20 {
		t.Fatalf("critical process + new listener: %v", c)
	}
	if c := codes(must(Score(Input{SuspiciousProcs: crit, PasswordChange: true}))); c[CodeLikelyCompromise] != 20 {
		t.Fatalf("critical process + password change: %v", c)
	}
	if c := codes(must(Score(Input{SampleCount: learnedN, SuspiciousProcs: warn, NewListeners: listener}))); c[CodeLikelyCompromise] != 0 {
		t.Fatalf("a warning process must not make LIKELY_COMPROMISE: %v", c)
	}
	if c := codes(must(Score(Input{SuspiciousProcs: crit}))); c[CodeLikelyCompromise] != 0 {
		t.Fatalf("a critical process alone must not make LIKELY_COMPROMISE: %v", c)
	}
}

func TestScoreShellSurge(t *testing.T) {
	flat := func(n int, v float64) Stats {
		s := Stats{}
		for range n {
			s = s.Update(v)
		}
		return s
	}
	learnedStats := flat(learnedN, 1) // threshold 1 + 3*1 = 4

	tests := []struct {
		name   string
		sample int
		shells int
		stats  Stats
		want   bool
	}{
		{"learned host above threshold", learnedN, 9, learnedStats, true},
		{"below the minimum of 5", learnedN, 4, flat(learnedN, 0), false},
		{"at the threshold", learnedN, 4, learnedStats, false},
		{"host still calibrating", WelfordSamples, 9, learnedStats, false},
		{"shell baseline not learned", learnedN, 9, flat(10, 1), false},
		{"normal for this host", learnedN, 9, flat(learnedN, 9), false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			risk, fs := Score(Input{SampleCount: tt.sample, Shells: tt.shells, ShellStats: tt.stats})
			if got := HasShellSurge(fs); got != tt.want {
				t.Fatalf("surge %v, want %v (%+v)", got, tt.want, fs)
			}
			if tt.want && (risk != 5 || codes(fs)[CodeSuspiciousProcess] != 5) {
				t.Fatalf("a surge is one warning (5 points): risk %d %+v", risk, fs)
			}
		})
	}

	// A surge adds one warning on top of real matches, still capped.
	_, fs := Score(Input{SampleCount: learnedN, Shells: 9, ShellStats: learnedStats,
		SuspiciousProcs: []SuspiciousProc{{Pattern: "web_shell", Severity: ProcCritical, Key: "web_shell:sh>nginx"}}})
	if c := codes(fs); c[CodeSuspiciousProcess] != 20 || !HasShellSurge(fs) {
		t.Fatalf("critical + surge: %+v", fs)
	}
}

func TestScoreGapFactors(t *testing.T) {
	tests := []struct {
		name string
		in   Input
		code string
		want int
	}{
		{"one stuck", Input{Stuck: 1}, CodeStuckProcesses, 3},
		{"stuck capped", Input{Stuck: 10}, CodeStuckProcesses, 9},
		{"high memory is informational", Input{HighMem: []string{"java 4096 MB", "java 4096 MB", "postgres 2048 MB"}}, CodeHighMemory, 0},
		{"one world-writable file", Input{WorldWritable: []string{"/etc/hosts"}}, CodeWorldWritable, 10},
		{"world-writable capped and deduped", Input{WorldWritable: []string{"/a", "/b", "/c", "/a"}}, CodeWorldWritable, 20},
		{"attacker contact", Input{AttackerContacts: []string{"203.0.113.9:4444 bash", "203.0.113.9:4444 bash"}}, CodeAttackerContact, 20},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			risk, fs := Score(tt.in)
			got, ok := codes(fs)[tt.code]
			if !ok || got != tt.want || risk != tt.want {
				t.Fatalf("%s = %d (present %v), risk %d; want %d (%+v)", tt.code, got, ok, risk, tt.want, fs)
			}
		})
	}

	_, fs := Score(Input{HighMem: []string{"java 4096 MB", "java 4096 MB", "postgres 2048 MB"}})
	if len(fs) != 1 || len(fs[0].Evidence) != 2 || fs[0].Label != "2 processes using 1 GB or more of memory" {
		t.Fatalf("high memory factor %+v", fs)
	}
	_, fs = Score(Input{AttackerContacts: []string{"203.0.113.9:4444 bash", "198.51.100.7:80 curl"}})
	if fs[0].Origin != OriginPatchMon || len(fs[0].Evidence) != 2 || fs[0].Evidence[0] != "198.51.100.7:80 curl" {
		t.Fatalf("attacker contact factor %+v", fs)
	}
	if _, fs := Score(Input{}); len(fs) != 0 {
		t.Fatalf("empty input scored %+v", fs)
	}
}

func TestScoreGapFactorOrder(t *testing.T) {
	_, fs := Score(Input{
		SampleCount:      learnedN,
		ConfigChanges:    []ConfigChange{{Path: "/etc/hosts"}},
		WorldWritable:    []string{"/etc/hosts"},
		Zombies:          1,
		Stuck:            1,
		HighMem:          []string{"java 2048 MB"},
		SuspiciousProcs:  []SuspiciousProc{{Pattern: "web_shell", Severity: ProcWarning, Key: "web_shell:sh>nginx"}},
		FailureSources:   []SourceFailures{{IP: "203.0.113.9", Failures: 1}},
		AttackerContacts: []string{"203.0.113.9:22 ssh"},
		Context:          Context{FleetAttackers: map[string]bool{"203.0.113.9": true}},
	})
	var got []string
	for _, f := range fs {
		got = append(got, f.Code)
	}
	want := []string{CodeConfigDrift, CodeWorldWritable, CodeZombies, CodeStuckProcesses, CodeHighMemory, CodeSuspiciousProcess, CodeFleetAttacker, CodeAttackerContact}
	if len(got) != len(want) {
		t.Fatalf("codes %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("codes %v, want %v", got, want)
		}
	}
}

func TestListenerBaselineKey(t *testing.T) {
	cases := []struct {
		l    Listener
		want string
	}{
		{Listener{Proto: "tcp", Port: 22, Proc: "sshd", Addr: "0.0.0.0"}, "tcp:22"},
		{Listener{Proto: "udp", Port: EphemeralPortMin - 1, Proc: "app", Addr: "0.0.0.0"}, "udp:32767"},
		{Listener{Proto: "udp", Port: EphemeralPortMin, Proc: "node-MainThread", Addr: "0.0.0.0"}, "udp:ephemeral:node-MainThread"},
		{Listener{Proto: "tcp", Port: 57047, Proc: "query-engine-de", Addr: "127.0.0.1"}, "tcp:ephemeral:query-engine-de"},
		{Listener{Proto: "tcp", Port: 41000, Proc: "app", Addr: "::1"}, "tcp:ephemeral:app"},
		// A program names itself, so TCP that other hosts can reach keeps its number.
		{Listener{Proto: "tcp", Port: 39857, Proc: "promtail", Addr: "::"}, "tcp:39857"},
		{Listener{Proto: "tcp", Port: 45000, Proc: "node", Addr: "192.168.1.5"}, "tcp:45000"},
		{Listener{Proto: "tcp", Port: 45000, Proc: "node"}, "tcp:45000"},
		// No program to tie it to: the port is all there is.
		{Listener{Proto: "udp", Port: 56993, Addr: "0.0.0.0"}, "udp:56993"},
	}
	for _, c := range cases {
		if got := c.l.BaselineKey(); got != c.want {
			t.Errorf("%+v: got %q, want %q", c.l, got, c.want)
		}
	}
}

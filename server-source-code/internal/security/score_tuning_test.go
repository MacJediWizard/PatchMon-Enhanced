package security

import (
	"slices"
	"strings"
	"testing"
	"time"
)

// learnedAt is a learned baseline with mean mu and no variance, so the
// threshold is mu + 3*max(1, mu/4) under the default tuning.
func learnedAt(mu float64) Stats {
	return Stats{N: WelfordSamples + 1, EWMAMean: mu}
}

func TestDefaultTuningMatchesConstants(t *testing.T) {
	d := DefaultTuning()
	if d.Alpha != EWMAAlpha || d.Sigmas != AnomalySigmas || d.RiskFire != RiskHighFire || d.RiskClear != RiskHighClear {
		t.Fatalf("DefaultTuning = %+v", d)
	}
	if d.Bands != (Bands{Elevated: 16, High: 40, Critical: 70}) {
		t.Fatalf("bands = %+v", d.Bands)
	}
	for _, tn := range []Tuning{d, {}} {
		for risk := -1; risk <= 101; risk++ {
			if got := tn.Band(risk); got != Band(risk) {
				t.Fatalf("%+v Band(%d) = %s, want %s", tn, risk, got, Band(risk))
			}
		}
	}
	// The zero value and the default build the same baseline as Stats.Update.
	var a, b, c Stats
	for i := range 200 {
		x := float64(i%17) * 1.5
		a, b, c = a.Update(x), d.Update(b, x), Tuning{}.Update(c, x)
	}
	if a != b || a != c {
		t.Fatalf("Update diverged: %+v %+v %+v", a, b, c)
	}
	for x := 0.0; x < 40; x += 0.5 {
		if a.Excess(x) != d.Excess(a, x) || a.Threshold() != d.Threshold(a) {
			t.Fatalf("Excess(%v) diverged", x)
		}
	}
}

func TestTuningChangesBaselines(t *testing.T) {
	st := learnedAt(10) // effective sigma 2.5
	loose := Tuning{Alpha: 0.5, Sigmas: 1, Bands: Bands{5, 10, 20}, RiskFire: 30, RiskClear: 20}
	if got := loose.Excess(st, 13); got != 1 {
		t.Errorf("1 sigma Excess(13) = %d, want 1", got)
	}
	if got := DefaultTuning().Excess(st, 13); got != 0 {
		t.Errorf("3 sigma Excess(13) = %d, want 0", got)
	}
	if got := loose.Update(st, 20).EWMAMean; got != 15 {
		t.Errorf("alpha 0.5 mean = %v, want 15", got)
	}
	for risk, want := range map[int]string{0: PostureHealthy, 4: PostureLow, 5: PostureElevated, 10: PostureHigh, 20: PostureCritical} {
		if got := loose.Band(risk); got != want {
			t.Errorf("Band(%d) = %s, want %s", risk, got, want)
		}
	}
	if on, _ := loose.NextRiskHigh(false, 0, 25); on {
		t.Error("fired below RiskFire 30")
	}
	if on, _ := loose.NextRiskHigh(false, 0, 30); !on {
		t.Error("did not fire at RiskFire 30")
	}
	on, below := loose.NextRiskHigh(true, 0, 19)
	if on, below = loose.NextRiskHigh(on, below, 19); on || below != 0 {
		t.Errorf("did not clear after 2 reports below 20: %v %d", on, below)
	}
	if !loose.ShellSurge(5, learnedAt(2)) || DefaultTuning().ShellSurge(5, learnedAt(2)) {
		t.Error("ShellSurge does not follow Sigmas")
	}
	in := PostureInput{Risk: 12, SampleCount: learnedN, Supported: true, LastReport: time.Now(), Interval: time.Hour, Now: time.Now()}
	if got := loose.Posture(in); got != PostureHigh {
		t.Errorf("Posture = %s, want HIGH", got)
	}
	if got := Posture(in); got != PostureLow {
		t.Errorf("default Posture = %s, want LOW", got)
	}
}

func TestScoreSurges(t *testing.T) {
	m := func(v float64, st Stats) *Metric { return &Metric{Value: v, Stats: st} }
	tests := []struct {
		name   string
		proc   *Metric
		want   int
		labels string
	}{
		{"not reported", nil, 0, ""},
		{"learning", m(900, Stats{N: 5, Mean: 100}), 0, ""},
		{"calibrating", m(900, Stats{N: 30, Mean: 100}), 0, ""},
		{"at threshold", m(175, learnedAt(100)), 0, ""},
		{"just above", m(176, learnedAt(100)), 2, "176 processes (normal is about 100)"},
		{"two over", m(177, learnedAt(100)), 4, ""},
		{"capped", m(400, learnedAt(100)), 10, ""},
		{"small host", m(6, learnedAt(2)), 2, "6 processes (normal is about 2)"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, fs := Score(Input{SampleCount: learnedN, Processes: tt.proc, Connections: tt.proc})
			for _, code := range []string{CodeProcessSurge, CodeConnectionSurge} {
				f, ok := factor(fs, code)
				if f.Points != tt.want || ok != (tt.want > 0) {
					t.Fatalf("%s = %+v, want %d points", code, f, tt.want)
				}
			}
			if tt.labels != "" {
				p, _ := factor(fs, CodeProcessSurge)
				c, _ := factor(fs, CodeConnectionSurge)
				if p.Label != tt.labels || c.Label != strings.Replace(tt.labels, "processes", "connections", 1) {
					t.Fatalf("labels %q / %q", p.Label, c.Label)
				}
			}
		})
	}
}

func TestScoreAuthFailureWeighting(t *testing.T) {
	tests := []struct {
		name     string
		n        int
		stats    Stats
		want     int
		evidence string
	}{
		{"no baseline", 4, Stats{}, 12, ""},
		{"calibrating", 4, Stats{N: 20, Mean: 1}, 12, ""},
		{"at the usual", 4, learnedAt(4), 12, ""},
		{"below the usual", 2, learnedAt(4), 6, ""},
		{"twice the usual", 4, learnedAt(2), 24, "2.0 times the usual (normal is about 2)"},
		{"mean floored at 1", 2, learnedAt(0), 12, "2.0 times the usual (normal is about 0)"},
		{"mean under 1", 2, learnedAt(0.5), 12, ""},
		{"rounded", 3, learnedAt(2), 14, "1.5 times the usual (normal is about 2)"},
		{"multiplier capped at 5", 8, learnedAt(1), 30, "5.0 times the usual (normal is about 1)"},
		{"points capped", 12, learnedAt(4), 30, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, fs := Score(Input{AuthFailures: tt.n, AuthStats: tt.stats})
			f, _ := factor(fs, CodeAuthFailures)
			if f.Points != tt.want {
				t.Fatalf("points %d, want %d (%+v)", f.Points, tt.want, f)
			}
			if tt.evidence != "" && !slices.Contains(f.Evidence, tt.evidence) {
				t.Fatalf("evidence %q, want %q", f.Evidence, tt.evidence)
			}
			if tt.stats.N <= WelfordSamples && len(f.Evidence) > 0 {
				t.Fatalf("unlearned evidence %q", f.Evidence)
			}
		})
	}
}

func TestScoreSensitiveFileContext(t *testing.T) {
	tests := []struct {
		name  string
		in    Input
		want  int
		label string
	}{
		{"admin tool", Input{SensitiveFiles: []string{"/etc/shadow"}, SensitiveExes: map[string][]string{"/etc/shadow": {"/usr/bin/vim"}}}, 2, "1 sensitive file(s) accessed"},
		{"admin tool variant", Input{SensitiveFiles: []string{"/etc/shadow"}, SensitiveExes: map[string][]string{"/etc/shadow": {"/usr/bin/vim.basic"}}}, 2, ""},
		{"unknown program", Input{SensitiveFiles: []string{"/etc/shadow"}, SensitiveExes: map[string][]string{"/etc/shadow": {"/usr/bin/python3"}}}, 7, "1 sensitive file(s) accessed, 1 in a suspicious context"},
		{"one odd program among admin", Input{SensitiveFiles: []string{"/etc/shadow"}, SensitiveExes: map[string][]string{"/etc/shadow": {"/usr/bin/passwd", "/tmp/x"}}}, 7, ""},
		{"no program alone", Input{SensitiveFiles: []string{"/etc/shadow"}, SensitiveExes: map[string][]string{"/etc/shadow": {""}}}, 2, ""},
		{"no exe data", Input{SensitiveFiles: []string{"/etc/shadow"}}, 2, ""},
		{"no program with tmp exec", Input{SensitiveFiles: []string{"/etc/shadow"}, TmpExecs: []string{"path:/tmp/x"}}, 7, ""},
		{"admin tool with suspicious process", Input{SensitiveFiles: []string{"/etc/shadow"}, SensitiveExes: map[string][]string{"/etc/shadow": {"vim"}}, SuspiciousProcs: []SuspiciousProc{{Pattern: "nc", Severity: ProcWarning, Key: "nc:x"}}}, 7, ""},
		{"bonus capped", Input{SensitiveFiles: []string{"/a", "/b", "/c", "/d"}, SensitiveExes: map[string][]string{"/a": {"x"}, "/b": {"x"}, "/c": {"x"}, "/d": {"x"}}}, 8 + 15, "4 sensitive file(s) accessed, 4 in a suspicious context"},
		{"mixed", Input{SensitiveFiles: []string{"/a", "/b"}, SensitiveExes: map[string][]string{"/a": {"curl"}, "/b": {"dpkg"}}}, 4 + 5, "2 sensitive file(s) accessed, 1 in a suspicious context"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, fs := Score(tt.in)
			f, _ := factor(fs, CodeSensitiveFile)
			if f.Points != tt.want || (tt.label != "" && f.Label != tt.label) {
				t.Fatalf("got %+v, want %d %q", f, tt.want, tt.label)
			}
		})
	}
	for exe, want := range map[string]bool{"": false, "vim": true, "/usr/sbin/sshd": true, "/usr/bin/vim.tiny": true, "/usr/bin/python3": false, "/tmp/apt": true, "aptx": false} {
		if IsAdminTool(exe) != want {
			t.Errorf("IsAdminTool(%q) = %v", exe, !want)
		}
	}
}

func TestScoreTmpExecFolders(t *testing.T) {
	tests := []struct {
		name  string
		ids   []string
		paths map[string][]string
		want  int
	}{
		{"tmp", []string{"path:/tmp/a"}, nil, 15},
		{"var tmp", []string{"path:/var/tmp/a"}, nil, 15},
		{"dev shm", []string{"path:/dev/shm/a"}, nil, 20},
		{"hash run from shm", []string{"abc"}, map[string][]string{"abc": {"/dev/shm/x"}}, 20},
		{"hash run from tmp and shm", []string{"abc"}, map[string][]string{"abc": {"/tmp/x", "/dev/shm/x"}}, 20},
		{"hash without paths", []string{"abc"}, nil, 15},
		{"not shm by prefix", []string{"path:/dev/shmem/a"}, nil, 15},
		{"two shm capped", []string{"path:/dev/shm/a", "path:/dev/shm/b"}, nil, 30},
		{"tmp and shm capped", []string{"path:/tmp/a", "path:/dev/shm/b"}, nil, 30},
		{"duplicate counted once", []string{"path:/dev/shm/a", "path:/dev/shm/a"}, nil, 20},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, fs := Score(Input{TmpExecs: tt.ids, TmpExecPaths: tt.paths})
			if f, _ := factor(fs, CodeTmpExec); f.Points != tt.want {
				t.Fatalf("got %+v, want %d", f, tt.want)
			}
		})
	}
}

func TestScoreAuditAnomaly(t *testing.T) {
	quiet := learnedAt(2) // threshold 5, three times the mean 6
	busy := learnedAt(10) // threshold 17.5, three times the mean 30
	tests := []struct {
		name    string
		audit   map[string]Metric
		privesc bool
		want    int
		fired   []string
	}{
		{"none reported", nil, false, 0, nil},
		{"learning", map[string]Metric{AuditFileAccess: {Value: 50, Stats: Stats{N: 5, Mean: 1}}}, false, 0, nil},
		{"below minimum", map[string]Metric{AuditFileAccess: {Value: 4, Stats: learnedAt(0)}}, false, 0, nil},
		{"at threshold", map[string]Metric{AuditFileAccess: {Value: 5, Stats: quiet}}, false, 0, nil},
		{"above threshold", map[string]Metric{AuditFileAccess: {Value: 6, Stats: quiet}}, false, 5, []string{AuditFileAccess}},
		{"above threshold busy", map[string]Metric{AuditMacDenials: {Value: 18, Stats: busy}}, false, 5, []string{AuditMacDenials}},
		{"normal busy", map[string]Metric{AuditMacDenials: {Value: 15, Stats: busy}}, false, 0, nil},
		{"three times the mean, loose sigma", map[string]Metric{AuditFileAccess: {Value: 7, Stats: Stats{N: WelfordSamples + 1, EWMAMean: 2, EWMAVar: 100}}}, false, 5, []string{AuditFileAccess}},
		{"all three", map[string]Metric{AuditFileAccess: {Value: 40, Stats: quiet}, AuditPrivescSu: {Value: 40, Stats: quiet}, AuditMacDenials: {Value: 40, Stats: quiet}}, false, 15, AuditMetrics},
		{"privesc already scored", map[string]Metric{AuditPrivescSu: {Value: 40, Stats: quiet}, AuditMacDenials: {Value: 40, Stats: quiet}}, true, 5, []string{AuditMacDenials}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			in := Input{SampleCount: learnedN, Audit: tt.audit}
			if tt.privesc {
				in.PrivescEvents, in.PrivescStats = 40, quiet
			}
			_, fs := Score(in)
			f, ok := factor(fs, CodeAuditAnomaly)
			if f.Points != tt.want || ok != (tt.want > 0) || len(f.Evidence) != len(tt.fired) {
				t.Fatalf("got %+v, want %d for %v", f, tt.want, tt.fired)
			}
			for i, name := range tt.fired {
				if !strings.HasPrefix(f.Evidence[i], name+" ") || !strings.Contains(f.Evidence[i], "(normal is about ") {
					t.Fatalf("evidence %q for %s", f.Evidence[i], name)
				}
			}
			checks := AnomalyChecks(in, fs)
			for name := range tt.audit {
				if checks[AnomalyAuditPrefix+name] != slices.Contains(tt.fired, name) {
					t.Fatalf("AnomalyChecks %v, fired %v", checks, tt.fired)
				}
			}
			if len(checks) != len(tt.audit) {
				t.Fatalf("AnomalyChecks reported unsent metrics: %v", checks)
			}
		})
	}
	_, fs := Score(Input{Audit: map[string]Metric{AuditFileAccess: {Value: 12, Stats: quiet}}})
	if f, _ := factor(fs, CodeAuditAnomaly); f.Evidence[0] != "file_access_total 12 (normal is about 2)" {
		t.Fatalf("evidence %q", f.Evidence)
	}
}

func TestAnomalyChecksSurges(t *testing.T) {
	in := Input{Processes: &Metric{Value: 300, Stats: learnedAt(100)}, Connections: &Metric{Value: 100, Stats: learnedAt(100)}}
	_, fs := Score(in)
	got := AnomalyChecks(in, fs)
	if len(got) != 2 || !got[AnomalyProcessSurge] || got[AnomalyConnectionSurge] {
		t.Fatalf("checks %v", got)
	}
	if got := AnomalyChecks(Input{}, nil); len(got) != 0 {
		t.Fatalf("unreported checks %v", got)
	}
}

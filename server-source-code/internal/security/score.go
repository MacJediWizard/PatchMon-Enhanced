package security

import (
	"fmt"
	"slices"
	"strings"
)

// Factor codes. Origin "c-sentinel" factors mirror the reference project;
// "patchmon" factors use data only PatchMon has (containers, packages,
// other hosts).
const (
	CodeAuthFailures      = "AUTH_FAILURES"
	CodeBruteForce        = "BRUTE_FORCE"
	CodeSensitiveFile     = "SENSITIVE_FILE_ACCESS"
	CodeTmpExec           = "TMP_EXEC"
	CodeNewAuthSource     = "NEW_AUTH_SOURCE"
	CodePasswordChange    = "PASSWORD_CHANGE"
	CodeNewListener       = "NEW_LISTENER"
	CodeConfigDrift       = "CONFIG_DRIFT"
	CodePrivescAnomaly    = "PRIVESC_ANOMALY"
	CodeHighFD            = "HIGH_FD"
	CodeZombies           = "ZOMBIES"
	CodeCoverageGap       = "COVERAGE_GAP"
	CodeDockerExpected    = "DOCKER_PUBLISHED_EXPECTED"
	CodeDriftByUpdate     = "DRIFT_EXPLAINED_BY_UPDATE"
	CodeVulnExposed       = "VULN_EXPOSED"
	CodeLikelyCompromise  = "LIKELY_COMPROMISE"
	CodeFleetAttacker     = "FLEET_ATTACKER"
	OriginCSentinel       = "c-sentinel"
	OriginPatchMon        = "patchmon"
	MaxRisk               = 100
	DefaultBruteForceHits = 5
	DefaultFDThreshold    = 100
)

// Collector status values reported by the agent.
const (
	CollectorOK          = "ok"
	CollectorError       = "error"
	CollectorUnavailable = "unavailable" // could run here but cannot (e.g. auditd stopped)
	CollectorUnsupported = "unsupported" // never possible on this OS; not a gap
)

// Factor is one explained contribution to the risk score. Zero-point factors
// are informational: they record why something did not score.
type Factor struct {
	Code     string   `json:"code"`
	Origin   string   `json:"origin"`
	Points   int      `json:"points"`
	Label    string   `json:"label"`
	Evidence []string `json:"evidence,omitempty"`
}

// SourceFailures is failed logins from one source IP in one interval.
type SourceFailures struct {
	IP       string
	Failures int
}

// Listener is a listening socket that is not in the host's baseline.
type Listener struct {
	Proto string
	Port  int
	Proc  string
	Pkg   string // package owning the process binary, "" if unknown
}

// Key is the stable identity used in evidence and condition keys.
func (l Listener) Key() string { return fmt.Sprintf("%s:%d", l.Proto, l.Port) }

// ConfigChange is a watched config file whose hash moved.
type ConfigChange struct {
	Path string
	Pkg  string // owning package, "" if unknown
}

// Input is everything one report contributes to the score. Collections hold
// only what is new or changed in this interval; the caller has already
// compared set members against the baseline keys.
type Input struct {
	SampleCount int // reports seen before this one; decides the phase

	AuthFailures   int
	FailureSources []SourceFailures
	NewAuthSources []string // source IPs not in the baseline
	SensitiveFiles []string // distinct paths
	TmpExecs       []string // executables run from tmp dirs: sha256, or "path:"+path when unhashed
	PasswordChange bool
	NewListeners   []Listener // listeners not in the baseline
	Listeners      []Listener // every listener in this report, for VULN_EXPOSED
	ConfigChanges  []ConfigChange
	PrivescEvents  float64
	PrivescStats   Stats
	HighFDProcs    []string // names of processes above the FD threshold
	Zombies        int

	// Collectors maps each collector the operator enabled to its status.
	Collectors map[string]string

	Context Context
}

// Context is server-side knowledge the agent cannot see.
type Context struct {
	BruteForceHits  int                 // failures from one source to count as brute force; 0 = default
	ContainerPorts  map[string]bool     // Listener.Key() of ports published by this host's containers
	UpdatedPackages map[string]bool     // packages changed within one interval of this report
	VulnerablePkgs  map[string]bool     // packages with a pending security update on this host
	FleetAttackers  map[string]bool     // source IPs failing on 3+ hosts in the last 24h
	CriticalConfigs map[string]struct{} // nil = defaultCriticalConfigs
}

var defaultCriticalConfigs = map[string]struct{}{
	"/etc/shadow":            {},
	"/etc/master.passwd":     {}, // FreeBSD's password hashes
	"/etc/sudoers":           {},
	"/usr/local/etc/sudoers": {}, // FreeBSD ports sudo
	"/etc/ssh/sshd_config":   {},
}

// IsPasswordFile reports whether path holds password hashes, so a change to
// it means a password changed: /etc/shadow on Linux, /etc/master.passwd on
// FreeBSD.
func IsPasswordFile(path string) bool {
	return path == "/etc/shadow" || path == "/etc/master.passwd"
}

// Score computes the deterministic, explainable risk score for one report.
// Factors come back in a fixed order; risk is capped at MaxRisk.
func Score(in Input) (risk int, factors []Factor) {
	learned := PhaseFor(in.SampleCount) == PhaseLearned
	add := func(code, origin string, points int, label string, evidence ...string) {
		factors = append(factors, Factor{Code: code, Origin: origin, Points: points, Label: label, Evidence: evidence})
	}

	if in.AuthFailures > 0 {
		add(CodeAuthFailures, OriginCSentinel, min(3*in.AuthFailures, 30),
			plural(in.AuthFailures, "authentication failure"))
	}

	hits := in.Context.BruteForceHits
	if hits <= 0 {
		hits = DefaultBruteForceHits
	}
	var bruteIPs, attackerIPs []string
	for _, s := range in.FailureSources {
		if s.Failures >= hits {
			bruteIPs = append(bruteIPs, s.IP)
		}
		if s.Failures > 0 && in.Context.FleetAttackers[s.IP] {
			attackerIPs = append(attackerIPs, s.IP)
		}
	}
	if len(bruteIPs) > 0 {
		add(CodeBruteForce, OriginCSentinel, 10, "Brute force attack pattern detected", sorted(bruteIPs)...)
	}

	if files := dedup(in.SensitiveFiles); len(files) > 0 {
		add(CodeSensitiveFile, OriginCSentinel, 2*len(files),
			fmt.Sprintf("%d sensitive file(s) accessed", len(files)), files...)
	}

	tmp := dedup(in.TmpExecs)
	if len(tmp) > 0 {
		add(CodeTmpExec, OriginCSentinel, min(15*len(tmp), 30),
			plural(len(tmp), "program")+" run from a temporary directory", tmp...)
	}

	if learned {
		if ips := dedup(in.NewAuthSources); len(ips) > 0 {
			add(CodeNewAuthSource, OriginCSentinel, min(5*len(ips), 10),
				plural(len(ips), "new login source"), ips...)
		}
	}

	pwChanged := in.PasswordChange
	for _, c := range in.ConfigChanges {
		if IsPasswordFile(c.Path) {
			pwChanged = true
		}
	}
	if pwChanged {
		add(CodePasswordChange, OriginCSentinel, 10, "A password was changed")
	}

	newListener := false
	if learned {
		var scored, expected []string
		for _, l := range in.NewListeners {
			if in.Context.ContainerPorts[l.Key()] {
				expected = append(expected, l.Key())
				continue
			}
			scored = append(scored, l.Key())
		}
		scored, expected = dedup(scored), dedup(expected)
		if len(scored) > 0 {
			newListener = true
			add(CodeNewListener, OriginCSentinel, min(8*len(scored), 24),
				plural(len(scored), "new listening port"), scored...)
		}
		if len(expected) > 0 {
			add(CodeDockerExpected, OriginPatchMon, 0,
				plural(len(expected), "new port")+" published by this host's containers", expected...)
		}
	}
	// Exposure needs no baseline: a listening program with a pending security
	// update is a risk whether or not the port is new.
	var vulnerable []string
	for _, l := range slices.Concat(in.Listeners, in.NewListeners) {
		if l.Pkg != "" && in.Context.VulnerablePkgs[l.Pkg] {
			vulnerable = append(vulnerable, l.Key()+" "+l.Pkg)
		}
	}
	if vulnerable = dedup(vulnerable); len(vulnerable) > 0 {
		add(CodeVulnExposed, OriginPatchMon, 10,
			"A listening program has a pending security update", vulnerable...)
	}

	critical := in.Context.CriticalConfigs
	if critical == nil {
		critical = defaultCriticalConfigs
	}
	seen := map[string]bool{}
	var drifted, explained []string
	drift := 0
	for _, c := range in.ConfigChanges {
		if seen[c.Path] {
			continue
		}
		seen[c.Path] = true
		if c.Pkg != "" && in.Context.UpdatedPackages[c.Pkg] {
			explained = append(explained, c.Path)
			continue
		}
		drifted = append(drifted, c.Path)
		if _, ok := critical[c.Path]; ok {
			drift += 10
		} else {
			drift += 5
		}
	}
	if len(drifted) > 0 {
		add(CodeConfigDrift, OriginCSentinel, min(drift, 20),
			plural(len(drifted), "watched config file")+" changed", sorted(drifted)...)
	}
	if len(explained) > 0 {
		add(CodeDriftByUpdate, OriginPatchMon, 0,
			plural(len(explained), "config change")+" explained by a package update", sorted(explained)...)
	}

	if learned {
		if n := in.PrivescStats.Excess(in.PrivescEvents); n > 0 {
			add(CodePrivescAnomaly, OriginCSentinel, min(5*n, 15),
				fmt.Sprintf("%.0f privilege escalations (normal is about %.0f)", in.PrivescEvents, in.PrivescStats.Mu()))
		}
	}

	if procs := dedup(in.HighFDProcs); len(procs) > 0 {
		add(CodeHighFD, OriginCSentinel, min(2*len(procs), 10),
			plural(len(procs), "process")+" with many open files", procs...)
	}

	if in.Zombies > 0 {
		add(CodeZombies, OriginCSentinel, min(in.Zombies, 5), plural(in.Zombies, "zombie process"))
	}

	var gaps []string
	for name, st := range in.Collectors {
		if st == CollectorError || st == CollectorUnavailable {
			gaps = append(gaps, name)
		}
	}
	if len(gaps) > 0 {
		add(CodeCoverageGap, OriginPatchMon, min(5*len(gaps), 15),
			plural(len(gaps), "enabled check")+" not reporting", sorted(gaps)...)
	}

	if len(tmp) > 0 && (newListener || pwChanged) {
		add(CodeLikelyCompromise, OriginPatchMon, 20,
			"Program run from a temporary directory together with a new port or password change")
	}

	if len(attackerIPs) > 0 {
		add(CodeFleetAttacker, OriginPatchMon, 10,
			"Failed logins from an address attacking other hosts", sorted(attackerIPs)...)
	}

	for _, f := range factors {
		risk += f.Points
	}
	return min(risk, MaxRisk), factors
}

func plural(n int, noun string) string {
	if n == 1 {
		return "1 " + noun
	}
	if strings.HasSuffix(noun, "s") {
		return fmt.Sprintf("%d %ses", n, noun)
	}
	return fmt.Sprintf("%d %ss", n, noun)
}

func dedup(xs []string) []string {
	out := sorted(xs)
	return slices.Compact(out)
}

func sorted(xs []string) []string {
	out := slices.Clone(xs)
	slices.Sort(out)
	return out
}

package security

import (
	"fmt"
	"maps"
	"net/netip"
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
	CodeSuspiciousProcess = "SUSPICIOUS_PROCESS"
	CodeStuckProcesses    = "STUCK_PROCESSES"
	CodeHighMemory        = "HIGH_MEMORY"
	CodeWorldWritable     = "WORLD_WRITABLE_CONFIG"
	CodeAttackerContact   = "ATTACKER_CONTACT"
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
	Addr  string // bound address, "" if unknown
}

// Key is the socket's protocol and port, as Docker publishes them.
func (l Listener) Key() string { return fmt.Sprintf("%s:%d", l.Proto, l.Port) }

// EphemeralPortMin is where the ports a system hands out at random begin:
// 32768 on Linux, 49152 on macOS and Windows. A program that binds port 0
// gets a new one from this range every time it starts.
const EphemeralPortMin = 32768

// EphemeralKey is the baseline key for any random-range port held by one
// program: proto + ":ephemeral:" + program.
func EphemeralKey(proto, proc string) string { return proto + ":ephemeral:" + proc }

// BaselineKey is what the baseline learns and accepts a listener as. A
// random-range port changes on every restart, so there the program is what
// identifies it, but only where that is safe: a program names itself, so a
// TCP port other hosts can reach stays keyed by number, as a bind shell
// using a known program's name would otherwise go unseen. UDP sockets and
// TCP bound to loopback are keyed by program. A socket with no known program
// keeps its port.
func (l Listener) BaselineKey() string {
	if l.Port >= EphemeralPortMin && l.Proc != "" && (l.Proto == "udp" || loopback(l.Addr)) {
		return EphemeralKey(l.Proto, l.Proc)
	}
	return l.Key()
}

func loopback(addr string) bool {
	a, err := netip.ParseAddr(addr)
	return err == nil && a.IsLoopback()
}

// ConfigChange is a watched config file whose hash moved.
type ConfigChange struct {
	Path string
	Pkg  string // owning package, "" if unknown
}

// Suspicious-process severities.
const (
	ProcCritical = "critical"
	ProcWarning  = "warning"
)

// ShellSurgeKey is the baseline-style key of the server-side shell_surge
// pattern: more shells running than the host's learned normal.
const ShellSurgeKey = "shell_surge:count"

// shellSurgeMin is the fewest shells that can count as a surge, so a host
// that normally runs none does not alert on a couple of logins.
const shellSurgeMin = 5

// SuspiciousProc is a suspicious-process match that is not in the host's
// baseline.
type SuspiciousProc struct {
	Pattern  string
	Severity string // ProcCritical or ProcWarning
	Key      string // "<pattern>:<chain or exe>"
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
	Stuck          int      // processes in uninterruptible wait on two ticks running
	HighMem        []string // "<name> <rss> MB" for processes using 1 GiB or more

	// WorldWritable lists watched config files anyone on the host can change.
	WorldWritable []string
	// AttackerContacts lists outbound connections to addresses that failed
	// logins on a watched host: "<ip>:<port> <program>".
	AttackerContacts []string

	SuspiciousProcs []SuspiciousProc // process_tree matches not in the baseline
	Shells          int              // shells running, from process_tree
	ShellStats      Stats            // learned shell count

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

	if ww := dedup(in.WorldWritable); len(ww) > 0 {
		add(CodeWorldWritable, OriginCSentinel, min(10*len(ww), 20),
			plural(len(ww), "watched config file")+" anyone can change", ww...)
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

	if in.Stuck > 0 {
		add(CodeStuckProcesses, OriginCSentinel, min(3*in.Stuck, 9),
			plural(in.Stuck, "process")+" stuck waiting on disk or network")
	}

	// Informational: a large program is worth knowing about, not a risk.
	if mem := dedup(in.HighMem); len(mem) > 0 {
		add(CodeHighMemory, OriginCSentinel, 0,
			plural(len(mem), "process")+" using 1 GB or more of memory", mem...)
	}

	// Critical patterns (a web server starting a shell, a known miner) score
	// like a program run from /tmp; warning patterns are weaker signals.
	procKeys, procPoints, anyCriticalProc := map[string]bool{}, 0, false
	for _, p := range in.SuspiciousProcs {
		if procKeys[p.Key] {
			continue
		}
		procKeys[p.Key] = true
		if p.Severity == ProcCritical {
			anyCriticalProc = true
			procPoints += 15
		} else {
			procPoints += 5
		}
	}
	if learned && !procKeys[ShellSurgeKey] && ShellSurge(in.Shells, in.ShellStats) {
		procKeys[ShellSurgeKey] = true
		procPoints += 5
	}
	if len(procKeys) > 0 {
		keys := slices.Sorted(maps.Keys(procKeys))
		add(CodeSuspiciousProcess, OriginCSentinel, min(procPoints, 30),
			plural(len(keys), "suspicious program"), keys...)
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

	if (len(tmp) > 0 || anyCriticalProc) && (newListener || pwChanged) {
		add(CodeLikelyCompromise, OriginPatchMon, 20,
			"Suspicious program or temp-folder run together with a new port or password change")
	}

	if len(attackerIPs) > 0 {
		add(CodeFleetAttacker, OriginPatchMon, 10,
			"Failed logins from an address attacking other hosts", sorted(attackerIPs)...)
	}

	if contacts := dedup(in.AttackerContacts); len(contacts) > 0 {
		add(CodeAttackerContact, OriginPatchMon, 20,
			"Connected to an address that tried to break into your hosts", contacts...)
	}

	for _, f := range factors {
		risk += f.Points
	}
	return min(risk, MaxRisk), factors
}

// ShellSurge reports whether shells running is an anomaly against the host's
// learned shell count: above the same AnomalySigmas threshold PRIVESC_ANOMALY
// uses, and at least shellSurgeMin. It is false until the baseline is learned.
func ShellSurge(shells int, st Stats) bool {
	return shells >= shellSurgeMin && st.Excess(float64(shells)) > 0
}

// HasShellSurge reports whether the factors include a shell surge.
func HasShellSurge(factors []Factor) bool {
	for _, f := range factors {
		if f.Code == CodeSuspiciousProcess && slices.Contains(f.Evidence, ShellSurgeKey) {
			return true
		}
	}
	return false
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

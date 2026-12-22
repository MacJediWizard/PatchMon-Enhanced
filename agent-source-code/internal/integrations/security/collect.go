// Package security is the agent half of the host security watchdog. Every
// interval it runs the checks the server enabled for this host and posts one
// report to /api/v1/hosts/security/report.
//
// The agent is read-only: it never changes the host, and it never sends
// command arguments, environment variables or passwords. It never sends file
// contents, except, when the server enables it, a redacted, size-capped diff
// of an allowlisted login, sudo, PAM, cron, preload or systemd unit file when
// it changes; password files are never read.
package security

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"sync"
	"time"

	"patchmon-agent/pkg/models"

	"github.com/sirupsen/logrus"
)

// SchemaVersion is the report schema this agent speaks.
const SchemaVersion = 1

// Check names, matching the server.
const (
	Auth          = "auth"
	Privesc       = "privesc"
	FileAccess    = "file_access"
	TmpExec       = "tmp_exec"
	Listeners     = "listeners"
	Configs       = "configs"
	Processes     = "processes"
	ProcessTree   = "process_tree"
	Connections   = "connections"
	SSHKeys       = "ssh_keys"
	SystemdUnits  = "systemd_units"
	KernelModules = "kernel_modules"
	Setuid        = "setuid"
	MACDenials    = "mac_denials"
)

// Check statuses, matching the server.
const (
	StatusOK          = "ok"
	StatusError       = "error"
	StatusUnavailable = "unavailable"
	StatusUnsupported = "unsupported"
)

const (
	defaultInterval = 300 * time.Second
	minInterval     = 60 * time.Second
	maxInterval     = time.Hour
	// idleInterval is how often a host with monitoring off re-checks its config.
	idleInterval = 300 * time.Second
)

// Result is one check's output before hashing.
type Result struct {
	Status string
	Reason string
	// Data is the check's payload. For hashed checks it must already be in a
	// stable order, because the hash covers its JSON encoding.
	Data any
	// Hashed checks send a hash; once the server accepts it, unchanged data
	// is left out of later reports.
	Hashed bool
	// HashOf, when set, is hashed in place of Data. Checks that attach
	// one-off extras to Data (config diffs) hash the data without them, so
	// the extras never change the hash.
	HashOf any
	// Commit, when set, is called once the server has accepted the report
	// carrying this result. Checks that read logs advance their read
	// position here, so a failed send re-reads the same lines next time.
	Commit func() error
}

// Env is what a check needs from the server's config.
type Env struct {
	// Salt is the per-host key used to hash usernames. It is nil when the
	// server sent none, and checks must then leave usernames out.
	Salt []byte
	// ConfigDiffs is the server's switch for sending redacted diffs of
	// changed config and unit files. Off, no file content is read.
	ConfigDiffs bool
	// ExtraPaths are the server's extra config paths that passed
	// validExtraPaths. The configs check hashes them like its own list.
	ExtraPaths []string
}

// HashUser returns the pseudonym sent in place of a username:
// "user_" plus 8 hex characters of HMAC-SHA256(salt, name).
func HashUser(salt []byte, name string) string {
	m := hmac.New(sha256.New, salt)
	m.Write([]byte(name))
	return "user_" + hex.EncodeToString(m.Sum(nil))[:8]
}

// Host runs the checks on one operating system.
type Host interface {
	// Collect runs one check. Unknown or unimplemented checks return
	// StatusUnsupported with a reason.
	Collect(ctx context.Context, check string, env Env) Result
	// System returns host context for the report; nil is allowed.
	System() *models.SecuritySystem
}

// Server is what the runner needs from the PatchMon server.
type Server interface {
	// Config returns the host's security config, or nil when monitoring is off.
	Config(ctx context.Context) (*models.SecurityConfig, error)
	// Send posts a report. It returns ErrDisabled when the server reports
	// monitoring is off.
	Send(ctx context.Context, r *models.SecurityReport) (*models.SecurityReportResponse, error)
}

// ErrDisabled means the server turned monitoring off for this host.
var ErrDisabled = errors.New("security monitoring is disabled for this host")

// Runner schedules checks and talks to the server.
type Runner struct {
	host    Host
	server  Server
	enabled func() bool // the server advertises the "security" capability
	log     *logrus.Logger
	now     func() time.Time

	mu       sync.Mutex
	accepted map[string]string // check -> hash the server last accepted
	saltID   string
	lastRun  time.Time // when the last tick started

	// trigger asks Run for a tick ahead of schedule; see RequestNow.
	trigger chan struct{}
}

// minManualGap is the shortest time between a tick and one asked for with
// RequestNow, so repeated requests cannot keep a host busy collecting.
const minManualGap = 30 * time.Second

// NewRunner creates a Runner. enabled reports whether the server supports
// the watchdog; while it returns false the runner makes no requests.
func NewRunner(host Host, server Server, enabled func() bool, log *logrus.Logger) *Runner {
	return &Runner{host: host, server: server, enabled: enabled, log: log, now: time.Now, accepted: map[string]string{}, trigger: make(chan struct{}, 1)}
}

// Run ticks until ctx is done. The first tick waits a short delay so it
// does not compete with the agent's startup report.
func (r *Runner) Run(ctx context.Context, firstDelay time.Duration) {
	timer := time.NewTimer(firstDelay)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
			timer.Reset(r.Tick(ctx))
		case <-r.trigger:
			if r.tooSoon() {
				r.log.Debug("security: check-now ignored; the last check was under 30s ago")
				continue
			}
			timer.Stop()
			timer.Reset(r.Tick(ctx))
		}
	}
}

// RequestNow asks the running loop to check at once instead of waiting for
// the next interval. It never blocks: a request made while one is already
// waiting is merged into it. It reports false when the request was dropped
// because the last check started under 30 seconds ago.
func (r *Runner) RequestNow() bool {
	if r.tooSoon() {
		return false
	}
	select {
	case r.trigger <- struct{}{}:
	default:
	}
	return true
}

func (r *Runner) tooSoon() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return !r.lastRun.IsZero() && r.now().Sub(r.lastRun) < minManualGap
}

// Tick fetches the config, runs the enabled checks and sends one report.
// It returns how long to wait before the next tick.
func (r *Runner) Tick(ctx context.Context) time.Duration {
	r.mu.Lock()
	r.lastRun = r.now()
	r.mu.Unlock()
	if !r.enabled() {
		r.reset()
		return idleInterval
	}
	cfg, err := r.server.Config(ctx)
	if err != nil {
		r.log.WithError(err).Debug("security: could not fetch config")
		return idleInterval
	}
	if cfg == nil || len(cfg.Collectors) == 0 {
		r.reset()
		return idleInterval
	}
	interval := clampInterval(time.Duration(cfg.IntervalS) * time.Second)

	r.mu.Lock()
	if r.saltID != cfg.SaltID {
		// A new salt changes every hashed value, so start from a full snapshot.
		r.accepted = map[string]string{}
		r.saltID = cfg.SaltID
	}
	r.mu.Unlock()

	results := r.collect(ctx, cfg)
	resp, err := r.send(ctx, cfg, results, false)
	if err == nil && resp.SnapshotRequired {
		// The server lost track of a check we omitted: resend everything once.
		resp, err = r.send(ctx, cfg, results, true)
	}
	switch {
	case errors.Is(err, ErrDisabled):
		r.log.Info("security: monitoring is off for this host; checks paused")
		r.reset()
		return idleInterval
	case err != nil:
		r.log.WithError(err).Warn("security: report failed")
		r.reset() // the server's view is unknown; send full data next time
		return interval
	}
	r.mu.Lock()
	r.accepted = map[string]string{}
	for k, v := range resp.AcceptedHashes {
		r.accepted[k] = v
	}
	r.mu.Unlock()
	for _, c := range results {
		if c.Commit == nil {
			continue
		}
		if err := c.Commit(); err != nil {
			r.log.WithError(err).Warn("security: could not save check state")
		}
	}
	if resp.NextIntervalS > 0 {
		interval = clampInterval(time.Duration(resp.NextIntervalS) * time.Second)
	}
	r.log.WithFields(logrus.Fields{"risk_score": resp.RiskScore, "posture": resp.Posture}).Debug("security: report sent")
	return interval
}

func (r *Runner) reset() {
	r.mu.Lock()
	r.accepted = map[string]string{}
	r.mu.Unlock()
}

type collected struct {
	Result
	hash string
}

func (r *Runner) collect(ctx context.Context, cfg *models.SecurityConfig) map[string]collected {
	out := make(map[string]collected, len(cfg.Collectors))
	env := Env{ConfigDiffs: cfg.ConfigDiffs, ExtraPaths: validExtraPaths(cfg.ExtraPaths)}
	if salt, err := base64.StdEncoding.DecodeString(cfg.Salt); err == nil && len(salt) > 0 {
		env.Salt = salt
	} else if cfg.Salt != "" {
		r.log.WithError(err).Warn("security: server sent an invalid salt; usernames are left out")
	}
	for _, name := range cfg.Collectors {
		if _, dup := out[name]; dup || !slices.Contains(allChecks, name) {
			continue
		}
		res := r.host.Collect(ctx, name, env)
		c := collected{Result: res}
		if res.Status == StatusOK && res.Hashed {
			if res.HashOf != nil {
				c.hash = hashData(res.HashOf)
			} else {
				c.hash = hashData(res.Data)
			}
		}
		out[name] = c
	}
	return out
}

var allChecks = []string{Auth, Privesc, FileAccess, TmpExec, Listeners, Configs, Processes, ProcessTree, Connections, SSHKeys, SystemdUnits, KernelModules, Setuid, MACDenials}

func (r *Runner) send(ctx context.Context, cfg *models.SecurityConfig, results map[string]collected, full bool) (*models.SecurityReportResponse, error) {
	rep := r.buildReport(cfg, results, full)
	return r.server.Send(ctx, rep)
}

func (r *Runner) buildReport(cfg *models.SecurityConfig, results map[string]collected, full bool) *models.SecurityReport {
	r.mu.Lock()
	defer r.mu.Unlock()
	rep := &models.SecurityReport{
		Schema:      SchemaVersion,
		CollectedAt: r.now().UTC().Truncate(time.Second),
		IntervalS:   int(clampInterval(time.Duration(cfg.IntervalS) * time.Second).Seconds()),
		SaltID:      cfg.SaltID,
		Snapshot:    full,
		System:      r.host.System(),
		Collectors:  make(map[string]models.SecurityCollectorResult, len(results)),
	}
	for name, c := range results {
		out := models.SecurityCollectorResult{Status: c.Status, Reason: c.Reason}
		if c.Status == StatusOK {
			out.Hash = c.hash
			out.Data = c.Data
			if c.hash != "" && !full && r.accepted[name] == c.hash {
				out.Data = nil // unchanged since the server accepted it
			}
		}
		rep.Collectors[name] = out
	}
	return rep
}

// hashData is the sha256 of the JSON encoding of v.
func hashData(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func clampInterval(d time.Duration) time.Duration {
	switch {
	case d <= 0:
		return defaultInterval
	case d < minInterval:
		return minInterval
	case d > maxInterval:
		return maxInterval
	}
	return d
}

// Payload shapes, matching the server.

// Listener is one listening socket, in the shape the server expects.
type Listener struct {
	Proto string `json:"proto"`
	Addr  string `json:"addr"`
	Port  int    `json:"port"`
	Proc  string `json:"proc"`
	Pkg   string `json:"pkg"`
	// LibPkgs are the packages owning shared objects the listening process
	// maps, sorted. Linux only; empty elsewhere.
	LibPkgs []string `json:"lib_pkgs,omitempty"`
}

// Package databases that can verify a config's content (Config.PkgDB).
const (
	PkgDBDpkg = "dpkg"
	PkgDBRPM  = "rpm"
)

// Config is one watched file, in the shape the server expects.
type Config struct {
	Path         string     `json:"path"`
	SHA256       string     `json:"sha256"`
	Mode         string     `json:"mode"`
	Owner        string     `json:"owner"`
	Pkg          string     `json:"pkg"`
	PkgChangedAt *time.Time `json:"pkg_changed_at"`
	// PkgVerified is set for PAM and sshd_config files that hold exactly
	// what Pkg shipped, from a trusted source (see pkgverify_linux.go).
	// The server takes it as proof of a package update when the audit log
	// cannot give one (file_access off, or an rpm host).
	PkgVerified bool `json:"pkg_verified,omitempty"`
	// PkgDB is the package database that verified it: PkgDBDpkg or
	// PkgDBRPM. rpm writes leave no package-script trail in the audit log,
	// so on an rpm host the server takes the signed content as the proof.
	PkgDB string `json:"pkg_db,omitempty"`
	// Mtime is the file's last modification time (RFC 3339, UTC). The
	// configs check sets it; it is shown, not part of the baseline.
	Mtime string `json:"mtime,omitempty"`
	// Diff is the redacted change since the last accepted report, sent once.
	Diff *ConfigDiff `json:"diff,omitempty"`
}

// DiffLine is one line of a config diff.
type DiffLine struct {
	Op   string `json:"op"`   // " ", "+", "-"
	N    int    `json:"n"`    // 1-based line number in the new file (" ", "+") or old file ("-")
	Text string `json:"text"` // redacted, <= 240 runes
}

// ConfigDiff is the redacted change to an allowlisted config or unit file.
type ConfigDiff struct {
	Status     string     `json:"status"`      // ok, too_large, binary, withheld, too_many, hidden_only
	FromSHA256 string     `json:"from_sha256"` // "" for a new file
	Lines      []DiffLine `json:"lines,omitempty"`
	Added      int        `json:"added"`
	Removed    int        `json:"removed"`
	Redacted   int        `json:"redacted"`
	Truncated  bool       `json:"truncated,omitempty"`
}

// ProcessStats is the processes check payload. Stuck, LongRunning and
// HighMem are left out where the OS cannot report them (Stuck on Windows).
type ProcessStats struct {
	Total   int      `json:"total"`
	Zombies int      `json:"zombies"`
	HighFD  []HighFD `json:"high_fd"`
	// Stuck counts processes in uninterruptible (disk) wait on this tick
	// and the previous one.
	Stuck int `json:"stuck,omitempty"`
	// LongRunning counts non-kernel processes started more than 30 days ago.
	LongRunning int `json:"long_running,omitempty"`
	// HighMem lists processes using 1 GiB or more of RAM, largest first.
	HighMem []HighMem `json:"high_mem,omitempty"`
	// Threads is the total thread count of all processes. It is left out
	// where the OS cannot report it, so 0 never means "no threads".
	Threads int `json:"threads,omitempty"`
	// HighThreads lists processes with more than highThreadsFloor threads,
	// most first. Left out when there are none.
	HighThreads []HighThread `json:"high_threads,omitempty"`
	// List is at most maxProcList processes for the process explorer: the
	// flagged and largest first, each with every parent so the tree stays
	// connected. Kernel threads are left out. It is omitted when empty, so
	// older servers never see the field.
	List []ProcEntry `json:"list,omitempty"`
	// ListTruncated is set when processes were left out of List.
	ListTruncated bool `json:"list_truncated,omitempty"`
}

// ProcEntry is one process in ProcessStats.List. It holds names, paths and
// counts only, never command lines or environments. Exe has home folders
// aliased; User is a HashUser pseudonym, empty without a salt. PPID is 0 for
// a process with no parent, or when its parent's PID was reused by a later
// process. FDs is the handle count on Windows. State is the one-letter run
// state (R, S, D, Z, T and so on), empty on Windows.
type ProcEntry struct {
	PID     int32  `json:"pid"`
	PPID    int32  `json:"ppid"`
	Comm    string `json:"comm"`
	Exe     string `json:"exe,omitempty"`
	User    string `json:"user,omitempty"`
	RSSMB   int    `json:"rss_mb"`
	Threads int    `json:"threads,omitempty"`
	FDs     int    `json:"fds,omitempty"`
	AgeS    int64  `json:"age_s,omitempty"`
	State   string `json:"state,omitempty"`
}

// HighThread is a process with very many threads. Exe has home folders
// aliased.
type HighThread struct {
	Comm    string `json:"comm"`
	Exe     string `json:"exe,omitempty"`
	Threads int    `json:"threads"`
}

// HighFD is a process with many open files.
type HighFD struct {
	Name string `json:"name"`
	FDs  int    `json:"fds"`
	// Exe is the executable (Linux), home folders aliased, keeping the
	// kernel's " (deleted)" suffix. The server learns open-file counts per
	// executable, because the name is settable by the process itself.
	Exe string `json:"exe,omitempty"`
	// Threads is the process's thread count, where the OS reports it.
	Threads int `json:"threads,omitempty"`
}

// HighMem is a process with a large resident set. Exe has home-directory
// names replaced; User is a HashUser pseudonym, empty without a salt.
type HighMem struct {
	Comm  string `json:"comm"`
	Exe   string `json:"exe,omitempty"`
	RSSMB int    `json:"rss_mb"`
	User  string `json:"user,omitempty"`
	// Threads is the process's thread count, where the OS reports it.
	Threads int `json:"threads,omitempty"`
}

// ProcessTreeStats is the process_tree check payload: processes whose name,
// location or parent programs match a known-suspicious pattern. It holds
// program names and paths only, never command lines or environments.
type ProcessTreeStats struct {
	Scanned   int            `json:"scanned"`
	Shells    int            `json:"shells"`
	Truncated bool           `json:"truncated,omitempty"`
	Matches   []ProcessMatch `json:"matches"`
}

// ProcessMatch is one pattern hit, aggregated over processes with the same
// pattern and key. Chain is child first: for the parent-based patterns it
// ends at the matching parent, otherwise it is the ancestry (at most
// maxChain names). ChainExes, when present, is parallel to Chain.
type ProcessMatch struct {
	Pattern   string   `json:"pattern"`
	Severity  string   `json:"severity"` // critical or warning
	Comm      string   `json:"comm"`
	Exe       string   `json:"exe,omitempty"`
	Chain     []string `json:"chain"`
	ChainExes []string `json:"chain_exes,omitempty"`
	User      string   `json:"user,omitempty"` // HashUser pseudonym
	PID       int32    `json:"pid"`
	AgeS      int64    `json:"age_s,omitempty"`
	Count     int      `json:"count"`
	SHA256    string   `json:"sha256,omitempty"`
}

// ConnectionStats is the connections check payload: established outbound
// and inbound TCP connections, aggregated by program and remote endpoint.
// Loopback peers are left out, and no usernames are sent.
type ConnectionStats struct {
	Total     int              `json:"total"`
	Truncated bool             `json:"truncated"`
	Peers     []ConnectionPeer `json:"peers"`
}

// ConnectionPeer is one (program, remote address, remote port) group.
type ConnectionPeer struct {
	Proto string `json:"proto"` // tcp or tcp6
	RAddr string `json:"raddr"`
	RPort int    `json:"rport"`
	LPort int    `json:"lport"`
	Comm  string `json:"comm"`
	Exe   string `json:"exe"`           // home-directory names replaced
	Pkg   string `json:"pkg,omitempty"` // package owning the executable, Linux only
	Count int    `json:"count"`
}

// PrivescStats is the privesc check payload. Count is the total successful
// runs, as before; the per-program counts split it (a run of a program the
// agent cannot name counts only in Count).
type PrivescStats struct {
	Count  int `json:"count"`
	Sudo   int `json:"sudo"`
	Su     int `json:"su"`
	Pkexec int `json:"pkexec"`
	Doas   int `json:"doas"`
	// RulesVersion is the PatchMon audit rules version active on the host
	// (AuditRulesVersion is the newest); 0 (left out) = unknown. Linux only.
	RulesVersion int `json:"rules_version,omitempty"`
}

// FileAccessStats is the file_access check payload.
type FileAccessStats struct {
	Hits []FileHit `json:"hits"`
	// PermChanges are mode, owner and extended attribute changes by login
	// users under the system program and config folders (audit key pm_perm
	// on Linux, the fm class on FreeBSD).
	// It is null when the host does not record them (older audit rules,
	// or FreeBSD without the fm class), and [] when there were none.
	PermChanges []PermChange `json:"perm_changes"`
	// RulesVersion: see PrivescStats.
	RulesVersion int `json:"rules_version,omitempty"`
	// LocalPkgs is set when dpkg wrote a watched file in this read and,
	// around then, installed a package version no apt source offers (or
	// the agent could not tell): a crafted .deb runs its scripts as root,
	// so the server then counts no package write as an update.
	// It is always sent, so the server can tell false from an older agent
	// that does not check (which it treats as true).
	LocalPkgs bool `json:"local_pkgs"`
	// Truncated is set when there were more hits than are sent: the
	// server then takes no package write as proof, since the hits left
	// out could include who else wrote the file.
	Truncated bool `json:"truncated,omitempty"`
}

// File change operations.
const (
	OpWrite = "write" // content written, created, renamed or deleted
	OpAttr  = "attr"  // mode, owner or extended attributes changed
)

// FileHit counts changes to one watched file by one program and user.
type FileHit struct {
	Path  string `json:"path"`
	Exe   string `json:"exe"`
	User  string `json:"user"`
	Op    string `json:"op"` // OpWrite or OpAttr
	Count int    `json:"count"`
	// PkgOp is set when a dpkg maintainer script, or a program one
	// started, made the change: the audit log, or /proc, links it to one
	// (Debian and Ubuntu only; see pkgproc_linux.go). The server uses it
	// only to skip package updates rewriting PAM or sshd_config.
	PkgOp bool `json:"pkg_op,omitempty"`
}

// PermChange counts permission or owner changes to one file by one program
// and user. Exe has home folders aliased; User is a HashUser pseudonym.
type PermChange struct {
	Path  string `json:"path"`
	Exe   string `json:"exe"`
	User  string `json:"user"`
	Op    string `json:"op"` // always OpAttr today
	Count int    `json:"count"`
}

// MACDenialStats is the mac_denials check payload: SELinux or AppArmor
// denials since the last accepted report, grouped. No user names are sent,
// and exe and target have home folders aliased.
type MACDenialStats struct {
	LSM       string      `json:"lsm"`  // apparmor, selinux or none
	Mode      string      `json:"mode"` // enforcing, permissive, complain, disabled or "" (unknown)
	Total     int         `json:"total"`
	Denials   []MACDenial `json:"denials"` // at most maxMACGroups, most frequent first
	Truncated bool        `json:"truncated"`
}

// MACDenial is one group of identical denials.
type MACDenial struct {
	LSM     string `json:"lsm"`
	Profile string `json:"profile"` // AppArmor profile, or the SELinux source type
	Op      string `json:"op"`      // AppArmor operation, or the SELinux permissions
	Class   string `json:"class"`   // object class: file, net, cap, ...
	Denied  string `json:"denied"`  // denied mask, permissions or capability
	Comm    string `json:"comm"`
	Exe     string `json:"exe"`
	Target  string `json:"target"` // absolute path, peer, or SELinux target type
	Count   int    `json:"count"`
}

// TmpExecStats is the tmp_exec check payload.
type TmpExecStats struct {
	Execs []TmpExecHit `json:"execs"`
}

// TmpExecHit is a program run from a temporary directory. SHA256 is empty when
// the file was gone (or too large) by the time it was hashed.
type TmpExecHit struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
	User   string `json:"user"`
}

// SSHKeysData is the ssh_keys check payload: every file sshd reads login
// keys from, as key fingerprints and salted hashes. Key text, comments,
// options and principals are never sent.
type SSHKeysData struct {
	Files       []SSHKeyFile `json:"files"`
	KeysCommand bool         `json:"keys_command,omitempty"` // sshd also uses AuthorizedKeysCommand
	Truncated   bool         `json:"truncated,omitempty"`
}

// SSHKeyFile is one authorized keys, principals or trusted CA file. Path has
// the home folder aliased and always starts with "/".
type SSHKeyFile struct {
	Path       string   `json:"path"`
	User       string   `json:"user,omitempty"`        // HashUser pseudonym; "" only for scope "ca"
	Scope      string   `json:"scope,omitempty"`       // "" authorized keys, "principals" or "ca"
	Keys       []SSHKey `json:"keys,omitempty"`        // sorted by fp, opts
	Bad        []string `json:"bad,omitempty"`         // salted hash per line that did not parse
	Principals []string `json:"principals,omitempty"`  // salted hash per principal line
	LinkTarget string   `json:"link_target,omitempty"` // the file is a symlink out of its folder; never opened
	LinkID     string   `json:"link_id,omitempty"`     // salted hash of the target's path and lstat
	Big        bool     `json:"big,omitempty"`         // too large to read
	Unreadable bool     `json:"unreadable,omitempty"`  // there, but could not be read: its last keys stand
	Truncated  bool     `json:"truncated,omitempty"`
}

// SSHKey is one login key: its fingerprint, type and a salted hash of its
// options ("" when it has none).
type SSHKey struct {
	FP   string `json:"fp"`
	Type string `json:"type"`
	Opts string `json:"opts,omitempty"`
}

// UnitsData is the systemd_units check payload: every unit file, drop-in,
// enablement link and generator systemd reads, hashed. Absent says why the
// list is empty on a host without systemd.
type UnitsData struct {
	Units     []Unit `json:"units"`
	Absent    string `json:"absent,omitempty"`
	Truncated bool   `json:"truncated,omitempty"`
}

// SetuidFile is one setuid or setgid program, or one with file
// capabilities. Config.Mode keeps the 04000/02000 bits.
type SetuidFile struct {
	Config
	PkgUnknown bool   `json:"pkg_unknown,omitempty"`
	Priv       bool   `json:"priv,omitempty"` // setuid to uid < 1000, setgid to gid < 1000, or has file caps
	Caps       string `json:"caps,omitempty"` // decoded security.capability, e.g. "cap_net_raw+ep"
}

// SetuidData is the setuid check result.
type SetuidData struct {
	Files     []SetuidFile      `json:"files"`
	Fixed     []SetuidFixedRoot `json:"fixed,omitempty"` // folders checked in full this report
	Swept     bool              `json:"swept,omitempty"` // the mount sweep finished a full cycle since agent start
	Truncated bool              `json:"truncated,omitempty"`
}

// SetuidFixedRoot is a folder walked every report down to Depth levels
// (1 = files directly inside). A file below it within that depth that is
// missing from Files is gone.
type SetuidFixedRoot struct {
	Path  string `json:"path"`
	Depth int    `json:"depth"`
}

// Module is one loaded kernel module. Load addresses are never read or sent:
// they would leak the kernel's address layout.
type Module struct {
	Name  string `json:"name"`
	Taint string `json:"taint,omitempty"` // letters from /proc/modules, e.g. "OE"; "" = in-tree, signed
}

// ModulesData is the kernel_modules check result.
type ModulesData struct {
	Modules   []Module `json:"modules"`           // sorted by name, unique
	Tainted   *uint64  `json:"tainted,omitempty"` // /proc/sys/kernel/tainted (Linux)
	Boot      string   `json:"boot,omitempty"`    // first 16 hex of sha256(boot_id)
	Absent    string   `json:"absent,omitempty"`
	Truncated bool     `json:"truncated,omitempty"`
}

// Unit is one unit file or link. For a symlink SHA256 is the hash of
// "link:" plus the raw target, which is never followed.
type Unit struct {
	Path         string      `json:"path"`
	SHA256       string      `json:"sha256"`
	Mode         string      `json:"mode,omitempty"`  // regular files only
	Owner        string      `json:"owner,omitempty"` // name below uid 1000, else HashUser
	Link         string      `json:"link,omitempty"`  // home folders aliased
	Pkg          string      `json:"pkg,omitempty"`   // package, or "snap:<name>"
	PkgChangedAt *time.Time  `json:"pkg_changed_at,omitempty"`
	PkgUnknown   bool        `json:"pkg_unknown,omitempty"` // the owner lookup failed or ran out of time
	Scope        string      `json:"scope,omitempty"`       // "" system, "user" for a user's own units
	Diff         *ConfigDiff `json:"diff,omitempty"`        // redacted change, sent once (regular /etc units)
}

// unsupported is the result for a check this agent does not implement here.
func unsupported(reason string) Result {
	return Result{Status: StatusUnsupported, Reason: reason}
}

// cleanString drops NUL bytes and caps length to the server's 4096 limit.
func cleanString(s string) string {
	s = strings.ReplaceAll(s, "\x00", "")
	if len(s) > 4096 {
		s = s[:4096]
	}
	return s
}

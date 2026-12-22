package store

import (
	"cmp"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"math"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/PatchMon/PatchMon/server-source-code/internal/database"
	"github.com/PatchMon/PatchMon/server-source-code/internal/db"
	"github.com/PatchMon/PatchMon/server-source-code/internal/pgtime"
	"github.com/PatchMon/PatchMon/server-source-code/internal/security"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

// Host security watchdog report contract (schema 1).
const (
	SecuritySchemaVersion    = 1
	DefaultSecurityIntervalS = 300

	maxSecuritySources   = 1000
	maxSecurityListeners = 2000
	maxSecurityConfigs   = 1000
	maxSecurityHits      = 1000
	maxSecurityExecs     = 500
	maxSecurityProcs     = 500
	maxSecurityHighMem   = 20
	// maxSecurityHighThreads matches the agent's maxHighThreads.
	maxSecurityHighThreads = 50
	maxSecurityPeers       = 200
	maxSecurityString      = 4096
	maxClockSkew           = 10 * time.Minute
)

// Collector names. Only these may be enabled or reported.
const (
	CollectorAuth        = "auth"
	CollectorPrivesc     = "privesc"
	CollectorFileAccess  = "file_access"
	CollectorTmpExec     = "tmp_exec"
	CollectorListeners   = "listeners"
	CollectorConfigs     = "configs"
	CollectorProcesses   = "processes"
	CollectorProcessTree = "process_tree"
	CollectorConnections = "connections"
)

// SecurityCollectors lists every collector in display order.
var SecurityCollectors = []string{
	CollectorAuth, CollectorPrivesc, CollectorFileAccess, CollectorTmpExec,
	CollectorListeners, CollectorConfigs, CollectorProcesses, CollectorProcessTree,
	CollectorConnections, CollectorSSHKeys, CollectorSystemdUnits, CollectorKernelModules, CollectorSetuid,
	CollectorMacDenials,
}

// RecommendedSecurityCollectors are the collectors that need nothing extra on
// the host. privesc, file_access and tmp_exec read the audit log, so they
// need auditd and the PatchMon audit rules; recommending them would turn a
// host without auditd into a coverage gap.
var RecommendedSecurityCollectors = []string{
	CollectorAuth, CollectorListeners, CollectorConfigs, CollectorProcesses, CollectorProcessTree,
	CollectorConnections, CollectorSSHKeys, CollectorSystemdUnits, CollectorKernelModules, CollectorSetuid,
	CollectorMacDenials,
}

// securityLateCollectors are checks added after the first agents shipped. An
// older agent skips check names it does not know, so a missing result for one
// of these means the agent is too old, not that the check broke: it shows as
// unsupported with this reason and adds no coverage gap.
var securityLateCollectors = map[string]string{
	CollectorProcessTree:   "update the PatchMon agent to use this check",
	CollectorConnections:   "update the PatchMon agent to use this check",
	CollectorSSHKeys:       "update the PatchMon agent to use this check",
	CollectorSystemdUnits:  "update the PatchMon agent to use this check",
	CollectorKernelModules: "update the PatchMon agent to use this check",
	CollectorSetuid:        "update the PatchMon agent to use this check",
	CollectorMacDenials:    "update the PatchMon agent to use this check",
}

// ErrSecurityDisabled means the host has security monitoring turned off.
var ErrSecurityDisabled = errors.New("security monitoring is disabled for this host")

// SecurityValidationError is a report or settings problem the caller caused.
type SecurityValidationError struct{ Msg string }

func (e *SecurityValidationError) Error() string { return e.Msg }

func invalidf(format string, args ...any) error {
	return &SecurityValidationError{Msg: fmt.Sprintf(format, args...)}
}

// SecurityReport is the body of POST /api/v1/hosts/security/report.
type SecurityReport struct {
	Schema      int                                `json:"schema"`
	CollectedAt time.Time                          `json:"collected_at"`
	IntervalS   int                                `json:"interval_s"`
	SaltID      string                             `json:"salt_id"`
	Snapshot    bool                               `json:"snapshot"`
	System      json.RawMessage                    `json:"system,omitempty"`
	Collectors  map[string]SecurityCollectorResult `json:"collectors"`
}

// SecurityCollectorResult is one collector's output. Data is omitted when the
// agent's hash matches the server's last accepted hash for that collector.
type SecurityCollectorResult struct {
	Status string          `json:"status"`
	Reason string          `json:"reason,omitempty"`
	Hash   string          `json:"hash,omitempty"`
	Data   json.RawMessage `json:"data,omitempty"`
}

type secAuthData struct {
	Failures  int `json:"failures"`
	Successes int `json:"successes"`
	BySource  []struct {
		IP        string   `json:"ip"`
		Failures  int      `json:"failures"`
		Successes int      `json:"successes"`
		Users     []string `json:"users"`
	} `json:"by_source"`
}

// secPrivescData is the privesc check. Count is the total; newer agents also
// split it by program, and a missing split means "not reported", not zero.
type secPrivescData struct {
	Count  int  `json:"count"`
	Sudo   *int `json:"sudo,omitempty"`
	Su     *int `json:"su,omitempty"`
	Pkexec *int `json:"pkexec,omitempty"`
	Doas   *int `json:"doas,omitempty"`
	// RulesVersion is the PatchMon audit rules version in force on the host
	// (Linux agents from rules version 2 on); nil means not reported.
	RulesVersion *int `json:"rules_version,omitempty"`
}

type secFileAccessData struct {
	Hits []secFileHit `json:"hits"`
	// PermChanges are chmod/chown-family calls on watched folders (newer
	// agents only).
	PermChanges []secFileHit `json:"perm_changes"`
	// RulesVersion: see secPrivescData.
	RulesVersion *int `json:"rules_version,omitempty"`
	// LocalPkgs: dpkg installed, in this read, a package version no apt
	// source offers (or the agent could not tell), or something other than
	// dpkg wrote to /var/lib/dpkg/info. dpkg writes are then not taken as
	// package updates. Older agents omit it; see localPkgs.
	LocalPkgs *bool `json:"local_pkgs"`
	// Truncated: the agent left hits out (more than it sends). Such a read
	// is no proof that only a package wrote a file.
	Truncated bool `json:"truncated,omitempty"`
}

// secFileHit is one watched file and the program that changed it. User is
// HashUser output. Op is "write" or "attr"; older agents leave it empty.
type secFileHit struct {
	Path  string `json:"path"`
	Exe   string `json:"exe"`
	User  string `json:"user"`
	Op    string `json:"op"`
	Count int    `json:"count"`
	// PkgOp: a dpkg maintainer script, or a program one started, made the
	// change (the agent's audit exec chain from dpkg, or /proc ancestry to
	// such a script). Older agents omit it. See pkgExplainedWrite.
	PkgOp bool `json:"pkg_op"`
}

type secTmpExecData struct {
	Execs []struct {
		Path   string `json:"path"`
		SHA256 string `json:"sha256"`
		User   string `json:"user"`
	} `json:"execs"`
}

type secListener struct {
	Proto string `json:"proto"`
	Addr  string `json:"addr"`
	Port  int    `json:"port"`
	Proc  string `json:"proc"`
	Pkg   string `json:"pkg"`
	// LibPkgs are the packages owning shared objects the process maps
	// (Linux agents from PR B on); absent from older agents.
	LibPkgs []string `json:"lib_pkgs,omitempty"`
}

type secConfig struct {
	Path         string     `json:"path"`
	SHA256       string     `json:"sha256"`
	Mode         string     `json:"mode"`
	Owner        string     `json:"owner"`
	Pkg          string     `json:"pkg"`
	PkgChangedAt *time.Time `json:"pkg_changed_at"`
	// Diff is the redacted change since the agent's last accepted copy, sent
	// only when change capture is on. Older agents never send it.
	Diff *security.ConfigDiff `json:"diff"`
	// Mtime is the file's modified time (RFC 3339), shown but never part of
	// the baseline key. Older agents leave it empty.
	Mtime string `json:"mtime"`
	// PkgVerified: the content is what Pkg shipped, and Pkg came from a
	// trusted source (an apt source offers that version, or an imported
	// key signed the rpm). Only PAM and sshd_config; older agents omit it.
	PkgVerified bool `json:"pkg_verified"`
	// PkgDB is the package database that verified it: "dpkg" or "rpm"
	// ("" from older agents). See rpmVerified.
	PkgDB string `json:"pkg_db"`
}

// rpmVerified reports whether rpm verified a config's content: the file
// matches the digest in a package signed by an imported key. rpm hosts
// leave no package-script trail in the audit log (rpm runs scriptlets
// through a shell the log cannot tell apart), so for them that check is
// the proof even with file_access on.
func (c secConfig) rpmVerified() bool { return c.PkgVerified && c.PkgDB == "rpm" }

type secProcessData struct {
	Total   int         `json:"total"`
	Zombies int         `json:"zombies"`
	HighFD  []secHighFD `json:"high_fd"`
	// Sent by newer agents; an older agent's report leaves them zero.
	Stuck       int              `json:"stuck"`
	LongRunning int              `json:"long_running"`
	HighMem     []secHighMemProc `json:"high_mem"`
	// Threads is the host's thread total and HighThreads the processes over
	// 1000 threads; shown, not scored. nil from older agents.
	Threads     *int             `json:"threads,omitempty"`
	HighThreads []secHighThreads `json:"high_threads"`
	// List is the process explorer's list (host_security_proclist.go); nil
	// from older agents.
	List          []secProcEntry `json:"list"`
	ListTruncated bool           `json:"list_truncated"`
}

// secHighThreads is a process with more than 1000 threads.
type secHighThreads struct {
	Comm    string `json:"comm"`
	Exe     string `json:"exe"`
	Threads int    `json:"threads"`
}

// secHighFD is a process with many open files. Exe is /proc/<pid>/exe with
// home folders aliased, and the kernel's " (deleted)" suffix kept; older
// agents and FreeBSD leave it empty.
type secHighFD struct {
	Name    string `json:"name"`
	FDs     int    `json:"fds"`
	Exe     string `json:"exe"`
	Threads *int   `json:"threads,omitempty"`
}

// secHighMemProc is a process using 1 GiB or more of RAM. Exe has home
// folder names replaced by the agent; User is HashUser output.
type secHighMemProc struct {
	Comm    string `json:"comm"`
	Exe     string `json:"exe"`
	RSSMB   int    `json:"rss_mb"`
	User    string `json:"user"`
	Threads *int   `json:"threads,omitempty"`
}

// secConnectionsData is the connections check: established TCP connections
// grouped by program and remote address. It carries no user names.
type secConnectionsData struct {
	Total     int       `json:"total"`
	Truncated bool      `json:"truncated"`
	Peers     []secPeer `json:"peers"`
}

type secPeer struct {
	Proto string `json:"proto"` // tcp or tcp6
	RAddr string `json:"raddr"`
	RPort int    `json:"rport"`
	LPort int    `json:"lport"`
	Comm  string `json:"comm"`
	Exe   string `json:"exe"`
	Pkg   string `json:"pkg,omitempty"` // package owning exe, "" if unknown or an older agent
	Count int    `json:"count"`
}

// secProcessTreeData is the process_tree check: which program started which.
// It never carries command lines.
type secProcessTreeData struct {
	Scanned   int               `json:"scanned"`
	Shells    int               `json:"shells"`
	Truncated bool              `json:"truncated"`
	Matches   []secProcessMatch `json:"matches"`
}

type secProcessMatch struct {
	Pattern  string   `json:"pattern"`
	Severity string   `json:"severity"`
	Comm     string   `json:"comm"`
	Exe      string   `json:"exe"`
	Chain    []string `json:"chain"`      // child first
	ChainExe []string `json:"chain_exes"` // same order as Chain
	User     string   `json:"user"`       // HashUser output
	PID      int64    `json:"pid"`
	AgeS     int64    `json:"age_s"`
	Count    int      `json:"count"`
	SHA256   string   `json:"sha256"`
}

// SecurityIngestResult is returned to the agent.
type SecurityIngestResult struct {
	Accepted         bool              `json:"accepted"`
	AcceptedHashes   map[string]string `json:"accepted_hashes"`
	SnapshotRequired bool              `json:"snapshot_required"`
	NextIntervalS    int               `json:"next_interval_s"`
	ExpectedSaltID   string            `json:"expected_salt_id"`
	RiskScore        int               `json:"risk_score"`
	Posture          string            `json:"posture"`
	// RecordActivity is true for the first report in a clock hour, so Agent
	// Activity gets one row per host per hour instead of one per report.
	RecordActivity bool `json:"-"`
	// diffs are the checked config changes Ingest stores after the events.
	diffs []db.InsertHostSecurityConfigDiffParams
}

// SecuritySettings is a host's watchdog configuration.
type SecuritySettings struct {
	Enabled    bool            `json:"enabled"`
	Collectors map[string]bool `json:"collectors"`
	// IntervalS is the host's own check interval (nil: the global one) and
	// EffectiveIntervalS the one in use. UpdateSettings ignores both; see
	// SetHostInterval.
	IntervalS          *int `json:"interval_s"`
	EffectiveIntervalS int  `json:"effective_interval_s"`
}

// SecurityAgentConfig is what the agent needs to run its collectors.
type SecurityAgentConfig struct {
	Collectors []string `json:"collectors"`
	Salt       string   `json:"salt"` // base64
	SaltID     string   `json:"salt_id"`
	IntervalS  int      `json:"interval_s"`
	// ConfigDiffs lets the agent read watched files and send redacted
	// changes. Older agents ignore it.
	ConfigDiffs bool `json:"config_diffs"`
	// ExtraPaths are admin-chosen files the configs check also watches: the
	// global list and this host's, merged. Older agents ignore it.
	ExtraPaths []string `json:"extra_paths"`
}

// SecurityStore persists host security watchdog data.
type SecurityStore struct {
	db database.DBProvider
	// FDThreshold is the open-file count above which a process scores HIGH_FD.
	FDThreshold int
}

// NewSecurityStore creates a SecurityStore.
func NewSecurityStore(db database.DBProvider) *SecurityStore {
	return &SecurityStore{db: db, FDThreshold: security.DefaultFDThreshold}
}

func parseCollectors(raw []byte) map[string]bool {
	out := map[string]bool{}
	_ = json.Unmarshal(raw, &out)
	for k, v := range out {
		if !v || !slices.Contains(SecurityCollectors, k) {
			delete(out, k)
		}
	}
	return out
}

// GetSettings returns a host's watchdog settings.
func (s *SecurityStore) GetSettings(ctx context.Context, hostID string) (*SecuritySettings, error) {
	row, err := s.db.DB(ctx).Queries.GetHostSecuritySettings(ctx, hostID)
	if err != nil {
		return nil, err
	}
	out := &SecuritySettings{Enabled: row.SecurityEnabled, Collectors: parseCollectors(row.SecurityCollectors),
		EffectiveIntervalS: int(row.EffectiveIntervalS)}
	if row.SecurityIntervalS != nil {
		v := int(*row.SecurityIntervalS)
		out.IntervalS = &v
	}
	return out, nil
}

// UpdateSettings saves a host's watchdog settings and makes sure an enabled
// host has a salt for the agent.
func (s *SecurityStore) UpdateSettings(ctx context.Context, hostID string, in SecuritySettings) error {
	enabled := map[string]bool{}
	for name, on := range in.Collectors {
		if !slices.Contains(SecurityCollectors, name) {
			return invalidf("unknown collector %q", name)
		}
		if on {
			enabled[name] = true
		}
	}
	if in.Enabled && len(enabled) == 0 {
		return invalidf("enable at least one check")
	}
	raw, err := json.Marshal(enabled)
	if err != nil {
		return err
	}
	d := s.db.DB(ctx)
	if err := d.Queries.UpdateHostSecuritySettings(ctx, db.UpdateHostSecuritySettingsParams{
		ID: hostID, SecurityEnabled: in.Enabled, SecurityCollectors: raw,
	}); err != nil {
		return err
	}
	if in.Enabled {
		_, err = ensureSalt(ctx, d.Queries, hostID)
	}
	return err
}

// AgentConfig returns the collector config for an enabled host, or nil when
// monitoring is off.
func (s *SecurityStore) AgentConfig(ctx context.Context, hostID string) (*SecurityAgentConfig, error) {
	d := s.db.DB(ctx)
	row, err := d.Queries.GetHostSecuritySettings(ctx, hostID)
	if err != nil {
		return nil, err
	}
	if !row.SecurityEnabled {
		return nil, nil
	}
	salt, err := ensureSalt(ctx, d.Queries, hostID)
	if err != nil {
		return nil, err
	}
	names := slices.Sorted(maps.Keys(parseCollectors(row.SecurityCollectors)))
	diffsOn, err := d.Queries.GetSecurityConfigDiffsEnabled(ctx)
	if err != nil {
		return nil, err
	}
	extra, err := agentExtraPaths(ctx, d.Queries, hostID)
	if err != nil {
		return nil, err
	}
	return &SecurityAgentConfig{
		ExtraPaths:  extra,
		Collectors:  names,
		Salt:        base64.StdEncoding.EncodeToString(salt.Salt),
		SaltID:      salt.SaltID,
		IntervalS:   int(row.EffectiveIntervalS),
		ConfigDiffs: diffsOn,
	}, nil
}

func ensureSalt(ctx context.Context, q *db.Queries, hostID string) (db.HostSecuritySalt, error) {
	salt, err := q.GetHostSecuritySalt(ctx, hostID)
	if err == nil {
		return salt, nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return salt, err
	}
	buf := make([]byte, 36)
	if _, err := rand.Read(buf); err != nil {
		return salt, err
	}
	return q.InsertHostSecuritySaltIfMissing(ctx, db.InsertHostSecuritySaltIfMissingParams{
		HostID: hostID, SaltID: "s_" + hex.EncodeToString(buf[32:]), Salt: buf[:32],
	})
}

// validateSecurityReport checks the envelope. Collector bodies are checked as
// they are decoded.
func validateSecurityReport(r *SecurityReport, now time.Time) error {
	if r.Schema != SecuritySchemaVersion {
		return invalidf("unsupported schema %d (server speaks %d)", r.Schema, SecuritySchemaVersion)
	}
	if r.CollectedAt.IsZero() {
		return invalidf("collected_at is required")
	}
	if r.CollectedAt.After(now.Add(maxClockSkew)) {
		return invalidf("collected_at is in the future; check the host clock")
	}
	if len(r.Collectors) == 0 {
		return invalidf("no collectors in report")
	}
	for name, c := range r.Collectors {
		if !slices.Contains(SecurityCollectors, name) {
			return invalidf("unknown collector %q", name)
		}
		switch c.Status {
		case security.CollectorOK, security.CollectorError, security.CollectorUnavailable, security.CollectorUnsupported:
		default:
			return invalidf("collector %s: unknown status %q", name, c.Status)
		}
		if len(c.Hash) > 128 || len(c.Reason) > 1024 || strings.ContainsRune(c.Reason, 0) || !utf8.ValidString(c.Reason) {
			return invalidf("collector %s: hash or reason too long or not valid text", name)
		}
	}
	return nil
}

func checkStr(field, v string) error {
	if len(v) > maxSecurityString || strings.ContainsRune(v, 0) {
		return invalidf("%s is too long or contains NUL", field)
	}
	return nil
}

// checkPath accepts absolute paths: "/etc/hosts", or a Windows drive path
// with forward slashes ("C:/Windows/System32/drivers/etc/hosts").
func checkPath(field, v string) error {
	if !strings.HasPrefix(v, "/") && !isDrivePath(v) {
		return invalidf("%s must be an absolute path", field)
	}
	return checkStr(field, v)
}

func isDrivePath(v string) bool {
	return len(v) >= 3 && v[1] == ':' && v[2] == '/' && (v[0]|0x20) >= 'a' && (v[0]|0x20) <= 'z'
}

func checkSHA(field, v string) error {
	if len(v) != 64 {
		return invalidf("%s must be a sha256 hex digest", field)
	}
	if _, err := hex.DecodeString(v); err != nil {
		return invalidf("%s must be a sha256 hex digest", field)
	}
	return nil
}

func normIP(v string) (string, error) {
	a, err := netip.ParseAddr(v)
	if err != nil {
		return "", invalidf("invalid source ip %q", v)
	}
	return a.Unmap().String(), nil
}

// Suspicious-process patterns the agent may report. shell_surge is decided
// here from the learned shell count, never sent by the agent.
const (
	processWebShell       = "web_shell"
	processDBShell        = "db_shell"
	processCronDownloader = "cron_downloader"
	processMinerName      = "miner_name"
	processRunningFromTmp = "running_from_tmp"
	processDeletedExe     = "deleted_exe"
	processShellSurge     = "shell_surge"
)

var agentProcessPatterns = map[string]bool{
	processWebShell: true, processDBShell: true, processCronDownloader: true,
	processMinerName: true, processRunningFromTmp: true, processDeletedExe: true,
}

const (
	maxProcessMatches = 500
	maxProcessChain   = 8
	maxProcessSigLen  = 4 // chain entries in a parent-child key
	// maxProcessKey bounds a baseline key so the event condition_key stays
	// well under the btree row limit of the unique open-event index.
	maxProcessKey = 512
)

// Parents that make a shell or downloader suspicious, after processName.
// Unix and Windows names are merged; a Windows process never has a Unix
// parent name, so one set serves both.
var (
	processWebParents = map[string]bool{
		"nginx": true, "apache2": true, "httpd": true, "lighttpd": true, "caddy": true,
		"php-fpm": true, "php-cgi": true, "uwsgi": true, "gunicorn": true, "hhvm": true,
		"traefik": true, "w3wp": true,
	}
	processDBParents = map[string]bool{
		"mysqld": true, "mariadbd": true, "postgres": true, "postmaster": true, "mongod": true,
		"redis-server": true, "memcached": true, "clickhouse-server": true, "sqlservr": true,
	}
	processCronParents = map[string]bool{
		"cron": true, "crond": true, "anacron": true, "atd": true, "fcron": true,
	}
)

// validateProcessTree checks a process_tree report. A match the server cannot
// key or show safely rejects the report, like every other check.
func validateProcessTree(p *secProcessTreeData) error {
	if len(p.Matches) > maxProcessMatches {
		return invalidf("process_tree reported %d matches; the limit is %d", len(p.Matches), maxProcessMatches)
	}
	if p.Scanned < 0 || p.Shells < 0 {
		return invalidf("process_tree counts must not be negative")
	}
	for i := range p.Matches {
		m := &p.Matches[i]
		if !agentProcessPatterns[m.Pattern] {
			return invalidf("process_tree pattern %q is not known", m.Pattern)
		}
		if m.Severity != security.ProcCritical && m.Severity != security.ProcWarning {
			return invalidf("process_tree severity must be critical or warning")
		}
		if len(m.Chain) == 0 || len(m.Chain) > maxProcessChain {
			return invalidf("process_tree chain must have 1 to %d entries", maxProcessChain)
		}
		if len(m.ChainExe) > len(m.Chain) {
			return invalidf("process_tree chain_exes is longer than chain")
		}
		if m.PID < 0 || m.AgeS < 0 || m.Count < 0 {
			return invalidf("process_tree counts must not be negative")
		}
		if err := checkStr("process_tree.comm", m.Comm); err != nil {
			return err
		}
		for _, c := range m.Chain {
			if c == "" {
				return invalidf("process_tree chain entries must not be empty")
			}
			if err := checkStr("process_tree.chain", c); err != nil {
				return err
			}
		}
		for _, e := range m.ChainExe {
			if e == "" {
				continue
			}
			if err := checkPath("process_tree.chain_exes", e); err != nil {
				return err
			}
		}
		if m.Exe != "" {
			if err := checkPath("process_tree.exe", m.Exe); err != nil {
				return err
			}
		}
		if m.SHA256 != "" {
			if err := checkSHA("process_tree.sha256", m.SHA256); err != nil {
				return err
			}
		}
		if m.User != "" && !isHashedUser(m.User) {
			return invalidf("process_tree.user must be a hashed user name")
		}
	}
	return nil
}

// isHashedUser matches the agent's HashUser output: "user_" + 8 hex.
// keyRefreshEvery bounds how often an unchanged check rewrites its keys
// last_seen.
const keyRefreshEvery = 24 * time.Hour

// refreshCollectorKeys marks every baseline key of the kinds a check
// feeds as seen now.
func refreshCollectorKeys(ctx context.Context, q *db.Queries, hostID, collector string, now time.Time) error {
	for _, kind := range slices.Sorted(maps.Keys(securityKeyCollector)) {
		if securityKeyCollector[kind] != collector {
			continue
		}
		if _, err := q.RefreshHostSecurityBaselineKeysByKind(ctx, db.RefreshHostSecurityBaselineKeysByKindParams{
			HostID: hostID, Kind: kind, LastSeen: pgtime.From(now.Add(-keyRefreshEvery))}); err != nil {
			return err
		}
	}
	return nil
}

// sshSetComplete says whether an ssh_keys report holds every key file in
// full: not truncated and with no file that could not be read. Only such a
// set can replace the keys learned under the old salt.
func sshSetComplete(data json.RawMessage) bool {
	if len(data) == 0 || string(data) == "null" {
		return false
	}
	var d secSSHKeysData
	if err := json.Unmarshal(data, &d); err != nil || d.Truncated {
		return false
	}
	return !slices.ContainsFunc(d.Files, func(f secSSHKeyFile) bool { return f.Unreadable || f.Truncated })
}

// sshRelearnMetric marks a salt rotation whose SSH key relearn still waits
// for a report with the full key set (n 1 = waiting, 0 = done).
const sshRelearnMetric = "ssh_relearn_pending"

func setSSHRelearnPending(ctx context.Context, q *db.Queries, hostID string, on bool) error {
	n := int32(0)
	if on {
		n = 1
	}
	return q.UpsertHostSecurityBaseline(ctx, db.UpsertHostSecurityBaselineParams{HostID: hostID, Metric: sshRelearnMetric, N: n})
}

func isHashedUser(v string) bool {
	if len(v) != 13 || !strings.HasPrefix(v, "user_") {
		return false
	}
	for _, c := range v[5:] {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// processName folds a process name to what the parent tables list:
// lowercase, no ".exe", no version or ":" suffix ("php-fpm8.2" -> "php-fpm",
// "postgres:" -> "postgres", "python3" -> "python").
func processName(v string) string {
	v = strings.TrimSuffix(strings.ToLower(v), ".exe")
	v = strings.TrimRight(v, "0123456789.:")
	return strings.TrimRight(v, "-_")
}

// processKey is the baseline key of a match. The server builds it from the
// chain or path so an agent cannot pick keys: "web_shell:sh>php-fpm>nginx"
// (child first, up to the suspicious parent) or "miner_name:/tmp/xmrig".
func processKey(m secProcessMatch) string {
	var sig string
	switch m.Pattern {
	case processWebShell, processDBShell, processCronDownloader:
		parents := processWebParents
		switch m.Pattern {
		case processDBShell:
			parents = processDBParents
		case processCronDownloader:
			parents = processCronParents
		}
		names := make([]string, len(m.Chain))
		for i, c := range m.Chain {
			names[i] = processName(c)
		}
		end := min(len(names), maxProcessSigLen)
		for i := 1; i < len(names); i++ {
			if parents[names[i]] {
				end = min(i+1, maxProcessSigLen)
				break
			}
		}
		sig = strings.Join(names[:end], ">")
	default:
		sig = m.Exe
		if sig == "" {
			sig = m.Comm
		}
	}
	return boundProcessKey(m.Pattern + ":" + sig)
}

// boundProcessKey keeps a key under maxProcessKey bytes, ending a long one
// with a digest of the whole key so two long keys stay distinct.
func boundProcessKey(k string) string {
	if len(k) <= maxProcessKey {
		return k
	}
	sum := sha256.Sum256([]byte(k))
	cut := maxProcessKey - 17
	for cut > 0 && !utf8.RuneStart(k[cut]) {
		cut--
	}
	return k[:cut] + "#" + hex.EncodeToString(sum[:8])
}

// processEvidence is what the event, alert and UI show. No command lines.
func processEvidence(m secProcessMatch, key string) map[string]any {
	ev := map[string]any{
		"pattern": m.Pattern, "key": key, "comm": m.Comm, "chain": m.Chain,
		"pid": m.PID, "count": max(m.Count, 1),
	}
	if m.Exe != "" {
		ev["exe"] = m.Exe
	}
	if m.User != "" {
		ev["user"] = m.User
	}
	if m.SHA256 != "" {
		ev["sha256"] = m.SHA256
	}
	return ev
}

// maxAuditRulesVersion bounds the audit rules version an agent may report.
const maxAuditRulesVersion = 1000

// auditRulesSeen collects the audit rules version the privesc and
// file_access checks report. reported is set once either check sent data.
type auditRulesSeen struct {
	reported bool
	version  *int
}

func (a *auditRulesSeen) see(v *int) error {
	if v != nil && (*v < 0 || *v > maxAuditRulesVersion) {
		return invalidf("audit rules_version out of range")
	}
	a.reported = true
	if v != nil && *v > 0 && (a.version == nil || *v > *a.version) {
		a.version = v
	}
	return nil
}

// validateProcesses checks the processes check fields added for stuck and
// large processes.
func validateProcesses(p *secProcessData) error {
	if p.Stuck < 0 || p.LongRunning < 0 {
		return invalidf("collector processes: counts must not be negative")
	}
	if len(p.HighMem) > maxSecurityHighMem {
		return invalidf("collector processes: too many high_mem entries")
	}
	for _, h := range p.HighMem {
		if h.RSSMB < 0 {
			return invalidf("collector processes: high_mem rss_mb must not be negative")
		}
		if err := checkStr("high_mem comm", h.Comm); err != nil {
			return err
		}
		if h.Exe != "" {
			if err := checkPath("high_mem exe", h.Exe); err != nil {
				return err
			}
		}
		if h.User != "" && !isHashedUser(h.User) {
			return invalidf("high_mem user must be a hashed user name")
		}
		if h.Threads != nil && *h.Threads < 0 {
			return invalidf("collector processes: threads must not be negative")
		}
	}
	for _, h := range p.HighFD {
		if h.Threads != nil && *h.Threads < 0 {
			return invalidf("collector processes: threads must not be negative")
		}
	}
	if p.Threads != nil && *p.Threads < 0 {
		return invalidf("collector processes: threads must not be negative")
	}
	if len(p.HighThreads) > maxSecurityHighThreads {
		return invalidf("collector processes: too many high_threads entries")
	}
	for _, h := range p.HighThreads {
		if h.Threads < 0 {
			return invalidf("collector processes: threads must not be negative")
		}
		if err := checkStr("high_threads comm", h.Comm); err != nil {
			return err
		}
		if h.Exe != "" {
			if err := checkPath("high_threads exe", h.Exe); err != nil {
				return err
			}
		}
	}
	return nil
}

// highMemLabel is how a large process shows in the HIGH_MEMORY factor.
func highMemLabel(h secHighMemProc) string {
	name := h.Comm
	if h.Exe != "" {
		name = h.Exe
	}
	if name == "" {
		name = "?"
	}
	return fmt.Sprintf("%s %d MB", name, h.RSSMB)
}

// worldWritable reports whether a config file's octal mode ("0646") lets
// anyone on the host change it. A mode the server cannot read, such as the
// empty one a Windows agent sends, is not world-writable.
func worldWritable(mode string) bool {
	m, err := strconv.ParseUint(mode, 8, 32)
	return err == nil && m&0o002 != 0
}

// validateConnections checks a connections report and normalizes each
// remote address.
func validateConnections(c *secConnectionsData) error {
	if len(c.Peers) > maxSecurityPeers {
		return invalidf("connections reported %d peers; the limit is %d", len(c.Peers), maxSecurityPeers)
	}
	if c.Total < 0 {
		return invalidf("connections total must not be negative")
	}
	for i := range c.Peers {
		p := &c.Peers[i]
		if p.Proto != "tcp" && p.Proto != "tcp6" {
			return invalidf("connection proto must be tcp or tcp6")
		}
		if p.RPort < 1 || p.RPort > 65535 || p.LPort < 0 || p.LPort > 65535 {
			return invalidf("connection port out of range")
		}
		if p.Count < 0 {
			return invalidf("connection counts must not be negative")
		}
		ip, err := normIP(p.RAddr)
		if err != nil {
			return invalidf("invalid connection address %q", p.RAddr)
		}
		p.RAddr = ip
		if err := checkStr("connection comm", p.Comm); err != nil {
			return err
		}
		if p.Exe != "" {
			if err := checkPath("connection exe", p.Exe); err != nil {
				return err
			}
		}
		if len(p.Pkg) > maxPeerPkg {
			return invalidf("connection pkg is too long")
		}
		if err := checkStr("connection pkg", p.Pkg); err != nil {
			return err
		}
	}
	return nil
}

// maxPeerPkg caps a connection's package name.
const maxPeerPkg = 128

// outboundDynamicPort is the start of the IANA dynamic port range. Remote
// ports at or above it are grouped into one baseline key per program, so a
// program that talks to random high ports is learned once.
const outboundDynamicPort = 49152

// outboundKey is the baseline key of an outbound connection: the program and
// the remote port ("curl:443", "java:49152+"). The remote address is left
// out: services move between addresses all the time.
func outboundKey(comm string, rport int) string {
	name := strings.TrimSuffix(strings.ToLower(comm), ".exe")
	if name == "" {
		name = "?"
	}
	port := strconv.Itoa(rport)
	if rport >= outboundDynamicPort {
		port = strconv.Itoa(outboundDynamicPort) + "+"
	}
	return boundProcessKey(name + ":" + port)
}

// inboundPeer reports whether a connection was made to this host rather than
// from it: its local port is one the host listens on, or it came from a
// dynamic port to a well-known one.
func inboundPeer(p secPeer, listening map[int]bool) bool {
	return listening[p.LPort] || (p.LPort > 0 && p.LPort < 1024 && p.RPort >= 32768)
}

func peerEvidence(p secPeer) map[string]any {
	ev := map[string]any{
		"ip": p.RAddr, "port": p.RPort, "proto": p.Proto, "comm": p.Comm, "count": max(p.Count, 1),
	}
	if p.Exe != "" {
		ev["exe"] = p.Exe
	}
	if p.Pkg != "" {
		ev["pkg"] = p.Pkg
	}
	if p.LPort > 0 {
		ev["lport"] = p.LPort
	}
	return ev
}

func peerName(p secPeer) string {
	if p.Comm != "" {
		return p.Comm
	}
	return "?"
}

// checkConnections finds outbound connections to addresses that failed
// logins on a watched host (attacker_contact) and programs connecting to a
// remote port they have not used before (new_outbound). While learning, new
// pairs join the baseline instead. With redacted peer storage it returns the
// redactor it stored the peers with, for the report's connections view.
func checkConnections(ctx context.Context, q *db.Queries, hostID string, cd *secConnectionsData, listening map[int]bool, learning, redacted bool,
	observe func(kind, key string, explained bool) bool, in *security.Input, now time.Time) ([]secEvent, *peerRedactor, error) {
	var events []secEvent
	var outbound []secPeer
	// outIPs are the public outbound addresses, checked for attacker
	// contact. Redacted storage also checks inbound ones: an attacker's
	// address is kept in full wherever it appears.
	var outIPs, allIPs []string
	for _, p := range cd.Peers {
		a, _ := netip.ParseAddr(p.RAddr)
		// Only public addresses: a LAN machine whose user once mistyped a
		// password is on the attack list too, and this host talking to it
		// is normal.
		public := a.IsGlobalUnicast() && !a.IsPrivate()
		if public {
			allIPs = append(allIPs, p.RAddr)
		}
		if a.IsLoopback() || a.IsUnspecified() || inboundPeer(p, listening) {
			continue
		}
		outbound = append(outbound, p)
		if public {
			outIPs = append(outIPs, p.RAddr)
		}
	}
	ips := outIPs
	if redacted {
		ips = allIPs
	}
	attacker := map[string]bool{}
	if len(ips) > 0 {
		slices.Sort(ips)
		hits, err := q.ListFleetAttackerIPsAmong(ctx, db.ListFleetAttackerIPsAmongParams{
			Ips: slices.Compact(ips), Since: pgtime.From(now.Add(-attackContactWindow)), MinHosts: 1,
		})
		if err != nil {
			return nil, nil, err
		}
		for _, ip := range hits {
			attacker[ip] = true
		}
	}
	var red *peerRedactor
	stored := outbound
	if redacted {
		addrs := make([]string, 0, len(cd.Peers))
		for _, p := range cd.Peers {
			addrs = append(addrs, p.RAddr)
		}
		var err error
		if red, err = newPeerRedactor(ctx, q, addrs, attacker); err != nil {
			return nil, nil, err
		}
		stored = make([]secPeer, len(outbound))
		for i, p := range outbound {
			p.RAddr = red.addr(p.RAddr)
			stored[i] = p
		}
	}
	if err := upsertHostSecurityPeers(ctx, q, hostID, stored); err != nil {
		return nil, nil, err
	}
	// One event per address and per key; the first peer (the agent sorts
	// them) supplies the evidence.
	seenIP, seenKey, newOut := map[string]bool{}, map[string]bool{}, 0
	for _, p := range outbound {
		if attacker[p.RAddr] {
			in.AttackerContacts = append(in.AttackerContacts, net.JoinHostPort(p.RAddr, strconv.Itoa(p.RPort))+" "+peerName(p))
			if !seenIP[p.RAddr] {
				seenIP[p.RAddr] = true
				events = append(events, secEvent{"attacker_contact", "critical", "atk:" + hostID + ":" + p.RAddr, peerEvidence(p)})
			}
		}
		key := outboundKey(p.Comm, p.RPort)
		if seenKey[key] {
			continue
		}
		seenKey[key] = true
		if !observe("outbound", key, learning) {
			continue
		}
		if newOut++; newOut > maxNewOutboundEvents {
			continue
		}
		ev := peerEvidence(p)
		ev["ip"] = red.addr(p.RAddr)
		ev["key"] = key
		events = append(events, secEvent{"new_outbound", "warning", "out:" + hostID + ":" + key, ev})
	}
	return events, red, nil
}

// maxNewOutboundEvents caps the new_outbound events one report opens, so a
// host that suddenly talks to many new services does not flood the alerts.
const maxNewOutboundEvents = 20

// attackContactWindow is how far back a failed login makes an address count
// as attacking. It matches how long the addresses are kept.
const attackContactWindow = 30 * 24 * time.Hour

func decode[T any](name string, raw json.RawMessage, out *T) error {
	if err := json.Unmarshal(raw, out); err != nil {
		return invalidf("collector %s: invalid data: %v", name, err)
	}
	return nil
}

// containerBinding is one port a container publishes on the host.
type containerBinding struct {
	Proto    string
	HostPort int
	BindAddr string // normalised bind address; "" means all interfaces
}

// containerBindings parses one docker_containers.ports value
// ({"80/tcp":"0.0.0.0:8080", "53/udp":"[::]:5353", "81/tcp":"8081"}).
func containerBindings(raw []byte) []containerBinding {
	var m map[string]string
	if json.Unmarshal(raw, &m) != nil {
		return nil
	}
	var out []containerBinding
	for k, v := range m {
		_, proto, ok := strings.Cut(k, "/")
		if !ok {
			continue
		}
		i := strings.LastIndex(v, ":")
		n, err := strconv.Atoi(v[i+1:])
		if err != nil || n <= 0 {
			continue
		}
		b := containerBinding{Proto: proto, HostPort: n}
		if i > 0 {
			host := strings.TrimSuffix(strings.TrimPrefix(v[:i], "["), "]")
			if a, err := netip.ParseAddr(host); err == nil {
				b.BindAddr = a.Unmap().String()
			} else {
				b.BindAddr = host
			}
		}
		out = append(out, b)
	}
	slices.SortFunc(out, func(a, b containerBinding) int {
		return cmp.Or(cmp.Compare(a.HostPort, b.HostPort), cmp.Compare(a.Proto, b.Proto), cmp.Compare(a.BindAddr, b.BindAddr))
	})
	return out
}

// containerPorts turns docker_containers.ports ({"80/tcp":"0.0.0.0:8080"})
// into listener keys ("tcp:8080") for the host's published ports.
func containerPorts(rows [][]byte) map[string]bool {
	out := map[string]bool{}
	for _, raw := range rows {
		for _, b := range containerBindings(raw) {
			out[fmt.Sprintf("%s:%d", b.Proto, b.HostPort)] = true
		}
	}
	return out
}

type secEvent struct {
	typ, severity, key string
	evidence           map[string]any
}

// securityEventSources maps each collector to the event types it opens.
var securityEventSources = map[string][]string{
	CollectorAuth:          {"brute_force", "new_auth_source"},
	CollectorListeners:     {"new_listener", "listener_missing"},
	CollectorConfigs:       {"config_drift", "password_change", "config_world_writable", "config_perm_change"},
	CollectorPrivesc:       {"privesc_anomaly"},
	CollectorTmpExec:       {"tmp_exec"},
	CollectorFileAccess:    {"sensitive_file_change"},
	CollectorMacDenials:    {"mac_denial"},
	CollectorProcessTree:   {"suspicious_process"},
	CollectorConnections:   {"attacker_contact", "new_outbound"},
	CollectorSSHKeys:       {"ssh_key_change", "persistence_note"},
	CollectorSystemdUnits:  {"unit_change", "persistence_note", "config_perm_change"},
	CollectorKernelModules: {"new_kernel_module", "kernel_taint", "persistence_note"},
	CollectorSetuid:        {"setuid_change", "persistence_note"},
}

// securityOneShotEvents record something that happened once, such as a
// program run from /tmp. They stay open for a day after the last repeat so
// the alert is seen; every other event is a condition that closes once
// reports stop repeating it for securityQuietIntervals report intervals.
var securityOneShotEvents = map[string]bool{"tmp_exec": true, "password_change": true, "salt_rotated": true, "suspicious_process": true,
	"persistence_note": true, "config_perm_change": true, "sensitive_file_change": true, "mac_denial": true}

const (
	securityQuietIntervals = 3
	securityOneShotQuiet   = 24 * time.Hour
	securityThresholdMax   = 1_000_000
)

// resolveQuietEvents closes open events that reports no longer repeat. Only a
// report proves a check still runs, so a host that goes silent keeps its
// events open (the stale alert covers it). A collector's events close only
// when this report showed its full state; events of a collector the user
// turned off close at once.
func resolveQuietEvents(ctx context.Context, q *db.Queries, hostID string, enabled, observed map[string]bool, interval time.Duration) error {
	resolve := func(types []string, quiet time.Duration) error {
		if len(types) == 0 {
			return nil
		}
		_, err := q.ResolveQuietHostSecurityEvents(ctx, db.ResolveQuietHostSecurityEventsParams{
			HostID: hostID, Types: types, QuietS: quiet.Seconds(),
		})
		return err
	}
	if err := resolve([]string{"salt_rotated"}, securityOneShotQuiet); err != nil {
		return err
	}
	for _, name := range SecurityCollectors {
		types := securityEventSources[name]
		switch {
		case len(types) == 0:
		case !enabled[name]:
			if err := resolve(types, 0); err != nil {
				return err
			}
		case observed[name]:
			var conditions, oneShot []string
			for _, t := range types {
				if securityOneShotEvents[t] {
					oneShot = append(oneShot, t)
				} else {
					conditions = append(conditions, t)
				}
			}
			if err := errors.Join(resolve(conditions, securityQuietIntervals*interval), resolve(oneShot, securityOneShotQuiet)); err != nil {
				return err
			}
		}
	}
	return nil
}

// thresholds returns the brute-force limit and the open-file floor an admin set in the
// alert settings, or the defaults.
func (s *SecurityStore) thresholds(ctx context.Context, q *db.Queries) (bruteForceHits, fdThreshold int, err error) {
	bruteForceHits, fdThreshold = security.DefaultBruteForceHits, s.FDThreshold
	if v, ok, err := alertMetaInt(ctx, q, "security_brute_force", "threshold"); err != nil {
		return 0, 0, err
	} else if ok {
		bruteForceHits = v
	}
	if v, ok, err := alertMetaInt(ctx, q, "security_risk_high", "fd_threshold"); err != nil {
		return 0, 0, err
	} else if ok {
		fdThreshold = v
	}
	return bruteForceHits, fdThreshold, nil
}

// alertMetaInt reads a positive whole number from an alert type's metadata.
func alertMetaInt(ctx context.Context, q *db.Queries, alertType, key string) (int, bool, error) {
	row, err := q.GetAlertConfigByType(ctx, alertType)
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, false, nil
	}
	if err != nil {
		return 0, false, err
	}
	var meta map[string]any
	if len(row.Metadata) == 0 || json.Unmarshal(row.Metadata, &meta) != nil {
		return 0, false, nil
	}
	f, ok := meta[key].(float64)
	if !ok || f < 1 || f > securityThresholdMax || f != math.Trunc(f) {
		return 0, false, nil
	}
	return int(f), true, nil
}

// Ingest validates, scores and stores one report in a single transaction.
func (s *SecurityStore) Ingest(ctx context.Context, hostID string, rep *SecurityReport) (*SecurityIngestResult, error) {
	now := time.Now().UTC()
	if err := validateSecurityReport(rep, now); err != nil {
		return nil, err
	}
	d := s.db.DB(ctx)
	tx, err := d.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback(context.WithoutCancel(ctx)) }()
	q := d.Queries.WithTx(tx)

	res, err := s.ingest(ctx, q, hostID, rep, now)
	if err != nil {
		return nil, err
	}
	insertConfigDiffs(ctx, tx, q, res.diffs)
	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}
	return res, nil
}

func (s *SecurityStore) ingest(ctx context.Context, q *db.Queries, hostID string, rep *SecurityReport, now time.Time) (*SecurityIngestResult, error) {
	if _, err := q.LockHostForSecurityIngest(ctx, hostID); err != nil {
		return nil, err
	}
	settings, err := q.GetHostSecuritySettings(ctx, hostID)
	if err != nil {
		return nil, err
	}
	if !settings.SecurityEnabled {
		return nil, ErrSecurityDisabled
	}
	enabled := parseCollectors(settings.SecurityCollectors)
	salt, err := ensureSalt(ctx, q, hostID)
	if err != nil {
		return nil, err
	}
	state, err := q.GetHostSecurityState(ctx, hostID)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return nil, err
	}
	baseRows, err := q.ListHostSecurityBaselines(ctx, hostID)
	if err != nil {
		return nil, err
	}
	stats := map[string]security.Stats{}
	seenAt := map[string]time.Time{} // metric -> last update, before this report
	for _, b := range baseRows {
		stats[b.Metric] = security.Stats{N: int(b.N), Mean: b.Mean, M2: b.M2, EWMAMean: b.EwmaMean, EWMAVar: b.EwmaVar}
		seenAt[b.Metric] = b.UpdatedAt.Time
	}
	keyRows, err := q.ListHostSecurityBaselineKeys(ctx, hostID)
	if err != nil {
		return nil, err
	}
	known := map[string]map[string]bool{}
	keySource := map[string]map[string]string{}         // kind -> key -> source
	lastSeenByPath := map[string]map[string]time.Time{} // kind -> path -> newest last_seen
	for _, k := range keyRows {
		if known[k.Kind] == nil {
			known[k.Kind] = map[string]bool{}
			keySource[k.Kind] = map[string]string{}
			lastSeenByPath[k.Kind] = map[string]time.Time{}
		}
		known[k.Kind][k.Key] = true
		keySource[k.Kind][k.Key] = k.Source
		path, _ := splitPathKey(k.Key)
		if t := k.LastSeen.Time; t.After(lastSeenByPath[k.Kind][path]) {
			lastSeenByPath[k.Kind][path] = t
		}
	}
	accepted := map[string]string{}
	_ = json.Unmarshal(state.AcceptedHashes, &accepted)
	misses := parseListenerMisses(state.ListenerMisses)
	newMisses := misses // changed only by a full listeners report
	var prevAttrs map[string]db.ListHostSecurityFileAttrsRow
	loadAttrs := func() (map[string]db.ListHostSecurityFileAttrsRow, error) {
		if prevAttrs == nil {
			rows, err := q.ListHostSecurityFileAttrs(ctx, hostID)
			if err != nil {
				return nil, err
			}
			prevAttrs = map[string]db.ListHostSecurityFileAttrsRow{}
			for _, r := range rows {
				prevAttrs[r.Kind+"\x00"+r.Path] = r
			}
		}
		return prevAttrs, nil
	}
	listenerFailures := -1 // set when this report changes the count
	portRows, err := q.ListHostContainerPorts(ctx, hostID)
	if err != nil {
		return nil, err
	}
	vulnNames, err := q.ListHostSecurityUpdatePackageNames(ctx, hostID)
	if err != nil {
		return nil, err
	}

	bruteForceHits, fdThreshold, err := s.thresholds(ctx, q)
	if err != nil {
		return nil, err
	}
	// Read inside the transaction: a tuning change applies from the next
	// report on, never halfway through one.
	tuningRow, err := loadSecurityTuning(ctx, q)
	if err != nil {
		return nil, err
	}
	tuning := tuningRow.Scoring()

	n := int(state.SampleCount)
	autoLearn := security.AutoLearnKeys(n)
	// The host's own interval, else the global one: it sets staleness and the
	// quiet windows, and goes back to the agent as next_interval_s.
	intervalS := int(settings.EffectiveIntervalS)
	interval := time.Duration(intervalS) * time.Second
	in := security.Input{
		SampleCount:   n,
		Tuning:        tuning,
		Collectors:    map[string]string{},
		Audit:         map[string]security.Metric{},
		SensitiveExes: map[string][]string{},
		TmpExecPaths:  map[string][]string{},
		Context: security.Context{
			ContainerPorts:  containerPorts(portRows),
			BruteForceHits:  bruteForceHits,
			UpdatedPackages: map[string]bool{},
			VulnerablePkgs:  map[string]bool{},
		},
	}
	for _, p := range vulnNames {
		in.Context.VulnerablePkgs[p] = true
	}
	res := &SecurityIngestResult{Accepted: true, NextIntervalS: intervalS, ExpectedSaltID: salt.SaltID}
	metrics := map[string]float64{}
	var events []secEvent
	var diffs []secConfigDiff      // config changes whose events this report writes
	var touch, refresh [][2]string // (kind, key)
	observed := map[string]bool{}  // collectors whose full state this report shows
	listening := map[int]bool{}    // TCP ports this host listens on, from this report
	var conns *secConnectionsData  // connections check data, handled after the loop

	// observe sorts one set member: known keys are refreshed, new ones are
	// learned while calibrating (or when explained), otherwise reported.
	observe := func(kind, key string, explained bool) (isNew bool) {
		switch {
		case known[kind][key]:
			refresh = append(refresh, [2]string{kind, key})
			return false
		case autoLearn || explained:
			touch = append(touch, [2]string{kind, key})
			return false
		default:
			return true
		}
	}

	// Salt: only a report hashed with the current salt is trusted for user
	// keys. When the first such report arrives after a rotation, drop keys
	// that were hashed with the old salt.
	saltMatches := rep.SaltID == salt.SaltID
	expectedSalt := state.ExpectedSaltID
	var relearnSSH map[string]bool // fingerprints known before a salt rotation
	if saltMatches {
		rotated := expectedSalt != nil && *expectedSalt != salt.SaltID
		if rotated {
			if err := q.DeleteHostSecurityBaselineKeysByKind(ctx, db.DeleteHostSecurityBaselineKeysByKindParams{HostID: hostID, Kind: "user"}); err != nil {
				return nil, err
			}
			events = append(events, secEvent{"salt_rotated", "info", "salt:" + hostID + ":" + salt.SaltID,
				map[string]any{"old_salt_id": *expectedSalt, "salt_id": salt.SaltID}})
		}
		// SSH keys carry hashed users and options: after a rotation they are
		// relearned by fingerprint, so only keys that are new alert. That
		// needs the full set, so until a report carries it the old keys stay
		// and the relearn waits.
		pending := stats[sshRelearnMetric].N > 0
		if rotated || pending {
			c, ok := rep.Collectors[CollectorSSHKeys]
			hasSet := enabled[CollectorSSHKeys] && ok && c.Status == security.CollectorOK && sshSetComplete(c.Data)
			switch {
			case hasSet:
				relearnSSH = map[string]bool{}
				for k := range known["ssh_key"] {
					if fp := sshKeyFP(k); fp != "" {
						relearnSSH[fp] = true
					}
				}
				if err := q.DeleteHostSecurityBaselineKeysByKind(ctx, db.DeleteHostSecurityBaselineKeysByKindParams{HostID: hostID, Kind: "ssh_key"}); err != nil {
					return nil, err
				}
				known["ssh_key"], keySource["ssh_key"] = nil, nil
				if pending {
					if err := setSSHRelearnPending(ctx, q, hostID, false); err != nil {
						return nil, err
					}
				}
			case !pending:
				if err := setSSHRelearnPending(ctx, q, hostID, true); err != nil {
					return nil, err
				}
			}
		}
		expectedSalt = &salt.SaltID
	}

	coverageOK := 0
	reasons := map[string]string{} // why a check was not ok, shown on the Security tab
	// The previous detail stays when a check reports "unchanged" (no data).
	var detail SecurityLatestDetail
	_ = unmarshalIfSet(state.LatestDetail, &detail)
	var auditRules auditRulesSeen
	// baselineOnly samples are learned like metrics but kept out of the
	// report's Metrics: "seen:<check>" counters and per-program fd counts.
	baselineOnly := map[string]float64{}
	var prune [][2]string // superseded (kind, key) to delete
	win := pkgWindow{lastSeenByPath: lastSeenByPath, seenAt: seenAt, collectedAt: rep.CollectedAt, slack: 2 * interval}
	// PAM and sshd_config are taken into the baseline after a package change
	// only when the agent shows the package wrote them; the package change
	// time alone comes from the host. With file_access on, the proof is this
	// report's audit hits showing only dpkg or a maintainer script writing
	// them (pkgConfigWrites). The content check (pkg_verified) is not enough
	// there: it trusts the dpkg and ucf records and apt sources, which root
	// can rewrite. A file_access read that failed or proves nothing does
	// not fall back to it, so stopping auditd gains nothing. With file_access
	// off, or on an agent that cannot run it, the content check is the only
	// proof, and on rpm hosts it is the proof either way (rpmVerified).
	fa, faSent := rep.Collectors[CollectorFileAccess]
	auditProof := enabled[CollectorFileAccess] && (!faSent || fa.Status != security.CollectorUnsupported)
	var pkgWrites pkgConfigWrites
	if c, ok := rep.Collectors[CollectorFileAccess]; ok && enabled[CollectorFileAccess] && c.Status == security.CollectorOK && len(c.Data) > 0 {
		var f secFileAccessData
		if json.Unmarshal(c.Data, &f) == nil {
			pkgWrites = newPkgConfigWrites(f)
		}
	}
	for name := range enabled {
		c, ok := rep.Collectors[name]
		if reason, late := securityLateCollectors[name]; !ok && late {
			in.Collectors[name] = security.CollectorUnsupported
			reasons[name] = reason
			continue
		}
		if !ok {
			in.Collectors[name] = security.CollectorError
			reasons[name] = "the agent sent no result for this check"
			continue
		}
		in.Collectors[name] = c.Status
		if c.Status != security.CollectorOK {
			if c.Reason != "" {
				reasons[name] = c.Reason
			}
			delete(accepted, name)
			if name == CollectorListeners {
				// One failed report keeps the stored listening set; a second in
				// a row drops it, so patch priority stops trusting old data.
				listenerFailures = int(state.ListenerFailures) + 1
				if listenerFailures >= 2 {
					if err := q.DeleteHostSecurityListeners(ctx, hostID); err != nil {
						return nil, err
					}
				}
			}
			continue
		}
		coverageOK++
		if name == CollectorSSHKeys && !saltMatches {
			// Users and options are hashed with a salt the server no longer
			// expects: every entry would look new. The agent resends once it
			// fetches the current salt.
			delete(accepted, name)
			continue
		}
		if len(c.Data) == 0 || string(c.Data) == "null" {
			// Unchanged since the last accepted set, or the agent must resend.
			if c.Hash == "" || accepted[name] != c.Hash {
				res.SnapshotRequired = true
			} else {
				// An accepted hash means every member was known: nothing open.
				observed[name] = true
				if seenCollectors[name] {
					baselineOnly["seen:"+name] = 1
				}
				if keyLearnCollectors[name] {
					// Every learned key is still there: keep them from aging
					// out while the set stays unchanged.
					if err := refreshCollectorKeys(ctx, q, hostID, name, now); err != nil {
						return nil, err
					}
				}
			}
			continue
		}
		observed[name] = true
		if seenCollectors[name] {
			baselineOnly["seen:"+name] = 1
		}
		clean := true // every member known or explained: the hash can be accepted
		switch name {
		case CollectorAuth:
			var a secAuthData
			if err := decode(name, c.Data, &a); err != nil {
				return nil, err
			}
			if len(a.BySource) > maxSecuritySources || a.Failures < 0 || a.Successes < 0 {
				return nil, invalidf("collector auth: too many sources or negative counts")
			}
			in.AuthFailures = a.Failures
			in.AuthStats = stats["auth_failures"]
			metrics["auth_failures"] = float64(a.Failures)
			for _, src := range a.BySource {
				ip, err := normIP(src.IP)
				if err != nil {
					return nil, err
				}
				if src.Failures < 0 || src.Successes < 0 {
					return nil, invalidf("collector auth: negative counts")
				}
				in.FailureSources = append(in.FailureSources, security.SourceFailures{IP: ip, Failures: src.Failures})
				if src.Failures >= bruteForceHits {
					events = append(events, secEvent{"brute_force", "warning", "bf:" + hostID + ":" + ip,
						map[string]any{"ip": ip, "failures": src.Failures}})
				}
				if src.Successes > 0 && observe("ip", ip, false) {
					clean = false
					in.NewAuthSources = append(in.NewAuthSources, ip)
					events = append(events, secEvent{"new_auth_source", "info", "ip:" + hostID + ":" + ip,
						map[string]any{"ip": ip, "successes": src.Successes}})
				}
			}
		case CollectorPrivesc:
			var p secPrivescData
			if err := decode(name, c.Data, &p); err != nil {
				return nil, err
			}
			if p.Count < 0 || slices.ContainsFunc([]*int{p.Sudo, p.Su, p.Pkexec, p.Doas}, func(v *int) bool { return v != nil && *v < 0 }) {
				return nil, invalidf("collector privesc: negative counts")
			}
			if err := auditRules.see(p.RulesVersion); err != nil {
				return nil, err
			}
			in.PrivescEvents = float64(p.Count)
			detail.Privesc = privescView(&p)
			in.PrivescStats = stats["privesc_count"]
			metrics["privesc_count"] = in.PrivescEvents
			// The privesc count already includes su, so its baseline is the
			// privesc_su_total one AUDIT_ANOMALY checks.
			in.Audit[security.AuditPrivescSu] = security.Metric{Value: in.PrivescEvents, Stats: in.PrivescStats}
			if p.Su != nil {
				// Only a newer agent counts su apart; an older one sends no
				// split, which must not read as "no su".
				in.SuUses = *p.Su
				in.SuStats = stats["su_count"]
				metrics["su_count"] = float64(*p.Su)
			}
		case CollectorFileAccess:
			var f secFileAccessData
			if err := decode(name, c.Data, &f); err != nil {
				return nil, err
			}
			if err := errors.Join(validateFileHits("file_access hit", f.Hits), validateFileHits("perm_change", f.PermChanges)); err != nil {
				return nil, err
			}
			if err := auditRules.see(f.RulesVersion); err != nil {
				return nil, err
			}
			total := 0
			for _, h := range f.Hits {
				if pkgExplainedWrite(h, f.localPkgs()) {
					// A package update, as in sensitiveFileEvents: counted, not scored.
					total += max(h.Count, 1)
					continue
				}
				in.SensitiveFiles = append(in.SensitiveFiles, h.Path)
				in.SensitiveExes[h.Path] = append(in.SensitiveExes[h.Path], h.Exe)
				total += max(h.Count, 1)
			}
			metrics["file_access_count"] = float64(total)
			in.Audit[security.AuditFileAccess] = security.Metric{Value: float64(total), Stats: stats["file_access_count"]}
			if f.PermChanges != nil {
				permTotal := 0
				for _, h := range f.PermChanges {
					permTotal += max(h.Count, 1)
				}
				metrics["perm_change_count"] = float64(permTotal)
			}
			events = append(events, sensitiveFileEvents(hostID, f.Hits, f.localPkgs())...)
			detail.FileAccess = fileAccessView(&f)
		case CollectorTmpExec:
			var t secTmpExecData
			if err := decode(name, c.Data, &t); err != nil {
				return nil, err
			}
			if len(t.Execs) > maxSecurityExecs {
				return nil, invalidf("collector tmp_exec: too many entries")
			}
			for _, e := range t.Execs {
				if err := checkPath("tmp_exec path", e.Path); err != nil {
					return nil, err
				}
				// The sha256 is empty when the program was deleted before the
				// agent could hash it; the path then identifies it.
				id, evidence := "path:"+e.Path, map[string]any{"path": e.Path}
				if e.SHA256 != "" {
					if err := checkSHA("tmp_exec sha256", e.SHA256); err != nil {
						return nil, err
					}
					id, evidence["sha256"] = e.SHA256, e.SHA256
				}
				in.TmpExecs = append(in.TmpExecs, id)
				in.TmpExecPaths[id] = append(in.TmpExecPaths[id], e.Path)
				events = append(events, secEvent{"tmp_exec", "critical", "tmp:" + hostID + ":" + id, evidence})
			}
			// For the audit timeline only: AUDIT_ANOMALY reads the fixed
			// security.AuditMetrics list, not this.
			metrics["tmp_exec_count"] = float64(len(t.Execs))
		case CollectorListeners:
			var ls []secListener
			if err := decode(name, c.Data, &ls); err != nil {
				return nil, err
			}
			if len(ls) > maxSecurityListeners {
				return nil, invalidf("collector listeners: too many entries")
			}
			listenerSeen := map[string]bool{} // baseline keys sorted in this report
			present := map[string]bool{}      // numbered keys listening now
			var current []listenerRow         // the full set, stored after the loop
			currentSeen := map[string]bool{}
			for _, l := range ls {
				if l.Proto != "tcp" && l.Proto != "udp" {
					return nil, invalidf("listener proto must be tcp or udp")
				}
				if l.Port < 1 || l.Port > 65535 {
					return nil, invalidf("listener port out of range")
				}
				if err := errors.Join(checkStr("listener proc", l.Proc), checkStr("listener pkg", l.Pkg), checkStr("listener addr", l.Addr)); err != nil {
					return nil, err
				}
				libs := cleanLibPkgs(l.LibPkgs)
				if row := newListenerRow(l, libs); !currentSeen[row.id()] {
					currentSeen[row.id()] = true
					current = append(current, row)
				}
				sl := security.Listener{Proto: l.Proto, Port: l.Port, Proc: l.Proc, Pkg: l.Pkg, Addr: l.Addr, LibPkgs: libs}
				present[sl.Key()] = true
				if l.Proto == "tcp" {
					listening[l.Port] = true
				}
				in.Listeners = append(in.Listeners, sl)
				if sl.Pkg != "" && in.Context.VulnerablePkgs[sl.Pkg] {
					// Keep the agent sending this set so VULN_EXPOSED stays visible
					// until the package is patched.
					clean = false
				}
				// A port Docker publishes is set in the container's config, so
				// it keeps its number and never teaches its program's key.
				container := in.Context.ContainerPorts[sl.Key()]
				key := sl.BaselineKey()
				if container {
					key = sl.Key()
				}
				if listenerSeen[key] {
					// Another random port of a program already sorted above.
					continue
				}
				listenerSeen[key] = true
				// A random-range port learned by its number before keys moved
				// to the program teaches the program key, without an alert.
				legacy := key != sl.Key() && known["listener"][sl.Key()]
				firstSeen := !known["listener"][key] && !legacy && !autoLearn
				if observe("listener", key, container || legacy) {
					clean = false
					in.NewListeners = append(in.NewListeners, sl)
					events = append(events, secEvent{"new_listener", "warning", "lst:" + hostID + ":" + key,
						map[string]any{"proto": l.Proto, "port": l.Port, "addr": l.Addr, "proc": l.Proc, "pkg": l.Pkg}})
				} else if container && firstSeen {
					// Learned now; Score shows it once as an expected Docker port.
					in.NewListeners = append(in.NewListeners, sl)
				}
			}
			metrics["listener_count"] = float64(len(ls))
			miss, err := listenerMisses(ctx, q, hostID, keySource["listener"], autoLearn, present, misses)
			if err != nil {
				return nil, err
			}
			newMisses = miss.misses
			if len(newMisses) > 0 {
				// Keep full sets coming while an expected port is away, so
				// the streak counts every report.
				clean = false
			}
			events = append(events, miss.events...)
			in.MissingListeners = append(in.MissingListeners, miss.labels...)
			for _, k := range miss.resolve {
				if _, err := q.ResolveHostSecurityEvent(ctx, db.ResolveHostSecurityEventParams{HostID: hostID, ConditionKey: k}); err != nil {
					return nil, err
				}
			}
			if err := syncHostSecurityListeners(ctx, q, hostID, current); err != nil {
				return nil, err
			}
			listenerFailures = 0
		case CollectorConfigs:
			var cs []secConfig
			if err := decode(name, c.Data, &cs); err != nil {
				return nil, err
			}
			if len(cs) > maxSecurityConfigs {
				return nil, invalidf("collector configs: too many entries")
			}
			prev, err := loadAttrs()
			if err != nil {
				return nil, err
			}
			prevConfigAttrs := map[string]bool{}
			for k := range prev {
				if kind, p, ok := strings.Cut(k, "\x00"); ok && kind == "config" {
					prevConfigAttrs[p] = true
				}
			}
			attrs := make([]fileAttr, 0, len(cs))
			for _, cf := range cs {
				if err := errors.Join(checkPath("config path", cf.Path), checkSHA("config sha256", cf.SHA256), checkStr("config pkg", cf.Pkg),
					checkStr("config mode", cf.Mode), checkStr("config owner", cf.Owner)); err != nil {
					return nil, err
				}
				attr := newFileAttr(cf.Path, cf.SHA256, cf.Mode, cf.Owner, cf.Mtime, cf.Pkg)
				attrs = append(attrs, attr)
				if worldWritable(cf.Mode) {
					// Not a baseline question: a file anyone can change is a risk
					// even if it was always like that. Keep the agent sending the
					// set so the event stays open until the mode is fixed.
					clean = false
					in.WorldWritable = append(in.WorldWritable, cf.Path)
					events = append(events, secEvent{"config_world_writable", "warning", "ww:" + hostID + ":" + cf.Path,
						map[string]any{"path": cf.Path, "mode": cf.Mode, "owner": cf.Owner}})
				}
				updated := win.explains("config", CollectorConfigs, cf.Path, cf.Pkg, cf.PkgChangedAt)
				unproven := false
				if updated && pkgGuardedConfig(cf.Path) && !pkgProven(cf.PkgVerified, auditProof && !cf.rpmVerified(), pkgWrites.explains(cf.Path)) {
					// The package changed, but nothing shows it wrote this
					// file.
					updated, unproven = false, true
				}
				if updated {
					in.Context.UpdatedPackages[cf.Pkg] = true
				}
				key := cf.Path + "@" + cf.SHA256
				if known["config"][key] {
					refresh = append(refresh, [2]string{"config", key})
					continue
				}
				if autoLearn || firstSightLearn(cf.Path, settings.OsType, lastSeenByPath["config"], prevConfigAttrs) {
					touch = append(touch, [2]string{"config", key})
					continue
				}
				in.ConfigChanges = append(in.ConfigChanges, security.ConfigChange{Path: cf.Path, Pkg: cf.Pkg, Unproven: unproven})
				if updated {
					touch = append(touch, [2]string{"config", key})
					continue
				}
				clean = false
				drift := map[string]any{"path": cf.Path, "sha256": cf.SHA256, "mode": cf.Mode, "owner": cf.Owner, "pkg": cf.Pkg}
				if unproven {
					// Keeps pkg_updated off below even when the package
					// updated other files.
					drift["pkg_unproven"] = true
				}
				if attr.mtime != "" {
					drift["mtime"] = attr.mtime
				}
				events = append(events, secEvent{"config_drift", "warning", "cfg:" + hostID + ":" + cf.Path, drift})
				if cf.Diff != nil {
					diffs = append(diffs, secConfigDiff{Source: "config", Path: cf.Path, SHA256Before: cf.Diff.FromSHA256,
						SHA256After: cf.SHA256, Diff: cf.Diff, EventKey: "cfg:" + hostID + ":" + cf.Path})
				}
				if security.IsPasswordFile(cf.Path) {
					events = append(events, secEvent{"password_change", "warning", "pw:" + hostID, map[string]any{"path": cf.Path}})
				}
			}
			if err := syncHostSecurityConfigs(ctx, q, hostID, cs); err != nil {
				return nil, err
			}
			if !autoLearn {
				events = append(events, checkPermChanges(hostID, "config", prev, attrs, &in)...)
			}
			if err := syncFileAttrs(ctx, q, hostID, "config", attrs, false); err != nil {
				return nil, err
			}
		case CollectorMacDenials:
			var d secMacDenialsData
			if err := decode(name, c.Data, &d); err != nil {
				return nil, err
			}
			if err := validateMacDenials(&d); err != nil {
				return nil, err
			}
			learning := autoLearn || security.AutoLearnKeys(stats["seen:"+name].N)
			macEvents, macClean := checkMacDenials(hostID, &d, learning, observe, &in)
			events = append(events, macEvents...)
			clean = clean && macClean
			metrics["mac_denials_total"] = float64(d.Total)
			in.Audit[security.AuditMacDenials] = security.Metric{Value: float64(d.Total), Stats: stats["mac_denials_total"]}
			detail.MacDenials = macDenialsView(&d)
			if note := macDenialsNote(&d); note != "" {
				if detail.Notes == nil {
					detail.Notes = map[string]string{}
				}
				detail.Notes[name] = note
			} else {
				delete(detail.Notes, name)
			}
		case CollectorProcesses:
			var p secProcessData
			if err := decode(name, c.Data, &p); err != nil {
				return nil, err
			}
			if len(p.HighFD) > maxSecurityProcs {
				return nil, invalidf("collector processes: too many entries")
			}
			if err := validateProcesses(&p); err != nil {
				return nil, err
			}
			// Assigned even when nil: detail starts from the last report, and
			// one without a list (an agent downgrade) must clear the old one.
			if detail.ProcessList, err = processListView(&p); err != nil {
				return nil, err
			}
			in.Zombies = max(p.Zombies, 0)
			in.Stuck = p.Stuck
			detail.Processes = processesView(&p)
			metrics["process_total"] = float64(max(p.Total, 0))
			in.Processes = &security.Metric{Value: metrics["process_total"], Stats: stats["process_total"]}
			metrics["zombies"] = float64(in.Zombies)
			metrics["stuck_processes"] = float64(p.Stuck)
			metrics["long_running"] = float64(p.LongRunning)
			for _, h := range p.HighMem {
				in.HighMem = append(in.HighMem, highMemLabel(h))
			}
			fdProcs, fdSamples, err := highFDProcs(p.HighFD, stats, fdThreshold, tuning)
			if err != nil {
				return nil, err
			}
			in.HighFDProcs = append(in.HighFDProcs, fdProcs...)
			maps.Copy(baselineOnly, fdSamples)
		case CollectorProcessTree:
			var p secProcessTreeData
			if err := decode(name, c.Data, &p); err != nil {
				return nil, err
			}
			if err := validateProcessTree(&p); err != nil {
				return nil, err
			}
			in.Shells = max(p.Shells, 0)
			in.ShellStats = stats["shell_count"]
			metrics["shell_count"] = float64(in.Shells)
			metrics["suspicious_procs"] = float64(len(p.Matches))
			for _, m := range p.Matches {
				key := processKey(m)
				// Not observe(): a compromise older than the enrollment must not
				// be learned, so critical matches are never absorbed.
				switch {
				case known["process"][key]:
					refresh = append(refresh, [2]string{"process", key})
					continue
				case autoLearn && m.Severity != security.ProcCritical:
					touch = append(touch, [2]string{"process", key})
					continue
				}
				clean = false
				in.SuspiciousProcs = append(in.SuspiciousProcs, security.SuspiciousProc{Pattern: m.Pattern, Severity: m.Severity, Key: key})
				events = append(events, secEvent{"suspicious_process", m.Severity, "proc:" + hostID + ":" + key, processEvidence(m, key)})
			}
		case CollectorConnections:
			// Checked against the listeners and the attack list after every
			// check is read: the listeners may come later in this loop.
			var cd secConnectionsData
			if err := decode(name, c.Data, &cd); err != nil {
				return nil, err
			}
			if err := validateConnections(&cd); err != nil {
				return nil, err
			}
			conns = &cd
			metrics["connection_count"] = float64(cd.Total)
			in.Connections = &security.Metric{Value: float64(cd.Total), Stats: stats["connection_count"]}
			detail.Connections = connectionsView(&cd)
			// Never accept the hash: the attack list changes between reports,
			// so the same connections must be checked again each time.
			clean = false
		case CollectorSSHKeys, CollectorSystemdUnits, CollectorKernelModules, CollectorSetuid:
			learning := autoLearn || (keyLearnCollectors[name] && security.AutoLearnKeys(stats["seen:"+name].N))
			var relearn map[string]bool
			if name == CollectorSSHKeys {
				relearn = relearnSSH
			}
			pr, err := ingestPersist(name, hostID, c.Data, known, keySource, learning, relearn, stats[setuidSweptMetric].N > 0, win, &in)
			if err != nil {
				return nil, err
			}
			if name == CollectorSystemdUnits {
				permEvents, err := unitPermChanges(ctx, q, hostID, c.Data, learning, loadAttrs, &in)
				if err != nil {
					return nil, err
				}
				events = append(events, permEvents...)
			}
			if pr.swept {
				baselineOnly[setuidSweptMetric] = 1
			}
			touch = append(touch, pr.scan.touch...)
			refresh = append(refresh, pr.scan.refresh...)
			events = append(events, pr.scan.finish()...)
			diffs = append(diffs, pr.scan.diffs...)
			clean = clean && pr.scan.clean
			metrics[persistMetrics[name]] = pr.metric
			for _, k := range pr.prune {
				prune = append(prune, [2]string{pr.scan.kind, k})
			}
			if detail.Notes == nil {
				detail.Notes = map[string]string{}
			}
			detail.Notes[name] = pr.note
			if pr.truncated {
				// Keep full reports coming so the factor stays while the
				// check is still cut short.
				clean = false
				in.TruncatedChecks = append(in.TruncatedChecks, name)
				detail.Notes[name] = persistTruncatedReason
			}
		}
		if c.Hash != "" && clean {
			accepted[name] = c.Hash
		} else {
			delete(accepted, name)
		}
	}

	failing := map[string]int{}
	for _, src := range in.FailureSources {
		if src.Failures > 0 {
			failing[src.IP] += src.Failures
		}
	}
	if in.Context.FleetAttackers, err = recordAttackSources(ctx, q, hostID, failing, now); err != nil {
		return nil, err
	}
	if conns != nil {
		for k := range known["listener"] {
			if port, ok := strings.CutPrefix(k, "tcp:"); ok {
				if n, err := strconv.Atoi(port); err == nil {
					listening[n] = true
				}
			}
		}
		// The outbound baseline calibrates on its own: an agent upgraded after
		// the host's learning window must not report every program it talks to.
		learning := autoLearn || security.AutoLearnKeys(stats["connection_count"].N)
		connEvents, red, err := checkConnections(ctx, q, hostID, conns, listening, learning,
			tuningRow.PeerIPStorage == PeerIPStorageRedacted, observe, &in, now)
		if err != nil {
			return nil, err
		}
		events = append(events, connEvents...)
		if red != nil && detail.Connections != nil {
			for i := range detail.Connections.Peers {
				detail.Connections.Peers[i].Raddr = red.addr(detail.Connections.Peers[i].Raddr)
			}
		}
	}

	risk, factors := security.Score(in)
	if slices.ContainsFunc(factors, func(f security.Factor) bool { return f.Code == security.CodePrivescAnomaly }) {
		events = append(events, secEvent{"privesc_anomaly", "warning", "priv:" + hostID,
			map[string]any{"count": in.PrivescEvents, "baseline": in.PrivescStats.Mu()}})
	}
	if security.HasShellSurge(factors) {
		events = append(events, secEvent{"suspicious_process", security.ProcWarning, "proc:" + hostID + ":" + security.ShellSurgeKey,
			map[string]any{"pattern": processShellSurge, "key": security.ShellSurgeKey, "count": in.Shells, "baseline": in.ShellStats.Mu()}})
	}
	prevAnomalies := ParseSecurityAnomalyState(state.AnomalyState)
	anomalyEvents, anomalyResolve, anomalies := stepAnomalies(hostID, in, factors, enabled, prevAnomalies)
	events = append(events, anomalyEvents...)

	for metric, v := range metrics {
		baselineOnly[metric] = v
	}
	for metric, v := range baselineOnly {
		st := tuning.Update(stats[metric], v)
		if err := q.UpsertHostSecurityBaseline(ctx, db.UpsertHostSecurityBaselineParams{
			HostID: hostID, Metric: metric, N: int32(min(st.N, 1<<30)), Mean: st.Mean, M2: st.M2, EwmaMean: st.EWMAMean, EwmaVar: st.EWMAVar,
		}); err != nil {
			return nil, err
		}
	}
	for _, k := range touch {
		if err := q.TouchHostSecurityBaselineKey(ctx, db.TouchHostSecurityBaselineKeyParams{HostID: hostID, Kind: k[0], Key: k[1]}); err != nil {
			return nil, err
		}
	}
	for _, k := range refresh {
		if _, err := q.RefreshHostSecurityBaselineKey(ctx, db.RefreshHostSecurityBaselineKeyParams{HostID: hostID, Kind: k[0], Key: k[1]}); err != nil {
			return nil, err
		}
	}
	for _, k := range prune {
		if err := deleteBaselineKeys(ctx, q, hostID, k[0], []string{k[1]}); err != nil {
			return nil, err
		}
	}
	// Mark events whose package changed around now. A package update is seen
	// only when the package owns a watched config file or systemd unit. The
	// upsert keeps a stored flag and drops a new one on an event first seen
	// outside the package window, so an old event never gains it later.
	for _, e := range events {
		if pkg, _ := e.evidence["pkg"].(string); pkg != "" && in.Context.UpdatedPackages[pkg] && e.evidence["pkg_unproven"] != true {
			e.evidence["pkg_updated"] = true
		}
	}
	opened := 0 // events opened by this report, not repeats of open ones
	for _, e := range events {
		ev, err := json.Marshal(e.evidence)
		if err != nil {
			return nil, err
		}
		row, err := q.UpsertHostSecurityEvent(ctx, db.UpsertHostSecurityEventParams{
			ID: uuid.NewString(), HostID: hostID, Type: e.typ, Severity: e.severity, ConditionKey: e.key, Evidence: ev,
			PkgSlackSecs: win.slack.Seconds(),
		})
		if err != nil {
			return nil, err
		}
		if row.Inserted {
			opened++
		}
	}

	if !enabled[CollectorConfigs] {
		// Without the configs check the stored versions go stale, so the
		// group drift check stops comparing this host's config files.
		if err := syncHostSecurityConfigs(ctx, q, hostID, nil); err != nil {
			return nil, err
		}
		if err := syncFileAttrs(ctx, q, hostID, "config", nil, false); err != nil {
			return nil, err
		}
	}
	if !enabled[CollectorSystemdUnits] {
		if err := syncFileAttrs(ctx, q, hostID, "unit", nil, false); err != nil {
			return nil, err
		}
	}
	if !enabled[CollectorListeners] {
		newMisses = map[string]listenerMiss{}
		// Without the listeners check the stored set goes stale, so patch
		// priority stops ranking by it.
		if err := q.DeleteHostSecurityListeners(ctx, hostID); err != nil {
			return nil, err
		}
	}
	if !enabled[CollectorConnections] {
		if err := q.DeleteHostSecurityPeers(ctx, hostID); err != nil {
			return nil, err
		}
	}
	if err := resolveQuietEvents(ctx, q, hostID, enabled, observed, interval); err != nil {
		return nil, err
	}
	if err := resolveAnomalies(ctx, q, hostID, anomalyResolve); err != nil {
		return nil, err
	}

	supported := false
	for _, st := range in.Collectors {
		if st != security.CollectorUnsupported {
			supported = true
		}
	}
	sampleCount := n + 1
	posture := tuning.Posture(security.PostureInput{
		Risk: risk, SampleCount: sampleCount, Supported: supported, LastReport: now, Interval: interval, Now: now,
	})
	wasHigh := state.RiskHighSince.Valid
	high, below := tuning.NextRiskHigh(wasHigh, int(state.BelowClearCount), risk)
	highSince := state.RiskHighSince
	switch {
	case high && !wasHigh:
		highSince = pgtime.From(now)
	case !high:
		highSince = pgtype.Timestamp{}
	}

	factorsJSON, err := json.Marshal(factors)
	if err != nil {
		return nil, err
	}
	if factors == nil {
		factorsJSON = []byte("[]")
	}
	for name, note := range detail.Notes {
		if in.Collectors[name] == security.CollectorOK && note != "" && reasons[name] == "" {
			reasons[name] = note
		}
	}
	statusJSON, err := json.Marshal(in.Collectors)
	if err != nil {
		return nil, err
	}
	metricsJSON, err := json.Marshal(metrics)
	if err != nil {
		return nil, err
	}
	reasonsJSON, err := json.Marshal(reasons)
	if err != nil {
		return nil, err
	}
	hashesJSON, err := json.Marshal(accepted)
	if err != nil {
		return nil, err
	}
	risk32 := int32(risk)
	var saltID *string
	if rep.SaltID != "" {
		saltID = &rep.SaltID
	}
	reportID := uuid.NewString()
	if err := q.InsertHostSecurityReport(ctx, db.InsertHostSecurityReportParams{
		ID: reportID, HostID: hostID, CollectedAt: pgtime.From(rep.CollectedAt), SchemaVersion: int32(rep.Schema),
		SaltID: saltID, CoverageOk: int32(coverageOK), CoverageTotal: int32(len(enabled)), RiskScore: &risk32,
		Posture: posture, Factors: factorsJSON, CollectorStatus: statusJSON, Metrics: metricsJSON,
		CollectorReasons: reasonsJSON,
	}); err != nil {
		return nil, err
	}
	if err := q.UpsertHostSecurityState(ctx, db.UpsertHostSecurityStateParams{
		HostID: hostID, LastReportAt: pgtime.From(now), SampleCount: int32(min(sampleCount, 1<<30)),
		Phase: security.PhaseFor(sampleCount), RiskScore: &risk32, Posture: posture,
		RiskHighSince: highSince, BelowClearCount: int32(below), AcceptedHashes: hashesJSON,
		ExpectedSaltID: expectedSalt, LastFactors: factorsJSON,
	}); err != nil {
		return nil, err
	}
	if !maps.Equal(anomalies, prevAnomalies) {
		if err := SaveSecurityAnomalyState(ctx, q, hostID, anomalies); err != nil {
			return nil, err
		}
	}
	if !maps.Equal(newMisses, misses) {
		b, err := json.Marshal(newMisses)
		if err != nil {
			return nil, err
		}
		if err := q.SetHostSecurityListenerMisses(ctx, db.SetHostSecurityListenerMissesParams{Misses: b, HostID: hostID}); err != nil {
			return nil, err
		}
	}
	if listenerFailures >= 0 && listenerFailures != int(state.ListenerFailures) {
		if _, err := q.SetHostSecurityListenerFailures(ctx, db.SetHostSecurityListenerFailuresParams{
			N: int32(min(listenerFailures, 1<<20)), HostID: hostID,
		}); err != nil {
			return nil, err
		}
	}
	if in.Collectors[CollectorProcesses] != security.CollectorOK {
		detail.Processes, detail.ProcessList = nil, nil
	}
	if in.Collectors[CollectorConnections] != security.CollectorOK {
		detail.Connections = nil
	}
	if in.Collectors[CollectorPrivesc] != security.CollectorOK {
		detail.Privesc = nil
	}
	if in.Collectors[CollectorMacDenials] != security.CollectorOK {
		detail.MacDenials = nil
	}
	if in.Collectors[CollectorFileAccess] != security.CollectorOK {
		detail.FileAccess = nil
	}
	for name, note := range detail.Notes {
		if in.Collectors[name] != security.CollectorOK || note == "" {
			delete(detail.Notes, name)
		}
	}
	switch {
	case auditRules.reported:
		// A check with data this time: its version, or nil from an agent
		// that does not report one.
		detail.AuditRulesVersion = auditRules.version
	case in.Collectors[CollectorPrivesc] != security.CollectorOK && in.Collectors[CollectorFileAccess] != security.CollectorOK:
		detail.AuditRulesVersion = nil
	}
	var detailJSON, snapJSON []byte
	if detail.Processes != nil || detail.ProcessList != nil || detail.Connections != nil || len(detail.Notes) > 0 || detail.AuditRulesVersion != nil ||
		detail.Privesc != nil || detail.MacDenials != nil || detail.FileAccess != nil {
		if detailJSON, err = json.Marshal(detail); err != nil {
			return nil, err
		}
		snapJSON = detailJSON
		if detail.ProcessList != nil {
			// History keeps counts, not the process list: up to 300 rows a
			// report would grow every snapshot many times over.
			snap := detail
			snap.ProcessList = nil
			if snapJSON, err = json.Marshal(snap); err != nil {
				return nil, err
			}
		}
	}
	if err := q.SetHostSecurityLatestDetail(ctx, db.SetHostSecurityLatestDetailParams{HostID: hostID, LatestDetail: detailJSON}); err != nil {
		return nil, err
	}
	if err := saveReportSnapshot(ctx, q, hostID, reportID, rep.CollectedAt, snapJSON, now); err != nil {
		return nil, err
	}
	if err := q.UpsertHostSecurityHourly(ctx, db.UpsertHostSecurityHourlyParams{
		HostID: hostID, Hour: pgtime.From(now.Truncate(time.Hour)), MaxRisk: risk32,
		AuthFailures: int32(min(in.AuthFailures, 1<<30)), Events: int32(opened),
		CoverageOk: int32(coverageOK), CoverageTotal: int32(len(enabled)),
	}); err != nil {
		return nil, err
	}

	res.diffs = prepareConfigDiffs(ctx, q, hostID, diffs)
	res.AcceptedHashes = accepted
	res.RiskScore = risk
	res.Posture = posture
	res.RecordActivity = !state.LastReportAt.Valid || !state.LastReportAt.Time.Truncate(time.Hour).Equal(now.Truncate(time.Hour))
	return res, nil
}

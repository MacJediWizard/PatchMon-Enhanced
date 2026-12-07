package store

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"math"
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
	maxSecurityString    = 4096
	maxClockSkew         = 10 * time.Minute
)

// Collector names. Only these may be enabled or reported.
const (
	CollectorAuth       = "auth"
	CollectorPrivesc    = "privesc"
	CollectorFileAccess = "file_access"
	CollectorTmpExec    = "tmp_exec"
	CollectorListeners  = "listeners"
	CollectorConfigs    = "configs"
	CollectorProcesses  = "processes"
)

// SecurityCollectors lists every collector in display order.
var SecurityCollectors = []string{
	CollectorAuth, CollectorPrivesc, CollectorFileAccess, CollectorTmpExec,
	CollectorListeners, CollectorConfigs, CollectorProcesses,
}

// RecommendedSecurityCollectors are the collectors that need nothing extra on
// the host. privesc, file_access and tmp_exec read the audit log, so they
// need auditd and the PatchMon audit rules; recommending them would turn a
// host without auditd into a coverage gap.
var RecommendedSecurityCollectors = []string{
	CollectorAuth, CollectorListeners, CollectorConfigs, CollectorProcesses,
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

type secPrivescData struct {
	Count int `json:"count"`
}

type secFileAccessData struct {
	Hits []struct {
		Path  string `json:"path"`
		Exe   string `json:"exe"`
		User  string `json:"user"`
		Count int    `json:"count"`
	} `json:"hits"`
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
}

type secConfig struct {
	Path         string     `json:"path"`
	SHA256       string     `json:"sha256"`
	Mode         string     `json:"mode"`
	Owner        string     `json:"owner"`
	Pkg          string     `json:"pkg"`
	PkgChangedAt *time.Time `json:"pkg_changed_at"`
}

type secProcessData struct {
	Total   int `json:"total"`
	Zombies int `json:"zombies"`
	HighFD  []struct {
		Name string `json:"name"`
		FDs  int    `json:"fds"`
	} `json:"high_fd"`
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
}

// SecuritySettings is a host's watchdog configuration.
type SecuritySettings struct {
	Enabled    bool            `json:"enabled"`
	Collectors map[string]bool `json:"collectors"`
}

// SecurityAgentConfig is what the agent needs to run its collectors.
type SecurityAgentConfig struct {
	Collectors []string `json:"collectors"`
	Salt       string   `json:"salt"` // base64
	SaltID     string   `json:"salt_id"`
	IntervalS  int      `json:"interval_s"`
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
	return &SecuritySettings{Enabled: row.SecurityEnabled, Collectors: parseCollectors(row.SecurityCollectors)}, nil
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
	return &SecurityAgentConfig{
		Collectors: names,
		Salt:       base64.StdEncoding.EncodeToString(salt.Salt),
		SaltID:     salt.SaltID,
		IntervalS:  DefaultSecurityIntervalS,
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

func decode[T any](name string, raw json.RawMessage, out *T) error {
	if err := json.Unmarshal(raw, out); err != nil {
		return invalidf("collector %s: invalid data: %v", name, err)
	}
	return nil
}

// containerPorts turns docker_containers.ports ({"80/tcp":"0.0.0.0:8080"})
// into listener keys ("tcp:8080") for the host's published ports.
func containerPorts(rows [][]byte) map[string]bool {
	out := map[string]bool{}
	for _, raw := range rows {
		var m map[string]string
		if json.Unmarshal(raw, &m) != nil {
			continue
		}
		for k, v := range m {
			_, proto, ok := strings.Cut(k, "/")
			if !ok {
				continue
			}
			port := v[strings.LastIndex(v, ":")+1:]
			if n, err := strconv.Atoi(port); err == nil && n > 0 {
				out[fmt.Sprintf("%s:%d", proto, n)] = true
			}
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
	CollectorAuth:      {"brute_force", "new_auth_source"},
	CollectorListeners: {"new_listener"},
	CollectorConfigs:   {"config_drift", "password_change"},
	CollectorPrivesc:   {"privesc_anomaly"},
	CollectorTmpExec:   {"tmp_exec"},
}

// securityOneShotEvents record something that happened once, such as a
// program run from /tmp. They stay open for a day after the last repeat so
// the alert is seen; every other event is a condition that closes once
// reports stop repeating it for securityQuietIntervals report intervals.
var securityOneShotEvents = map[string]bool{"tmp_exec": true, "password_change": true, "salt_rotated": true}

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

// thresholds returns the brute-force and open-file limits an admin set in the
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
	for _, b := range baseRows {
		stats[b.Metric] = security.Stats{N: int(b.N), Mean: b.Mean, M2: b.M2, EWMAMean: b.EwmaMean, EWMAVar: b.EwmaVar}
	}
	keyRows, err := q.ListHostSecurityBaselineKeys(ctx, hostID)
	if err != nil {
		return nil, err
	}
	known := map[string]map[string]bool{}
	for _, k := range keyRows {
		if known[k.Kind] == nil {
			known[k.Kind] = map[string]bool{}
		}
		known[k.Kind][k.Key] = true
	}
	accepted := map[string]string{}
	_ = json.Unmarshal(state.AcceptedHashes, &accepted)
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

	n := int(state.SampleCount)
	autoLearn := security.AutoLearnKeys(n)
	interval := time.Duration(DefaultSecurityIntervalS) * time.Second
	in := security.Input{
		SampleCount: n,
		Collectors:  map[string]string{},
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
	res := &SecurityIngestResult{Accepted: true, NextIntervalS: DefaultSecurityIntervalS, ExpectedSaltID: salt.SaltID}
	metrics := map[string]float64{}
	var events []secEvent
	var touch, refresh [][2]string // (kind, key)
	observed := map[string]bool{}  // collectors whose full state this report shows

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
	if saltMatches {
		if expectedSalt != nil && *expectedSalt != salt.SaltID {
			if err := q.DeleteHostSecurityBaselineKeysByKind(ctx, db.DeleteHostSecurityBaselineKeysByKindParams{HostID: hostID, Kind: "user"}); err != nil {
				return nil, err
			}
			events = append(events, secEvent{"salt_rotated", "info", "salt:" + hostID + ":" + salt.SaltID,
				map[string]any{"old_salt_id": *expectedSalt, "salt_id": salt.SaltID}})
		}
		expectedSalt = &salt.SaltID
	}

	coverageOK := 0
	reasons := map[string]string{} // why a check was not ok, shown on the Security tab
	for name := range enabled {
		c, ok := rep.Collectors[name]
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
			continue
		}
		coverageOK++
		if len(c.Data) == 0 || string(c.Data) == "null" {
			// Unchanged since the last accepted set, or the agent must resend.
			if c.Hash == "" || accepted[name] != c.Hash {
				res.SnapshotRequired = true
			} else {
				// An accepted hash means every member was known: nothing open.
				observed[name] = true
			}
			continue
		}
		observed[name] = true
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
			in.PrivescEvents = float64(max(p.Count, 0))
			in.PrivescStats = stats["privesc_count"]
			metrics["privesc_count"] = in.PrivescEvents
		case CollectorFileAccess:
			var f secFileAccessData
			if err := decode(name, c.Data, &f); err != nil {
				return nil, err
			}
			if len(f.Hits) > maxSecurityHits {
				return nil, invalidf("collector file_access: too many hits")
			}
			total := 0
			for _, h := range f.Hits {
				if err := checkPath("file_access path", h.Path); err != nil {
					return nil, err
				}
				in.SensitiveFiles = append(in.SensitiveFiles, h.Path)
				total += max(h.Count, 1)
			}
			metrics["file_access_count"] = float64(total)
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
				events = append(events, secEvent{"tmp_exec", "critical", "tmp:" + hostID + ":" + id, evidence})
			}
		case CollectorListeners:
			var ls []secListener
			if err := decode(name, c.Data, &ls); err != nil {
				return nil, err
			}
			if len(ls) > maxSecurityListeners {
				return nil, invalidf("collector listeners: too many entries")
			}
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
				sl := security.Listener{Proto: l.Proto, Port: l.Port, Proc: l.Proc, Pkg: l.Pkg}
				in.Listeners = append(in.Listeners, sl)
				if sl.Pkg != "" && in.Context.VulnerablePkgs[sl.Pkg] {
					// Keep the agent sending this set so VULN_EXPOSED stays visible
					// until the package is patched.
					clean = false
				}
				key := sl.Key()
				container := in.Context.ContainerPorts[key]
				firstSeen := !known["listener"][key] && !autoLearn
				if observe("listener", key, container) {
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
		case CollectorConfigs:
			var cs []secConfig
			if err := decode(name, c.Data, &cs); err != nil {
				return nil, err
			}
			if len(cs) > maxSecurityConfigs {
				return nil, invalidf("collector configs: too many entries")
			}
			window := 2 * interval
			for _, cf := range cs {
				if err := errors.Join(checkPath("config path", cf.Path), checkSHA("config sha256", cf.SHA256), checkStr("config pkg", cf.Pkg)); err != nil {
					return nil, err
				}
				updated := cf.Pkg != "" && cf.PkgChangedAt != nil && rep.CollectedAt.Sub(*cf.PkgChangedAt).Abs() <= window
				if updated {
					in.Context.UpdatedPackages[cf.Pkg] = true
				}
				key := cf.Path + "@" + cf.SHA256
				if known["config"][key] {
					refresh = append(refresh, [2]string{"config", key})
					continue
				}
				if autoLearn {
					touch = append(touch, [2]string{"config", key})
					continue
				}
				in.ConfigChanges = append(in.ConfigChanges, security.ConfigChange{Path: cf.Path, Pkg: cf.Pkg})
				if updated {
					touch = append(touch, [2]string{"config", key})
					continue
				}
				clean = false
				events = append(events, secEvent{"config_drift", "warning", "cfg:" + hostID + ":" + cf.Path,
					map[string]any{"path": cf.Path, "sha256": cf.SHA256, "mode": cf.Mode, "owner": cf.Owner, "pkg": cf.Pkg}})
				if security.IsPasswordFile(cf.Path) {
					events = append(events, secEvent{"password_change", "warning", "pw:" + hostID, map[string]any{"path": cf.Path}})
				}
			}
			if err := syncHostSecurityConfigs(ctx, q, hostID, cs); err != nil {
				return nil, err
			}
		case CollectorProcesses:
			var p secProcessData
			if err := decode(name, c.Data, &p); err != nil {
				return nil, err
			}
			if len(p.HighFD) > maxSecurityProcs {
				return nil, invalidf("collector processes: too many entries")
			}
			in.Zombies = max(p.Zombies, 0)
			metrics["process_total"] = float64(max(p.Total, 0))
			metrics["zombies"] = float64(in.Zombies)
			for _, h := range p.HighFD {
				if err := checkStr("process name", h.Name); err != nil {
					return nil, err
				}
				if h.FDs > fdThreshold {
					in.HighFDProcs = append(in.HighFDProcs, h.Name)
				}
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

	risk, factors := security.Score(in)
	if slices.ContainsFunc(factors, func(f security.Factor) bool { return f.Code == security.CodePrivescAnomaly }) {
		events = append(events, secEvent{"privesc_anomaly", "warning", "priv:" + hostID,
			map[string]any{"count": in.PrivescEvents, "baseline": in.PrivescStats.Mu()}})
	}

	for metric, v := range metrics {
		st := stats[metric].Update(v)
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
	opened := 0 // events opened by this report, not repeats of open ones
	for _, e := range events {
		ev, err := json.Marshal(e.evidence)
		if err != nil {
			return nil, err
		}
		row, err := q.UpsertHostSecurityEvent(ctx, db.UpsertHostSecurityEventParams{
			ID: uuid.NewString(), HostID: hostID, Type: e.typ, Severity: e.severity, ConditionKey: e.key, Evidence: ev,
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
	}
	if err := resolveQuietEvents(ctx, q, hostID, enabled, observed, interval); err != nil {
		return nil, err
	}

	supported := false
	for _, st := range in.Collectors {
		if st != security.CollectorUnsupported {
			supported = true
		}
	}
	sampleCount := n + 1
	posture := security.Posture(security.PostureInput{
		Risk: risk, SampleCount: sampleCount, Supported: supported, LastReport: now, Interval: interval, Now: now,
	})
	wasHigh := state.RiskHighSince.Valid
	high, below := security.NextRiskHigh(wasHigh, int(state.BelowClearCount), risk)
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
	if err := q.InsertHostSecurityReport(ctx, db.InsertHostSecurityReportParams{
		ID: uuid.NewString(), HostID: hostID, CollectedAt: pgtime.From(rep.CollectedAt), SchemaVersion: int32(rep.Schema),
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
	if err := q.UpsertHostSecurityHourly(ctx, db.UpsertHostSecurityHourlyParams{
		HostID: hostID, Hour: pgtime.From(now.Truncate(time.Hour)), MaxRisk: risk32,
		AuthFailures: int32(min(in.AuthFailures, 1<<30)), Events: int32(opened),
		CoverageOk: int32(coverageOK), CoverageTotal: int32(len(enabled)),
	}); err != nil {
		return nil, err
	}

	res.AcceptedHashes = accepted
	res.RiskScore = risk
	res.Posture = posture
	res.RecordActivity = !state.LastReportAt.Valid || !state.LastReportAt.Time.Truncate(time.Hour).Equal(now.Truncate(time.Hour))
	return res, nil
}

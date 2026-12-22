package store

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/PatchMon/PatchMon/server-source-code/internal/db"
	"github.com/PatchMon/PatchMon/server-source-code/internal/pgtime"
	"github.com/PatchMon/PatchMon/server-source-code/internal/security"
	"github.com/jackc/pgx/v5"
)

var (
	// ErrSecurityNotFound means the event or baseline key does not exist on this host.
	ErrSecurityNotFound = errors.New("not found")
	// ErrSecurityNotAcceptable means the event is not something that can be
	// added to the baseline, such as a brute-force attempt.
	ErrSecurityNotAcceptable = errors.New("this event cannot be accepted into the baseline")
)

// Baseline key kinds and the check that reports each one.
var securityKeyCollector = map[string]string{
	"mac_denial": CollectorMacDenials,
	"listener":   CollectorListeners,
	"config":     CollectorConfigs,
	"ip":         CollectorAuth,
	"user":       CollectorAuth,
	"process":    CollectorProcessTree,
	"outbound":   CollectorConnections,
	"ssh_key":    CollectorSSHKeys,
	"unit":       CollectorSystemdUnits,
	"module":     CollectorKernelModules,
	"setuid":     CollectorSetuid,
}

// Overview limits: enough for the tab, small enough to load fast.
const (
	securityOverviewEvents = 200
	securityTrendDays      = 30
)

// SecurityOverview is everything the host's Security tab shows.
type SecurityOverview struct {
	Settings SecuritySettings       `json:"settings"`
	State    *SecurityStateView     `json:"state"`  // nil until the first report
	Latest   *SecurityReportView    `json:"latest"` // nil until the first report
	Events   []SecurityEventView    `json:"events"`
	Keys     []SecurityKeyView      `json:"baseline_keys"`
	Trend    []SecurityTrendPoint   `json:"trend"`
	Learning SecurityLearningLimits `json:"learning"`
}

// SecurityLearningLimits tells the UI where the phases change.
type SecurityLearningLimits struct {
	LearningSamples int `json:"learning_samples"` // learning until this many reports
	LearnedSamples  int `json:"learned_samples"`  // calibrating until this many
}

// SecurityStateView is the host's current watchdog state.
type SecurityStateView struct {
	Phase        string     `json:"phase"`
	SampleCount  int        `json:"sample_count"`
	RiskScore    *int32     `json:"risk_score"`
	Posture      string     `json:"posture"`
	LastReportAt *time.Time `json:"last_report_at"`
	Stale        bool       `json:"stale"`
}

// SecurityCheckView is one check's result in the latest report.
type SecurityCheckView struct {
	Status string `json:"status"`
	Reason string `json:"reason,omitempty"`
}

// SecurityReportView is the latest report.
type SecurityReportView struct {
	CollectedAt   time.Time                    `json:"collected_at"`
	ReceivedAt    time.Time                    `json:"received_at"`
	CoverageOK    int32                        `json:"coverage_ok"`
	CoverageTotal int32                        `json:"coverage_total"`
	RiskScore     *int32                       `json:"risk_score"`
	Posture       string                       `json:"posture"`
	Factors       []security.Factor            `json:"factors"`
	Checks        map[string]SecurityCheckView `json:"checks"`
	// Processes and Connections are the latest detail of those checks; nil
	// when the check is off, failing, or the agent does not send it.
	Processes   *SecurityProcessesView   `json:"processes,omitempty"`
	Connections *SecurityConnectionsView `json:"connections,omitempty"`
	// AuditRulesVersion is the PatchMon audit rules version the agent last
	// reported as in force; absent when it is not known (older agent,
	// FreeBSD, no rules). The Security tab offers an update when it is
	// below the agent's current AuditRulesVersion.
	AuditRulesVersion *int `json:"audit_rules_version,omitempty"`
	// Privesc, MacDenials and FileAccess are the latest detail of those
	// checks; nil when the check is off, failing, or not sent.
	Privesc    *SecurityPrivescView    `json:"privesc,omitempty"`
	MacDenials *SecurityMacDenialsView `json:"mac_denials,omitempty"`
	FileAccess *SecurityFileAccessView `json:"file_access,omitempty"`
}

// SecurityLatestDetail is stored on host_security_state.latest_detail.
type SecurityLatestDetail struct {
	Processes *SecurityProcessesView `json:"processes,omitempty"`
	// ProcessList is the process explorer's list; nil when the processes
	// check is off or failing or the agent does not send one. History
	// snapshots never carry it.
	ProcessList *SecurityProcessListView `json:"process_list,omitempty"`
	Connections *SecurityConnectionsView `json:"connections,omitempty"`
	Privesc     *SecurityPrivescView     `json:"privesc,omitempty"`
	MacDenials  *SecurityMacDenialsView  `json:"mac_denials,omitempty"`
	FileAccess  *SecurityFileAccessView  `json:"file_access,omitempty"`
	// Notes are the last full report's remarks of ok checks ("systemd is
	// not installed"), kept while the agent reports them unchanged.
	Notes map[string]string `json:"notes,omitempty"`
	// AuditRulesVersion: see SecurityReportView.
	AuditRulesVersion *int `json:"audit_rules_version,omitempty"`
}

// SecurityProcessesView is the processes check's counts and big programs.
// Users are HashUser codes; there are no command lines.
type SecurityProcessesView struct {
	Zombies     int                   `json:"zombies"`
	Stuck       int                   `json:"stuck"`
	LongRunning int                   `json:"long_running"`
	HighMem     []SecurityHighMemView `json:"high_mem"`
	// Threads is the host's thread total; nil when the agent does not send it.
	Threads     *int                      `json:"threads,omitempty"`
	HighThreads []SecurityHighThreadsView `json:"high_threads"`
}

// SecurityHighMemView is one process using 1 GiB or more of RAM.
type SecurityHighMemView struct {
	Comm    string `json:"comm"`
	Exe     string `json:"exe"`
	RssMB   int    `json:"rss_mb"`
	User    string `json:"user"`
	Threads *int   `json:"threads,omitempty"`
}

// SecurityHighThreadsView is one process over 1000 threads.
type SecurityHighThreadsView struct {
	Comm    string `json:"comm"`
	Exe     string `json:"exe"`
	Threads int    `json:"threads"`
}

// SecurityConnectionsView is the connections check's peers.
type SecurityConnectionsView struct {
	Total     int                `json:"total"`
	Truncated bool               `json:"truncated"`
	Peers     []SecurityPeerView `json:"peers"`
}

// SecurityPeerView is one group of established connections.
type SecurityPeerView struct {
	Proto string `json:"proto"`
	Raddr string `json:"raddr"`
	Rport int    `json:"rport"`
	Lport int    `json:"lport"`
	Comm  string `json:"comm"`
	Exe   string `json:"exe"`
	Count int    `json:"count"`
}

// SecurityPrivescView is the privesc check. Count is the total; a nil split
// field is one the agent did not report (older agents send none), not zero.
type SecurityPrivescView struct {
	Count  int  `json:"count"`
	Sudo   *int `json:"sudo,omitempty"`
	Su     *int `json:"su,omitempty"`
	Pkexec *int `json:"pkexec,omitempty"`
	Doas   *int `json:"doas,omitempty"`
}

// SecurityMacDenialsView is the mac_denials check: the active security
// module and its denial groups, most frequent first. It holds no user names;
// the agent aliased home folders in exe and target.
type SecurityMacDenialsView struct {
	LSM       string                  `json:"lsm"`
	Mode      string                  `json:"mode"`
	Total     int                     `json:"total"`
	Truncated bool                    `json:"truncated"`
	Denials   []SecurityMacDenialView `json:"denials"`
}

// SecurityMacDenialView is one denial group.
type SecurityMacDenialView struct {
	LSM     string `json:"lsm"`
	Profile string `json:"profile"`
	Op      string `json:"op"`
	Class   string `json:"class"`
	Denied  string `json:"denied"`
	Comm    string `json:"comm"`
	Exe     string `json:"exe"`
	Target  string `json:"target"`
	Count   int    `json:"count"`
}

// SecurityFileAccessView is the file_access check's mode and owner changes
// (newer agents only). Users are HashUser codes.
type SecurityFileAccessView struct {
	PermChanges []SecurityFileHitView `json:"perm_changes"`
}

// SecurityFileHitView is one watched path and the program that changed it.
type SecurityFileHitView struct {
	Path  string `json:"path"`
	Exe   string `json:"exe"`
	User  string `json:"user"`
	Op    string `json:"op"`
	Count int    `json:"count"`
}

func privescView(p *secPrivescData) *SecurityPrivescView {
	return &SecurityPrivescView{Count: p.Count, Sudo: p.Sudo, Su: p.Su, Pkexec: p.Pkexec, Doas: p.Doas}
}

func macDenialsView(d *secMacDenialsData) *SecurityMacDenialsView {
	v := &SecurityMacDenialsView{LSM: d.LSM, Mode: d.Mode, Total: d.Total, Truncated: d.Truncated, Denials: []SecurityMacDenialView{}}
	for _, x := range d.Denials {
		v.Denials = append(v.Denials, SecurityMacDenialView(x))
	}
	slices.SortStableFunc(v.Denials, func(a, b SecurityMacDenialView) int { return cmp.Compare(b.Count, a.Count) })
	return v
}

// fileAccessView is nil for an agent that does not send perm_changes, so
// the tab shows nothing rather than "no changes".
func fileAccessView(f *secFileAccessData) *SecurityFileAccessView {
	if f.PermChanges == nil {
		return nil
	}
	v := &SecurityFileAccessView{PermChanges: []SecurityFileHitView{}}
	for _, h := range f.PermChanges {
		v.PermChanges = append(v.PermChanges, SecurityFileHitView{Path: h.Path, Exe: h.Exe, User: h.User, Op: h.Op, Count: h.Count})
	}
	slices.SortStableFunc(v.PermChanges, func(a, b SecurityFileHitView) int { return cmp.Compare(b.Count, a.Count) })
	return v
}

func processesView(p *secProcessData) *SecurityProcessesView {
	v := &SecurityProcessesView{Zombies: max(p.Zombies, 0), Stuck: p.Stuck, LongRunning: p.LongRunning, HighMem: []SecurityHighMemView{},
		Threads: p.Threads, HighThreads: []SecurityHighThreadsView{}}
	for _, h := range p.HighMem {
		v.HighMem = append(v.HighMem, SecurityHighMemView{Comm: h.Comm, Exe: h.Exe, RssMB: h.RSSMB, User: h.User, Threads: h.Threads})
	}
	for _, h := range p.HighThreads {
		v.HighThreads = append(v.HighThreads, SecurityHighThreadsView(h))
	}
	return v
}

func connectionsView(c *secConnectionsData) *SecurityConnectionsView {
	v := &SecurityConnectionsView{Total: c.Total, Truncated: c.Truncated, Peers: []SecurityPeerView{}}
	for _, p := range c.Peers {
		v.Peers = append(v.Peers, SecurityPeerView{Proto: p.Proto, Raddr: p.RAddr, Rport: p.RPort, Lport: p.LPort, Comm: p.Comm, Exe: p.Exe, Count: p.Count})
	}
	return v
}

// SecurityEventView is one event.
type SecurityEventView struct {
	ID         string          `json:"id"`
	Type       string          `json:"type"`
	Severity   string          `json:"severity"`
	Evidence   json.RawMessage `json:"evidence"`
	FirstSeen  time.Time       `json:"first_seen"`
	LastSeen   time.Time       `json:"last_seen"`
	Count      int32           `json:"count"`
	ResolvedAt *time.Time      `json:"resolved_at"`
	Acceptable bool            `json:"acceptable"` // Accept adds it to the baseline
}

// SecurityKeyView is one known baseline entry.
type SecurityKeyView struct {
	Kind      string    `json:"kind"`
	Key       string    `json:"key"`
	Source    string    `json:"source"`
	FirstSeen time.Time `json:"first_seen"`
	LastSeen  time.Time `json:"last_seen"`
}

// SecurityTrendPoint is one hour of the trend.
type SecurityTrendPoint struct {
	Hour          time.Time `json:"hour"`
	MaxRisk       int32     `json:"max_risk"`
	AvgRisk       float64   `json:"avg_risk"`
	AuthFailures  int32     `json:"auth_failures"`
	Events        int32     `json:"events"`
	CoverageOK    int32     `json:"coverage_ok"`
	CoverageTotal int32     `json:"coverage_total"`
}

// Overview returns the host's Security tab data. It returns pgx.ErrNoRows
// when the host does not exist.
func (s *SecurityStore) Overview(ctx context.Context, hostID string, now time.Time) (*SecurityOverview, error) {
	q := s.db.DB(ctx).Queries
	settings, err := s.GetSettings(ctx, hostID)
	if err != nil {
		return nil, err
	}
	out := &SecurityOverview{
		Settings: *settings,
		Events:   []SecurityEventView{},
		Keys:     []SecurityKeyView{},
		Trend:    []SecurityTrendPoint{},
		Learning: SecurityLearningLimits{LearningSamples: security.LearningSamples, LearnedSamples: security.WelfordSamples},
	}

	state, err := q.GetHostSecurityState(ctx, hostID)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
	case err != nil:
		return nil, err
	default:
		out.State = &SecurityStateView{
			Phase: state.Phase, SampleCount: int(state.SampleCount), RiskScore: state.RiskScore, Posture: state.Posture,
			LastReportAt: pgTimePtr(state.LastReportAt),
			Stale:        state.LastReportAt.Valid && security.IsStale(state.LastReportAt.Time, SecurityInterval(int32(settings.EffectiveIntervalS)), now),
		}
	}

	rep, err := q.GetLatestHostSecurityReport(ctx, hostID)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
	case err != nil:
		return nil, err
	default:
		view, err := reportView(rep)
		if err != nil {
			return nil, err
		}
		var detail SecurityLatestDetail
		if err := unmarshalIfSet(state.LatestDetail, &detail); err != nil {
			return nil, fmt.Errorf("latest detail: %w", err)
		}
		view.Processes, view.Connections = detail.Processes, detail.Connections
		view.AuditRulesVersion = detail.AuditRulesVersion
		view.Privesc, view.MacDenials, view.FileAccess = detail.Privesc, detail.MacDenials, detail.FileAccess
		out.Latest = view
	}

	events, err := q.ListHostSecurityEvents(ctx, db.ListHostSecurityEventsParams{HostID: hostID, Limit: securityOverviewEvents, IncludeResolved: true})
	if err != nil {
		return nil, err
	}
	for _, e := range events {
		out.Events = append(out.Events, SecurityEventView{
			ID: e.ID, Type: e.Type, Severity: e.Severity, Evidence: rawOrEmpty(e.Evidence),
			FirstSeen: e.FirstSeen.Time, LastSeen: e.LastSeen.Time, Count: e.Count,
			ResolvedAt: pgTimePtr(e.ResolvedAt), Acceptable: acceptableEvent(e.Type, e.Evidence),
		})
	}

	keys, err := q.ListHostSecurityBaselineKeys(ctx, hostID)
	if err != nil {
		return nil, err
	}
	for _, k := range keys {
		out.Keys = append(out.Keys, SecurityKeyView{Kind: k.Kind, Key: k.Key, Source: k.Source, FirstSeen: k.FirstSeen.Time, LastSeen: k.LastSeen.Time})
	}

	since := now.Add(-securityTrendDays * 24 * time.Hour).Truncate(time.Hour)
	hours, err := q.ListHostSecurityHourly(ctx, db.ListHostSecurityHourlyParams{HostID: hostID, Hour: pgtime.From(since)})
	if err != nil {
		return nil, err
	}
	for _, h := range hours {
		avg := 0.0
		if h.Reports > 0 {
			avg = float64(h.RiskSum) / float64(h.Reports)
		}
		out.Trend = append(out.Trend, SecurityTrendPoint{
			Hour: h.Hour.Time, MaxRisk: h.MaxRisk, AvgRisk: avg, AuthFailures: h.AuthFailures,
			Events: h.Events, CoverageOK: h.CoverageOk, CoverageTotal: h.CoverageTotal,
		})
	}
	return out, nil
}

func reportView(rep db.HostSecurityReport) (*SecurityReportView, error) {
	view := &SecurityReportView{
		CollectedAt: rep.CollectedAt.Time, ReceivedAt: rep.ReceivedAt.Time,
		CoverageOK: rep.CoverageOk, CoverageTotal: rep.CoverageTotal, RiskScore: rep.RiskScore, Posture: rep.Posture,
		Factors: []security.Factor{}, Checks: map[string]SecurityCheckView{},
	}
	if err := unmarshalIfSet(rep.Factors, &view.Factors); err != nil {
		return nil, fmt.Errorf("report factors: %w", err)
	}
	statuses := map[string]string{}
	if err := unmarshalIfSet(rep.CollectorStatus, &statuses); err != nil {
		return nil, fmt.Errorf("report collector status: %w", err)
	}
	reasons := map[string]string{}
	if err := unmarshalIfSet(rep.CollectorReasons, &reasons); err != nil {
		return nil, fmt.Errorf("report collector reasons: %w", err)
	}
	for name, status := range statuses {
		view.Checks[name] = SecurityCheckView{Status: status, Reason: reasons[name]}
	}
	return view, nil
}

func unmarshalIfSet(b []byte, v any) error {
	if len(b) == 0 {
		return nil
	}
	return json.Unmarshal(b, v)
}

func rawOrEmpty(b []byte) json.RawMessage {
	if len(b) == 0 {
		return json.RawMessage("{}")
	}
	return b
}

// acceptableEvent reports whether Accept can add the event to the baseline.
// A suspicious program can be accepted as normal for the host; a shell surge
// cannot, because it is a count against the learned normal, not a key.
func acceptableEvent(typ string, evidence []byte) bool {
	switch typ {
	case "new_listener", "new_auth_source", "config_drift", "password_change", "new_outbound",
		"ssh_key_change", "unit_change", "new_kernel_module", "kernel_taint", "setuid_change", "mac_denial":
		return true
	case "suspicious_process":
		var e struct {
			Pattern string `json:"pattern"`
		}
		return json.Unmarshal(evidence, &e) == nil && agentProcessPatterns[e.Pattern]
	}
	return false
}

// SecurityAcceptResult says what Accept added to the baseline.
type SecurityAcceptResult struct {
	Kind     string `json:"kind"`
	Key      string `json:"key"`
	Resolved int64  `json:"resolved"` // events closed by this accept
}

// AcceptEvent adds what an event found to the host's baseline, so it is
// known from now on, and closes the event. The baseline entry comes from the
// stored event, never from the request.
func (s *SecurityStore) AcceptEvent(ctx context.Context, hostID, eventID, userID string) (*SecurityAcceptResult, error) {
	var res *SecurityAcceptResult
	err := s.inHostTx(ctx, hostID, func(q *db.Queries) error {
		ev, err := q.GetHostSecurityEvent(ctx, db.GetHostSecurityEventParams{ID: eventID, HostID: hostID})
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrSecurityNotFound
		}
		if err != nil {
			return err
		}
		if ev.Type == "password_change" {
			// The password event carries only the path; the config event for
			// the same file has the hash to accept.
			var pw struct {
				Path string `json:"path"`
			}
			if err := json.Unmarshal(ev.Evidence, &pw); err != nil || pw.Path == "" {
				return ErrSecurityNotAcceptable
			}
			ev, err = q.GetOpenHostSecurityEventByKey(ctx, db.GetOpenHostSecurityEventByKeyParams{HostID: hostID, ConditionKey: "cfg:" + hostID + ":" + pw.Path})
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrSecurityNotAcceptable
			}
			if err != nil {
				return err
			}
		}
		entries, err := baselineEntries(ev)
		if err != nil {
			return err
		}
		uid := &userID
		if userID == "" {
			uid = nil
		}
		for _, e := range entries {
			if err := q.SetHostSecurityBaselineKeySource(ctx, db.SetHostSecurityBaselineKeySourceParams{
				HostID: hostID, Kind: e[0], Key: e[1], Source: "accepted", AcceptedByUserID: uid,
			}); err != nil {
				return err
			}
		}
		kind, key := entries[0][0], entries[0][1]
		res = &SecurityAcceptResult{Kind: kind, Key: key}
		closeKeys := []string{ev.ConditionKey}
		if kind == "config" {
			if path, _, _ := strings.Cut(key, "@"); security.IsPasswordFile(path) {
				closeKeys = append(closeKeys, "pw:"+hostID)
			}
		}
		for _, ck := range closeKeys {
			n, err := q.ResolveHostSecurityEvent(ctx, db.ResolveHostSecurityEventParams{HostID: hostID, ConditionKey: ck})
			if err != nil {
				return err
			}
			res.Resolved += n
		}
		return nil
	})
	return res, err
}

// baselineEntries derives the baseline (kind, key) pairs from a stored
// event, in the same form ingest uses, so the next report finds them known.
// An SSH event can carry several keys; every other event has one.
func baselineEntries(ev db.HostSecurityEvent) ([][2]string, error) {
	if ev.Type == "ssh_key_change" {
		var e struct {
			User   string   `json:"user"`
			Scope  string   `json:"scope"`
			Accept []string `json:"accept"`
		}
		if err := json.Unmarshal(ev.Evidence, &e); err != nil || len(e.Accept) == 0 || len(e.Accept) > maxSecuritySSHKeysPerFile+1 {
			return nil, ErrSecurityNotAcceptable
		}
		out := make([][2]string, 0, len(e.Accept))
		for _, k := range e.Accept {
			if !validSSHBaselineKey(k, e.User, e.Scope) {
				return nil, ErrSecurityNotAcceptable
			}
			out = append(out, [2]string{"ssh_key", k})
		}
		return out, nil
	}
	kind, key, err := baselineEntry(ev)
	if err != nil {
		return nil, err
	}
	return [][2]string{{kind, key}}, nil
}

// baselineEntry derives the one baseline kind and key of a stored event.
func baselineEntry(ev db.HostSecurityEvent) (kind, key string, err error) {
	var e struct {
		Proto   string `json:"proto"`
		Port    int    `json:"port"`
		IP      string `json:"ip"`
		Path    string `json:"path"`
		SHA256  string `json:"sha256"`
		Pattern string `json:"pattern"`
		Key     string `json:"key"`
		Comm    string `json:"comm"`
		Proc    string `json:"proc"`
		Addr    string `json:"addr"`
		Module  string `json:"module"`
		Taint   string `json:"taint"`
		Bits    string `json:"bits"`
		Boot    string `json:"boot"`
		Caps    string `json:"caps"`
		Link    string `json:"link"`
		Lsm     string `json:"lsm"`
		Profile string `json:"profile"`
		Op      string `json:"op"`
	}
	if err := json.Unmarshal(ev.Evidence, &e); err != nil {
		return "", "", ErrSecurityNotAcceptable
	}
	switch ev.Type {
	case "new_listener":
		if (e.Proto != "tcp" && e.Proto != "udp") || e.Port < 1 || e.Port > 65535 {
			return "", "", ErrSecurityNotAcceptable
		}
		if errors.Join(checkStr("listener proc", e.Proc), checkStr("listener addr", e.Addr)) != nil {
			return "", "", ErrSecurityNotAcceptable
		}
		return "listener", security.Listener{Proto: e.Proto, Port: e.Port, Proc: e.Proc, Addr: e.Addr}.BaselineKey(), nil
	case "new_auth_source":
		ip, err := normIP(e.IP)
		if err != nil {
			return "", "", ErrSecurityNotAcceptable
		}
		return "ip", ip, nil
	case "config_drift":
		if e.Path == "" || checkSHA("sha256", e.SHA256) != nil {
			return "", "", ErrSecurityNotAcceptable
		}
		return "config", e.Path + "@" + e.SHA256, nil
	case "suspicious_process":
		// The key was built by ingest; check it still has that shape.
		if !agentProcessPatterns[e.Pattern] || len(e.Key) > maxProcessKey ||
			!strings.HasPrefix(e.Key, e.Pattern+":") || len(e.Key) == len(e.Pattern)+1 {
			return "", "", ErrSecurityNotAcceptable
		}
		return "process", e.Key, nil
	case "new_outbound":
		// Rebuilt from the program and port, never taken from the stored key.
		if e.Port < 1 || e.Port > 65535 {
			return "", "", ErrSecurityNotAcceptable
		}
		return "outbound", outboundKey(e.Comm, e.Port), nil
	case "unit_change":
		if checkPath("path", e.Path) != nil || checkSHA("sha256", e.SHA256) != nil {
			return "", "", ErrSecurityNotAcceptable
		}
		return "unit", boundProcessKey(e.Path + "@" + e.SHA256), nil
	case "setuid_change":
		if checkPath("path", e.Path) != nil || checkSHA("sha256", e.SHA256) != nil || len(e.Caps) > 512 || !capsPattern.MatchString(e.Caps) {
			return "", "", ErrSecurityNotAcceptable
		}
		return "setuid", setuidKey(e.Path, e.SHA256, e.Caps), nil
	case "new_kernel_module":
		if !moduleNamePattern.MatchString(e.Module) || !moduleTaintPattern.MatchString(e.Taint) {
			return "", "", ErrSecurityNotAcceptable
		}
		return "module", moduleKey(e.Module, e.Taint), nil
	case "kernel_taint":
		if (e.Boot != "" && !h16Pattern.MatchString(e.Boot)) || !taintBitsPattern.MatchString(e.Bits) {
			return "", "", ErrSecurityNotAcceptable
		}
		return "module", "taint:" + e.Boot + ":" + e.Bits, nil
	case "mac_denial":
		if !macLSMs[e.Lsm] || e.Lsm == "none" || errors.Join(checkStr("profile", e.Profile), checkStr("op", e.Op), checkStr("comm", e.Comm)) != nil {
			return "", "", ErrSecurityNotAcceptable
		}
		return "mac_denial", macDenialKey(e.Lsm, e.Profile, e.Op, e.Comm), nil
	}
	return "", "", ErrSecurityNotAcceptable
}

// ResolveEvent closes one open event by hand. If the condition is still
// there, the next report opens it again.
func (s *SecurityStore) ResolveEvent(ctx context.Context, hostID, eventID string) error {
	return s.inHostTx(ctx, hostID, func(q *db.Queries) error {
		ev, err := q.GetHostSecurityEvent(ctx, db.GetHostSecurityEventParams{ID: eventID, HostID: hostID})
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrSecurityNotFound
		}
		if err != nil {
			return err
		}
		_, err = q.ResolveHostSecurityEvent(ctx, db.ResolveHostSecurityEventParams{HostID: hostID, ConditionKey: ev.ConditionKey})
		return err
	})
}

// Baseline key actions.
const (
	SecurityKeyPin    = "pin"    // keep it even when it is not seen for a long time
	SecurityKeyUnpin  = "unpin"  // back to accepted
	SecurityKeyRemove = "remove" // forget it; the next sighting opens an event
)

// ChangeBaselineKey pins, unpins or removes a known baseline key.
func (s *SecurityStore) ChangeBaselineKey(ctx context.Context, hostID, kind, key, action, userID string) error {
	collector, ok := securityKeyCollector[kind]
	if !ok {
		return invalidf("unknown baseline kind %q", kind)
	}
	if key == "" || len(key) > maxSecurityString {
		return invalidf("baseline key is empty or too long")
	}
	if !slices.Contains([]string{SecurityKeyPin, SecurityKeyUnpin, SecurityKeyRemove}, action) {
		return invalidf("unknown action %q", action)
	}
	uid := &userID
	if userID == "" {
		uid = nil
	}
	return s.inHostTx(ctx, hostID, func(q *db.Queries) error {
		var n int64
		var err error
		switch action {
		case SecurityKeyPin, SecurityKeyUnpin:
			source := "pinned"
			if action == SecurityKeyUnpin {
				source = "accepted"
			}
			n, err = q.UpdateHostSecurityBaselineKeySource(ctx, db.UpdateHostSecurityBaselineKeySourceParams{
				HostID: hostID, Kind: kind, Key: key, Source: source, AcceptedByUserID: uid,
			})
		case SecurityKeyRemove:
			n, err = q.DeleteHostSecurityBaselineKey(ctx, db.DeleteHostSecurityBaselineKeyParams{HostID: hostID, Kind: kind, Key: key})
			if err == nil && n > 0 {
				// The agent may skip a check whose data is unchanged and accepted.
				// Forget that check's hash so its full data comes back and the
				// removed entry is noticed if it is still there.
				err = q.ClearHostSecurityAcceptedHash(ctx, db.ClearHostSecurityAcceptedHashParams{HostID: hostID, Collector: collector})
			}
			if err == nil && n > 0 && kind == "listener" {
				// A port no longer known is no longer expected.
				_, err = q.ResolveHostSecurityEvent(ctx, db.ResolveHostSecurityEventParams{HostID: hostID, ConditionKey: "lmiss:" + hostID + ":" + key})
			}
		}
		if err != nil {
			return err
		}
		if n == 0 {
			return ErrSecurityNotFound
		}
		return nil
	})
}

// ResetHostSecurityBaseline sends a host back to learning: its numeric
// baselines and learned keys go, and so do accepted and pinned keys unless
// keepAccepted. Open events stay open. A surge or audit anomaly event that is
// open keeps its alert state, so it can still close once the host is normal
// again. It returns ErrSecurityNotFound for an unknown host.
func (s *SecurityStore) ResetHostSecurityBaseline(ctx context.Context, hostID string, keepAccepted bool) error {
	err := s.inHostTx(ctx, hostID, func(q *db.Queries) error {
		state, err := q.GetHostSecurityState(ctx, hostID)
		if errors.Is(err, pgx.ErrNoRows) {
			state = db.HostSecurityState{}
		} else if err != nil {
			return err
		}
		if err := q.DeleteHostSecurityBaselinesForReset(ctx, db.DeleteHostSecurityBaselinesForResetParams{
			HostID: hostID, KeepMetric: sshRelearnMetric,
		}); err != nil {
			return err
		}
		if err := q.DeleteHostSecurityBaselineKeysForReset(ctx, db.DeleteHostSecurityBaselineKeysForResetParams{
			HostID: hostID, KeepAccepted: keepAccepted,
		}); err != nil {
			return err
		}
		open := SecurityAnomalyState{}
		for k, m := range ParseSecurityAnomalyState(state.AnomalyState) {
			if m.Open {
				open[k] = SecurityAnomalyMark{Open: true}
			}
		}
		b, err := json.Marshal(open)
		if err != nil {
			return err
		}
		// No state row yet means the host never reported: nothing to reset.
		_, err = q.ResetHostSecurityStateLearning(ctx, db.ResetHostSecurityStateLearningParams{HostID: hostID, AnomalyState: b})
		return err
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrSecurityNotFound
	}
	return err
}

// inHostTx runs fn in a transaction holding the same host lock as ingest, so
// a baseline change never interleaves with a report. It returns pgx.ErrNoRows
// when the host does not exist.
func (s *SecurityStore) inHostTx(ctx context.Context, hostID string, fn func(q *db.Queries) error) error {
	d := s.db.DB(ctx)
	tx, err := d.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(context.WithoutCancel(ctx)) }()
	q := d.Queries.WithTx(tx)
	if _, err := q.LockHostForSecurityIngest(ctx, hostID); err != nil {
		return err
	}
	if err := fn(q); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"math"
	"slices"
	"time"

	"github.com/PatchMon/PatchMon/server-source-code/internal/db"
	"github.com/PatchMon/PatchMon/server-source-code/internal/pgtime"
	"github.com/PatchMon/PatchMon/server-source-code/internal/security"
	"github.com/jackc/pgx/v5"
)

// The states of a listening port in the ports table.
const (
	ListenerStateNew      = "new"      // an open new_listener event, or not in the baseline
	ListenerStateExpected = "expected" // a report without it counts as a miss
	ListenerStateKnown    = "known"    // in the baseline, but its absence raises nothing
	ListenerStatePending  = "pending"  // expected and absent, fewer than listenerMissingReports times
	ListenerStateMissing  = "missing"  // absent listenerMissingReports reports in a row
)

// SecurityListenerView is one socket the host's last full report showed.
type SecurityListenerView struct {
	Proto     string    `json:"proto"`
	Addr      string    `json:"addr"`
	Port      int       `json:"port"`
	Proc      string    `json:"proc"`
	Pkg       string    `json:"pkg"`
	LibPkgs   []string  `json:"lib_pkgs"`
	UpdatedAt time.Time `json:"updated_at"`
	// Key is the baseline key: proto:port, or proto:ephemeral:program for a
	// random-range port identified by its program.
	Key     string `json:"key"`
	Source  string `json:"source"` // learned, accepted, pinned or "" when not in the baseline
	State   string `json:"state"`  // new, expected or known
	EventID string `json:"event_id,omitempty"`
}

// SecurityMissingListenerView is an expected port the last reports did not
// show.
type SecurityMissingListenerView struct {
	Key     string `json:"key"`
	Proto   string `json:"proto"`
	Port    int    `json:"port"`
	Proc    string `json:"proc"` // the program last seen on it
	Misses  int    `json:"misses"`
	State   string `json:"state"` // pending or missing
	EventID string `json:"event_id,omitempty"`
}

// SecurityListenersView is the ports table: what is listening now and what
// is expected but gone.
type SecurityListenersView struct {
	Listeners []SecurityListenerView        `json:"listeners"`
	Missing   []SecurityMissingListenerView `json:"missing"`
	// MissingAfter is how many reports in a row a port must be absent for.
	MissingAfter int `json:"missing_after"`
	// Learning is true while the baseline still learns every port it sees.
	Learning bool `json:"learning"`
}

// listenerStates sorts the stored listeners and the miss streaks into the
// ports table with the rules ingest uses: the same baseline key (a port
// Docker publishes keeps its number), the same expected set and the same
// miss threshold, so the table agrees with the alerts. open maps the
// condition keys of open new_listener and listener_missing events to their
// ids.
func listenerStates(hostID string, rows []db.ListHostSecurityListenersRow, sources map[string]string, autoLearn bool,
	misses map[string]listenerMiss, containers map[string]bool, open map[string]string) ([]SecurityListenerView, []SecurityMissingListenerView) {
	present := map[string]bool{}
	for _, r := range rows {
		present[fmt.Sprintf("%s:%d", r.Proto, r.Port)] = true
	}
	expected := expectedListeners(sources, autoLearn, present, misses)
	listeners := make([]SecurityListenerView, 0, len(rows))
	for _, r := range rows {
		sl := security.Listener{Proto: r.Proto, Port: int(r.Port), Proc: r.Proc, Addr: r.Addr}
		key := sl.BaselineKey()
		if containers[sl.Key()] {
			key = sl.Key()
		}
		v := SecurityListenerView{Proto: r.Proto, Addr: r.Addr, Port: int(r.Port), Proc: r.Proc, Pkg: r.Pkg,
			LibPkgs: r.LibPkgs, UpdatedAt: pgTime(r.UpdatedAt), Key: key, Source: sources[key]}
		if v.Source == "" && key != sl.Key() {
			// A random-range port learned by its number before keys moved to
			// the program: ingest teaches the program key without an alert.
			v.Source = sources[sl.Key()]
		}
		if v.LibPkgs == nil {
			v.LibPkgs = []string{}
		}
		switch id := open["lst:"+hostID+":"+key]; {
		case id != "":
			v.State, v.EventID = ListenerStateNew, id
		case expected[key]:
			v.State = ListenerStateExpected
		case v.Source != "":
			v.State = ListenerStateKnown
		default:
			v.State = ListenerStateNew
		}
		listeners = append(listeners, v)
	}
	missing := []SecurityMissingListenerView{}
	for _, key := range slices.Sorted(maps.Keys(misses)) {
		m := misses[key]
		proto, port, ok := listenerKeyPort(key)
		if !ok || m.N < 1 || present[key] {
			continue
		}
		v := SecurityMissingListenerView{Key: key, Proto: proto, Port: port, Proc: m.Proc, Misses: m.N, State: ListenerStatePending}
		if m.N >= listenerMissingReports {
			v.State = ListenerStateMissing
			v.EventID = open["lmiss:"+hostID+":"+key]
		}
		missing = append(missing, v)
	}
	return listeners, missing
}

// Listeners returns the host's ports table. A host that never reported has
// empty lists. The caller checks the host exists.
func (s *SecurityStore) Listeners(ctx context.Context, hostID string) (*SecurityListenersView, error) {
	q := s.db.DB(ctx).Queries
	rows, err := q.ListHostSecurityListeners(ctx, hostID)
	if err != nil {
		return nil, err
	}
	var sampleCount int
	misses := map[string]listenerMiss{}
	switch st, err := q.GetHostSecurityState(ctx, hostID); {
	case errors.Is(err, pgx.ErrNoRows):
	case err != nil:
		return nil, err
	default:
		sampleCount, misses = int(st.SampleCount), parseListenerMisses(st.ListenerMisses)
	}
	keyRows, err := q.ListHostSecurityBaselineKeys(ctx, hostID)
	if err != nil {
		return nil, err
	}
	sources := map[string]string{}
	for _, k := range keyRows {
		if k.Kind == "listener" {
			sources[k.Key] = k.Source
		}
	}
	portRows, err := q.ListHostContainerPorts(ctx, hostID)
	if err != nil {
		return nil, err
	}
	evRows, err := q.ListOpenHostSecurityEventsOfTypes(ctx, db.ListOpenHostSecurityEventsOfTypesParams{
		HostID: hostID, Types: []string{"new_listener", "listener_missing"}})
	if err != nil {
		return nil, err
	}
	open := map[string]string{}
	for _, e := range evRows {
		open[e.ConditionKey] = e.ID
	}
	autoLearn := security.AutoLearnKeys(sampleCount)
	listeners, missing := listenerStates(hostID, rows, sources, autoLearn, misses, containerPorts(portRows), open)
	return &SecurityListenersView{Listeners: listeners, Missing: missing, MissingAfter: listenerMissingReports, Learning: autoLearn}, nil
}

// Audit timeline limits.
const (
	DefaultAuditTimelineHours = 24
	MaxAuditTimelineHours     = 720 // reports are kept 30 days
	MaxAuditTimelinePoints    = 2000
)

// SecurityAuditPoint is one report's audit counts. A count is nil when the
// report did not carry it (the check is off or unavailable, an older agent
// sends no su split, or no permission changes were collected), so a chart
// shows a gap rather than a zero.
type SecurityAuditPoint struct {
	ReportID    string    `json:"report_id"`
	At          time.Time `json:"at"` // when the agent collected the report
	Privesc     *int      `json:"privesc"`
	Su          *int      `json:"su"`
	FileAccess  *int      `json:"file_access"`
	PermChanges *int      `json:"perm_changes"`
	TmpExec     *int      `json:"tmp_exec"`
	Denials     *int      `json:"denials"`
}

// SecurityAuditTimeline is the audit counts of a host's recent reports,
// oldest first.
type SecurityAuditTimeline struct {
	Hours  int                  `json:"hours"`
	Points []SecurityAuditPoint `json:"points"`
	// Truncated is true when the window held more than MaxAuditTimelinePoints
	// reports; the oldest are left out.
	Truncated bool `json:"truncated"`
}

// auditPoint reads one report's counts from its metrics.
func auditPoint(id string, at time.Time, raw []byte) SecurityAuditPoint {
	m := map[string]float64{}
	if len(raw) > 0 {
		_ = json.Unmarshal(raw, &m)
	}
	count := func(name string) *int {
		v, ok := m[name]
		if !ok || math.IsNaN(v) || math.IsInf(v, 0) {
			return nil
		}
		n := int(math.Round(v))
		return &n
	}
	return SecurityAuditPoint{ReportID: id, At: at, Privesc: count("privesc_count"), Su: count("su_count"),
		FileAccess: count("file_access_count"), PermChanges: count("perm_change_count"),
		TmpExec: count("tmp_exec_count"), Denials: count("mac_denials_total")}
}

// AuditTimeline returns the audit counts of the host's reports collected in
// the last hours (1..MaxAuditTimelineHours). The caller checks the host
// exists.
func (s *SecurityStore) AuditTimeline(ctx context.Context, hostID string, hours int, now time.Time) (*SecurityAuditTimeline, error) {
	hours = min(max(hours, 1), MaxAuditTimelineHours)
	rows, err := s.db.DB(ctx).Queries.ListHostSecurityAuditCounts(ctx, db.ListHostSecurityAuditCountsParams{
		HostID: hostID, Since: pgtime.From(now.UTC().Add(-time.Duration(hours) * time.Hour)), RowLimit: MaxAuditTimelinePoints + 1})
	if err != nil {
		return nil, err
	}
	out := &SecurityAuditTimeline{Hours: hours, Truncated: len(rows) > MaxAuditTimelinePoints}
	rows = rows[:min(len(rows), MaxAuditTimelinePoints)]
	out.Points = make([]SecurityAuditPoint, 0, len(rows))
	for i := len(rows) - 1; i >= 0; i-- {
		r := rows[i]
		out.Points = append(out.Points, auditPoint(r.ID, pgTime(r.CollectedAt), r.Metrics))
	}
	return out, nil
}

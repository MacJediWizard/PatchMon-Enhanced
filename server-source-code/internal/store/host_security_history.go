package store

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"time"

	"github.com/PatchMon/PatchMon/server-source-code/internal/db"
	"github.com/PatchMon/PatchMon/server-source-code/internal/pgtime"
	"github.com/PatchMon/PatchMon/server-source-code/internal/security"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

// saveReportSnapshot stores the history snapshot of the report just read and
// trims the host's snapshots to the history settings. It runs in the ingest
// transaction after the latest detail, listeners and file attributes are
// written, so the snapshot matches what the host's pages show.
func saveReportSnapshot(ctx context.Context, q *db.Queries, hostID, reportID string, collectedAt time.Time, detailJSON []byte, now time.Time) error {
	if err := q.InsertHostSecurityReportDetail(ctx, db.InsertHostSecurityReportDetailParams{
		ReportID: reportID, HostID: hostID, CollectedAt: pgtime.From(collectedAt), Latest: detailJSON,
	}); err != nil {
		return fmt.Errorf("InsertHostSecurityReportDetail: %w", err)
	}
	if _, err := q.TrimHostSecurityReportDetails(ctx, db.TrimHostSecurityReportDetailsParams{HostID: hostID, Now: pgtime.From(now)}); err != nil {
		return fmt.Errorf("TrimHostSecurityReportDetails: %w", err)
	}
	return nil
}

// History page sizes.
const (
	DefaultSecurityHistoryLimit = 50
	MaxSecurityHistoryLimit     = 200
)

// SecurityHistory is GET /hosts/{id}/security/history.
type SecurityHistory struct {
	Retention SecurityHistoryRetention `json:"retention"`
	Reports   []SecurityHistoryEntry   `json:"reports"`
	// NextBefore pages back: pass it as before. Nil on the last page.
	NextBefore *time.Time `json:"next_before"`
}

// SecurityHistoryRetention is how many snapshots are kept per host.
type SecurityHistoryRetention struct {
	Days int `json:"days"`
	Max  int `json:"max"`
}

// SecurityHistoryEntry is one report's summary. HasDetail is false for a
// report whose snapshot aged out (or predates history): it can be listed
// but compares only by its summary.
type SecurityHistoryEntry struct {
	ID            string    `json:"id"`
	CollectedAt   time.Time `json:"collected_at"`
	ReceivedAt    time.Time `json:"received_at"`
	RiskScore     *int      `json:"risk_score"`
	Posture       string    `json:"posture"`
	CoverageOK    int       `json:"coverage_ok"`
	CoverageTotal int       `json:"coverage_total"`
	Factors       int       `json:"factors"`
	OpenEvents    int       `json:"open_events"`
	HasDetail     bool      `json:"has_detail"`
}

func intPtr32(v *int32) *int {
	if v == nil {
		return nil
	}
	n := int(*v)
	return &n
}

// History lists a host's reports newest first, before the given time when
// before is non-nil. The caller checks the host exists.
func (s *SecurityStore) History(ctx context.Context, hostID string, before *time.Time, limit int) (*SecurityHistory, error) {
	q := s.db.DB(ctx).Queries
	t, err := loadSecurityTuning(ctx, q)
	if err != nil {
		return nil, err
	}
	limit = min(max(limit, 1), MaxSecurityHistoryLimit)
	var b pgtype.Timestamp
	if before != nil {
		b = pgtime.From(*before)
	}
	rows, err := q.ListHostSecurityHistory(ctx, db.ListHostSecurityHistoryParams{HostID: hostID, Before: b, RowLimit: int32(limit + 1)})
	if err != nil {
		return nil, err
	}
	out := &SecurityHistory{
		Retention: SecurityHistoryRetention{Days: t.HistoryDays, Max: t.HistoryMax},
		Reports:   make([]SecurityHistoryEntry, 0, min(len(rows), limit)),
	}
	for i, r := range rows {
		if i == limit {
			next := pgTime(rows[limit-1].ReceivedAt)
			out.NextBefore = &next
			break
		}
		out.Reports = append(out.Reports, SecurityHistoryEntry{
			ID: r.ID, CollectedAt: pgTime(r.CollectedAt), ReceivedAt: pgTime(r.ReceivedAt),
			RiskScore: intPtr32(r.RiskScore), Posture: r.Posture,
			CoverageOK: int(r.CoverageOk), CoverageTotal: int(r.CoverageTotal),
			Factors: int(r.FactorCount), OpenEvents: int(r.OpenEvents), HasDetail: r.HasDetail,
		})
	}
	return out, nil
}

// securitySnapshot is host_security_report_details.detail.
type securitySnapshot struct {
	Latest    *SecurityLatestDetail `json:"latest"`
	Listeners []snapListener        `json:"listeners"`
	Files     []snapFile            `json:"files"`
	Events    []snapEvent           `json:"events"`
}

type snapListener struct {
	Proto string `json:"proto"`
	Addr  string `json:"addr"`
	Port  int    `json:"port"`
	Proc  string `json:"proc"`
	Pkg   string `json:"pkg"`
}

type snapFile struct {
	Kind   string `json:"kind"`
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
	Mode   string `json:"mode"`
	Owner  string `json:"owner"`
	Pkg    string `json:"pkg"` // "" in snapshots from before 000084
}

type snapEvent struct {
	ID        string         `json:"id"`
	Type      string         `json:"type"`
	Severity  string         `json:"severity"`
	FirstSeen string         `json:"first_seen"`
	Evidence  map[string]any `json:"evidence"`
}

// historyReport is one report with its parsed snapshot (nil without one).
type historyReport struct {
	Entry      SecurityHistoryEntry
	Factors    []security.Factor
	Collectors map[string]string
	Metrics    map[string]float64
	Snapshot   *securitySnapshot
}

func (s *SecurityStore) historyReport(ctx context.Context, q *db.Queries, hostID, id string) (*historyReport, error) {
	r, err := q.GetHostSecurityHistoryReport(ctx, db.GetHostSecurityHistoryReportParams{HostID: hostID, ID: id})
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrSecurityNotFound
	}
	if err != nil {
		return nil, err
	}
	out := &historyReport{Entry: SecurityHistoryEntry{
		ID: r.ID, CollectedAt: pgTime(r.CollectedAt), ReceivedAt: pgTime(r.ReceivedAt),
		RiskScore: intPtr32(r.RiskScore), Posture: r.Posture,
		CoverageOK: int(r.CoverageOk), CoverageTotal: int(r.CoverageTotal), HasDetail: r.Detail != nil,
	}}
	// A broken stored value compares as empty rather than failing the page.
	_ = json.Unmarshal(r.Factors, &out.Factors)
	_ = json.Unmarshal(r.CollectorStatus, &out.Collectors)
	_ = json.Unmarshal(r.Metrics, &out.Metrics)
	out.Entry.Factors = len(out.Factors)
	if r.Detail != nil {
		var snap securitySnapshot
		if json.Unmarshal(r.Detail, &snap) == nil {
			out.Snapshot = &snap
			out.Entry.OpenEvents = len(snap.Events)
		} else {
			out.Entry.HasDetail = false
		}
	}
	return out, nil
}

// CompareReports compares two of a host's reports, from the older view
// (from) to the newer (to). It returns ErrSecurityNotFound when either
// report is not the host's.
func (s *SecurityStore) CompareReports(ctx context.Context, hostID, fromID, toID string) (*SecurityReportCompare, error) {
	q := s.db.DB(ctx).Queries
	from, err := s.historyReport(ctx, q, hostID, fromID)
	if err != nil {
		return nil, err
	}
	to, err := s.historyReport(ctx, q, hostID, toID)
	if err != nil {
		return nil, err
	}
	return compareSecurityReports(from, to), nil
}

// SecurityReportCompare is what changed between two reports. Lists are
// empty, never null. DetailCompared is false when either report has no
// snapshot; only the summary parts are filled then.
type SecurityReportCompare struct {
	From           SecurityHistoryEntry `json:"from"`
	To             SecurityHistoryEntry `json:"to"`
	DetailCompared bool                 `json:"detail_compared"`

	RiskDelta        *int                                  `json:"risk_delta"`
	PostureChanged   bool                                  `json:"posture_changed"`
	Collectors       []SecurityValueChange                 `json:"collectors"`
	FactorsAdded     []security.Factor                     `json:"factors_added"`
	FactorsRemoved   []security.Factor                     `json:"factors_removed"`
	FactorsChanged   []SecurityFactorChange                `json:"factors_changed"`
	Metrics          []SecurityMetricChange                `json:"metrics"`
	Listeners        SecurityListDiff[snapListener]        `json:"listeners"`
	ListenersChanged []SecurityListenerChange              `json:"listeners_changed"`
	Files            SecurityListDiff[snapFile]            `json:"files"`
	FilesChanged     []SecurityFileChange                  `json:"files_changed"`
	EventsOpened     []snapEventView                       `json:"events_opened"`
	EventsClosed     []snapEventView                       `json:"events_closed"`
	Processes        []SecurityValueChange                 `json:"processes"`
	HighMem          SecurityListDiff[SecurityProgramView] `json:"high_mem"`
	HighThreads      SecurityListDiff[SecurityProgramView] `json:"high_threads"`
	Peers            SecurityListDiff[SecurityPeerView]    `json:"peers"`
	AuditRules       *SecurityValueChange                  `json:"audit_rules_version"`
}

// SecurityListDiff is the items only in the newer report and only in the older.
type SecurityListDiff[T any] struct {
	Added   []T `json:"added"`
	Removed []T `json:"removed"`
}

// SecurityValueChange is one named value that differs; "" means absent.
type SecurityValueChange struct {
	Name string `json:"name"`
	From string `json:"from"`
	To   string `json:"to"`
}

// SecurityFactorChange is a factor in both reports with different points.
type SecurityFactorChange struct {
	Code       string `json:"code"`
	Label      string `json:"label"`
	FromPoints int    `json:"from_points"`
	ToPoints   int    `json:"to_points"`
}

// SecurityMetricChange is one metric that differs; nil means not reported.
type SecurityMetricChange struct {
	Name string   `json:"name"`
	From *float64 `json:"from"`
	To   *float64 `json:"to"`
}

// SecurityListenerChange is a port open in both with a different program.
type SecurityListenerChange struct {
	Proto    string `json:"proto"`
	Addr     string `json:"addr"`
	Port     int    `json:"port"`
	FromProc string `json:"from_proc"`
	ToProc   string `json:"to_proc"`
	FromPkg  string `json:"from_pkg"`
	ToPkg    string `json:"to_pkg"`
}

// SecurityFileChange is a watched file in both with different attributes.
// Changed lists which: "content", "mode", "owner", "package". A package
// change counts only when both reports name one, so an older snapshot
// without packages does not show every file as changed.
type SecurityFileChange struct {
	Kind    string   `json:"kind"`
	Path    string   `json:"path"`
	Changed []string `json:"changed"`
	From    snapFile `json:"from"`
	To      snapFile `json:"to"`
}

// SecurityProgramView is a program in the high memory or thread lists.
type SecurityProgramView struct {
	Comm string `json:"comm"`
	Exe  string `json:"exe"`
}

type snapEventView struct {
	ID        string `json:"id"`
	Type      string `json:"type"`
	Severity  string `json:"severity"`
	FirstSeen string `json:"first_seen"`
}

// diffBy splits two lists by key: items whose key is only in b (added),
// only in a (removed), and the pairs in both.
func diffBy[T any, K comparable](a, b []T, key func(T) K) (added, removed []T, both [][2]T) {
	am := make(map[K]T, len(a))
	for _, x := range a {
		am[key(x)] = x
	}
	bm := make(map[K]bool, len(b))
	added, removed, both = []T{}, []T{}, [][2]T{}
	for _, y := range b {
		k := key(y)
		if bm[k] {
			continue
		}
		bm[k] = true
		if x, ok := am[k]; ok {
			both = append(both, [2]T{x, y})
		} else {
			added = append(added, y)
		}
	}
	seen := map[K]bool{}
	for _, x := range a {
		k := key(x)
		if !bm[k] && !seen[k] {
			seen[k] = true
			removed = append(removed, x)
		}
	}
	return added, removed, both
}

// unionKeys is the sorted keys of both maps.
func unionKeys[V any](a, b map[string]V) []string {
	keys := slices.Collect(maps.Keys(a))
	for k := range b {
		if _, ok := a[k]; !ok {
			keys = append(keys, k)
		}
	}
	slices.Sort(keys)
	return keys
}

func fmtOptInt(p *int) string {
	if p == nil {
		return ""
	}
	return fmt.Sprint(*p)
}

// compareSecurityReports is the pure diff behind CompareReports.
func compareSecurityReports(from, to *historyReport) *SecurityReportCompare {
	c := &SecurityReportCompare{
		From: from.Entry, To: to.Entry,
		PostureChanged: from.Entry.Posture != to.Entry.Posture,
		Collectors:     []SecurityValueChange{}, FactorsChanged: []SecurityFactorChange{}, Metrics: []SecurityMetricChange{},
		ListenersChanged: []SecurityListenerChange{}, FilesChanged: []SecurityFileChange{},
		EventsOpened: []snapEventView{}, EventsClosed: []snapEventView{}, Processes: []SecurityValueChange{},
		Listeners:   SecurityListDiff[snapListener]{Added: []snapListener{}, Removed: []snapListener{}},
		Files:       SecurityListDiff[snapFile]{Added: []snapFile{}, Removed: []snapFile{}},
		HighMem:     SecurityListDiff[SecurityProgramView]{Added: []SecurityProgramView{}, Removed: []SecurityProgramView{}},
		HighThreads: SecurityListDiff[SecurityProgramView]{Added: []SecurityProgramView{}, Removed: []SecurityProgramView{}},
		Peers:       SecurityListDiff[SecurityPeerView]{Added: []SecurityPeerView{}, Removed: []SecurityPeerView{}},
	}
	if from.Entry.RiskScore != nil && to.Entry.RiskScore != nil {
		d := *to.Entry.RiskScore - *from.Entry.RiskScore
		c.RiskDelta = &d
	}

	for _, n := range unionKeys(from.Collectors, to.Collectors) {
		if a, b := from.Collectors[n], to.Collectors[n]; a != b {
			c.Collectors = append(c.Collectors, SecurityValueChange{Name: n, From: a, To: b})
		}
	}

	fk := func(f security.Factor) string { return f.Code + "\x00" + f.Origin }
	var bothF [][2]security.Factor
	c.FactorsAdded, c.FactorsRemoved, bothF = diffBy(from.Factors, to.Factors, fk)
	for _, p := range bothF {
		if p[0].Points != p[1].Points {
			c.FactorsChanged = append(c.FactorsChanged, SecurityFactorChange{Code: p[1].Code, Label: p[1].Label, FromPoints: p[0].Points, ToPoints: p[1].Points})
		}
	}

	for _, n := range unionKeys(from.Metrics, to.Metrics) {
		a, aok := from.Metrics[n]
		b, bok := to.Metrics[n]
		if aok && bok && a == b {
			continue
		}
		m := SecurityMetricChange{Name: n}
		if aok {
			m.From = &a
		}
		if bok {
			m.To = &b
		}
		c.Metrics = append(c.Metrics, m)
	}

	if from.Snapshot == nil || to.Snapshot == nil {
		return c
	}
	c.DetailCompared = true
	fs, ts := from.Snapshot, to.Snapshot

	lk := func(l snapListener) string { return fmt.Sprintf("%s|%s|%d", l.Proto, l.Addr, l.Port) }
	var bothL [][2]snapListener
	c.Listeners.Added, c.Listeners.Removed, bothL = diffBy(fs.Listeners, ts.Listeners, lk)
	for _, p := range bothL {
		if p[0].Proc != p[1].Proc || p[0].Pkg != p[1].Pkg {
			c.ListenersChanged = append(c.ListenersChanged, SecurityListenerChange{
				Proto: p[1].Proto, Addr: p[1].Addr, Port: p[1].Port,
				FromProc: p[0].Proc, ToProc: p[1].Proc, FromPkg: p[0].Pkg, ToPkg: p[1].Pkg,
			})
		}
	}

	var bothFiles [][2]snapFile
	c.Files.Added, c.Files.Removed, bothFiles = diffBy(fs.Files, ts.Files, func(f snapFile) string { return f.Kind + "|" + f.Path })
	for _, p := range bothFiles {
		var changed []string
		if p[0].SHA256 != p[1].SHA256 {
			changed = append(changed, "content")
		}
		if p[0].Mode != p[1].Mode {
			changed = append(changed, "mode")
		}
		if p[0].Owner != p[1].Owner {
			changed = append(changed, "owner")
		}
		if p[0].Pkg != "" && p[1].Pkg != "" && p[0].Pkg != p[1].Pkg {
			changed = append(changed, "package")
		}
		if len(changed) > 0 {
			c.FilesChanged = append(c.FilesChanged, SecurityFileChange{Kind: p[1].Kind, Path: p[1].Path, Changed: changed, From: p[0], To: p[1]})
		}
	}

	ev := func(e snapEvent) snapEventView {
		return snapEventView{ID: e.ID, Type: e.Type, Severity: e.Severity, FirstSeen: e.FirstSeen}
	}
	opened, closed, _ := diffBy(fs.Events, ts.Events, func(e snapEvent) string { return e.ID })
	for _, e := range opened {
		c.EventsOpened = append(c.EventsOpened, ev(e))
	}
	for _, e := range closed {
		c.EventsClosed = append(c.EventsClosed, ev(e))
	}

	var fl, tl SecurityLatestDetail
	if fs.Latest != nil {
		fl = *fs.Latest
	}
	if ts.Latest != nil {
		tl = *ts.Latest
	}
	compareProcesses(c, fl.Processes, tl.Processes)
	var fp, tp []SecurityPeerView
	if fl.Connections != nil {
		fp = fl.Connections.Peers
	}
	if tl.Connections != nil {
		tp = tl.Connections.Peers
	}
	// Counts change every report; a peer is new or gone by who and where.
	pk := func(p SecurityPeerView) string {
		return fmt.Sprintf("%s|%s|%d|%s", p.Proto, p.Raddr, p.Rport, cmp.Or(p.Exe, p.Comm))
	}
	c.Peers.Added, c.Peers.Removed, _ = diffBy(fp, tp, pk)
	if a, b := fmtOptInt(fl.AuditRulesVersion), fmtOptInt(tl.AuditRulesVersion); a != b {
		c.AuditRules = &SecurityValueChange{Name: "audit_rules_version", From: a, To: b}
	}
	return c
}

func compareProcesses(c *SecurityReportCompare, a, b *SecurityProcessesView) {
	val := func(p *SecurityProcessesView, f func(*SecurityProcessesView) string) string {
		if p == nil {
			return ""
		}
		return f(p)
	}
	for _, f := range []struct {
		name string
		get  func(*SecurityProcessesView) string
	}{
		{"zombies", func(p *SecurityProcessesView) string { return fmt.Sprint(p.Zombies) }},
		{"stuck", func(p *SecurityProcessesView) string { return fmt.Sprint(p.Stuck) }},
		{"long_running", func(p *SecurityProcessesView) string { return fmt.Sprint(p.LongRunning) }},
		{"threads", func(p *SecurityProcessesView) string { return fmtOptInt(p.Threads) }},
	} {
		if x, y := val(a, f.get), val(b, f.get); x != y {
			c.Processes = append(c.Processes, SecurityValueChange{Name: f.name, From: x, To: y})
		}
	}
	var am, bm, at, bt []SecurityProgramView
	if a != nil {
		for _, p := range a.HighMem {
			am = append(am, SecurityProgramView{Comm: p.Comm, Exe: p.Exe})
		}
		for _, p := range a.HighThreads {
			at = append(at, SecurityProgramView{Comm: p.Comm, Exe: p.Exe})
		}
	}
	if b != nil {
		for _, p := range b.HighMem {
			bm = append(bm, SecurityProgramView{Comm: p.Comm, Exe: p.Exe})
		}
		for _, p := range b.HighThreads {
			bt = append(bt, SecurityProgramView{Comm: p.Comm, Exe: p.Exe})
		}
	}
	key := func(p SecurityProgramView) string { return cmp.Or(p.Exe, p.Comm) }
	c.HighMem.Added, c.HighMem.Removed, _ = diffBy(am, bm, key)
	c.HighThreads.Added, c.HighThreads.Removed, _ = diffBy(at, bt, key)
}

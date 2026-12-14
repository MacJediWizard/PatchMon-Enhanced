package store

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"maps"
	"net/netip"
	"path"
	"slices"
	"strings"
	"time"

	"github.com/PatchMon/PatchMon/server-source-code/internal/db"
	"github.com/PatchMon/PatchMon/server-source-code/internal/security"
	"github.com/PatchMon/PatchMon/server-source-code/internal/security/askcat"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"
)

// AskResult is one catalogue query's answer. Rows hold only the columns the
// catalogue lists, plus host_id/host_ids, event_id and diff_id for links.
type AskResult struct {
	QueryID          string           `json:"query_id"`
	Params           askcat.Params    `json:"params"`
	Words            string           `json:"words"`
	Note             string           `json:"note,omitempty"`
	Columns          []askcat.Column  `json:"columns"`
	Rows             []map[string]any `json:"rows"`
	Truncated        bool             `json:"truncated"`  // more rows matched than limit
	Incomplete       bool             `json:"incomplete"` // an input cap was hit; rows may be missing
	Limit            int              `json:"limit"`
	HostsInScope     int              `json:"hosts_in_scope"`
	HostsChecked     int              `json:"hosts_checked"`
	HostsWithoutData int              `json:"hosts_without_data"`
	Check            string           `json:"check,omitempty"` // the security check hosts_checked counts
	Version          string           `json:"catalogue_version"`
}

var (
	// ErrAskHostNotFound is a host or group that is unknown or out of scope.
	ErrAskHostNotFound = errors.New("host not found")
	// ErrAskTimeout is a query that ran past askcat.QueryTimeout.
	ErrAskTimeout = errors.New("ask query timed out")
)

// Input caps for runners that filter in Go (see askcat notes).
const (
	askListenerCap  = 5000
	askPeerCap      = 5000
	askPendingCap   = 5000
	askDiffMetaCap  = 2000
	askDiffLinesCap = 200
	askPerHostMax   = 50
	askTimeoutMs    = 5000
)

// hostSel is the hosts a query may read: All, or exactly IDs.
type hostSel struct {
	All bool
	IDs []string
}

func (h hostSel) ids() []string {
	if h.IDs == nil {
		return []string{}
	}
	return h.IDs
}

func (h hostSel) has(id string) bool { return h.All || slices.Contains(h.IDs, id) }

type askOut struct {
	Rows                  []map[string]any
	Truncated, Incomplete bool
}

// askTxKey carries the read-only tx in the runner context, so tests can
// check that every runner, including reused code, uses it.
type askTxKey struct{}

type askRunner func(ctx context.Context, q *db.Queries, p askcat.Params, hosts hostSel, now time.Time, limit int) (askOut, error)

// askRunners has one runner per catalogue id.
var askRunners = map[string]askRunner{
	"hosts_by_posture":          askHostsByPosture,
	"hosts_not_reporting":       askHostsNotReporting,
	"listeners_on_port":         askListeners,
	"listeners_by_program":      askListeners,
	"listeners_network_exposed": askListeners,
	"peers_to_address":          askPeers,
	"peers_by_program":          askPeers,
	"peers_to_port":             askPeers,
	"pending_by_tier":           askPendingByTier,
	"pending_package":           askPendingPackage,
	"pending_security_by_host":  askPendingSecurity,
	"events_open":               askEvents("", "open"),
	"events_since":              askEvents("", ""),
	"config_changes_since":      askDiffMeta,
	"config_changes_with_flag":  askDiffFlags,
	"config_changes_to_path":    askDiffMeta,
	"ssh_key_changes_since":     askEvents("ssh_key_change", ""),
	"ssh_keys_on_host":          askSSHKeys,
	"unit_changes_since":        askEvents("unit_change", ""),
	"kernel_modules":            askModules,
	"setuid_changes_since":      askEvents("setuid_change", ""),
	"setuid_programs_on_host":   askSetuid,
	"incidents":                 askIncidents,
	"attackers_recent":          askAttackers,
	"listeners_missing":         askEvents("listener_missing", ""),
	"perm_changes_since":        askEvents("config_perm_change", ""),
	"mac_denials_since":         askEvents("mac_denial", ""),
	"mac_denial_counts":         askMetricTotals("mac_denials_total"),
	"su_use":                    askMetricTotals("su_count"),
}

// RunAskQuery runs one catalogue query in a read-only transaction. scope is
// nil for all hosts; an empty map means none. Params are validated again.
func (s *SecurityStore) RunAskQuery(ctx context.Context, id string, p askcat.Params, scope map[string]struct{}, now time.Time) (*AskResult, error) {
	q, ok := askcat.Lookup(id)
	run, okRun := askRunners[id]
	if !ok || !okRun {
		return nil, askcat.ErrUnknownQuery
	}
	params, err := askcat.Validate(id, p)
	if err != nil {
		return nil, err
	}
	host, _ := params["host"].(string)
	group, _ := params["group"].(string)
	limit, _ := params["limit"].(int)
	res := &AskResult{
		QueryID: id, Params: params, Note: q.Note, Columns: q.Columns, Rows: []map[string]any{},
		Limit: limit, Version: askcat.Version,
	}
	inScope := func(h string) bool {
		if scope == nil {
			return true
		}
		_, ok := scope[h]
		return ok
	}
	if host != "" && !inScope(host) {
		return nil, ErrAskHostNotFound
	}
	if host == "" && group == "" && scope != nil && len(scope) == 0 {
		res.Words = askcat.Words(q, params, func(string, string) string { return "" })
		return res, nil
	}

	ctx, cancel := context.WithTimeout(ctx, askcat.QueryTimeout)
	defer cancel()
	d := s.db.DB(ctx)
	tx, err := d.BeginReadOnly(ctx, askTimeoutMs)
	if err != nil {
		return nil, askErr(ctx, err)
	}
	defer func() { _ = tx.Rollback(context.WithoutCancel(ctx)) }()
	qq := d.Queries.WithTx(tx)
	ctx = context.WithValue(ctx, askTxKey{}, tx)

	names := map[string]string{}
	sel := hostSel{}
	switch {
	case host != "":
		rows, err := qq.AskHostsExist(ctx, []string{host})
		if err != nil {
			return nil, askErr(ctx, err)
		}
		if len(rows) == 0 {
			return nil, ErrAskHostNotFound
		}
		names["host:"+host] = rows[0].Name
		sel.IDs = []string{host}
	case group != "":
		members, err := qq.AskGroupHosts(ctx, group)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrAskHostNotFound
		}
		if err != nil {
			return nil, askErr(ctx, err)
		}
		g, err := qq.AskGroupsExist(ctx, []string{group})
		if err != nil {
			return nil, askErr(ctx, err)
		}
		if len(g) > 0 {
			names["group:"+group] = g[0].Name
		}
		sel.IDs = []string{}
		for _, m := range members {
			if inScope(m) {
				sel.IDs = append(sel.IDs, m)
			}
		}
	case scope == nil:
		sel.All = true
	default:
		sel.IDs = slices.Sorted(maps.Keys(scope))
	}
	res.Words = askcat.Words(q, params, func(kind, id string) string { return names[kind+":"+id] })
	if !sel.All && len(sel.IDs) == 0 {
		return res, nil
	}

	out, err := run(ctx, qq, params, sel, now, limit)
	if err != nil {
		return nil, askErr(ctx, err)
	}
	cov, err := qq.AskCoverage(ctx, db.AskCoverageParams{Since: askTS(now.Add(-24 * time.Hour)), AllHosts: sel.All, HostIds: sel.ids(), CheckName: q.Check})
	if err != nil {
		return nil, askErr(ctx, err)
	}
	if out.Rows != nil {
		res.Rows = out.Rows
	}
	res.Truncated, res.Incomplete = out.Truncated, out.Incomplete
	res.HostsInScope = int(cov.Hosts)
	res.HostsChecked = int(cov.CheckChecked)
	res.Check = q.Check
	if q.Coverage == askcat.CoverPackages {
		res.HostsChecked = int(cov.PackagesChecked)
		res.Check = ""
	}
	res.HostsWithoutData = res.HostsInScope - res.HostsChecked
	return res, nil
}

// askErr maps a timeout (the context deadline or Postgres 57014) to
// ErrAskTimeout and leaves other errors alone. An askcat.Error passes through.
func askErr(ctx context.Context, err error) error {
	var pg *pgconn.PgError
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(ctx.Err(), context.DeadlineExceeded) ||
		(errors.As(err, &pg) && pg.Code == "57014") {
		return ErrAskTimeout
	}
	return err
}

// --- param helpers ---

func askInt(p askcat.Params, name string) int {
	v, _ := p[name].(int)
	return v
}

func askStr(p askcat.Params, name string) string {
	v, _ := p[name].(string)
	return v
}

// askEnum is an enum param with "any" as "".
func askEnum(p askcat.Params, name string) string {
	v := askStr(p, name)
	if v == "any" {
		return ""
	}
	return v
}

func askBool(p askcat.Params, name string) bool {
	v, _ := p[name].(bool)
	return v
}

func askTS(t time.Time) pgtype.Timestamp { return pgtype.Timestamp{Time: t.UTC(), Valid: true} }

func daysAgo(now time.Time, days int) pgtype.Timestamp {
	return askTS(now.Add(-time.Duration(days) * 24 * time.Hour))
}

// cut truncates rows to limit and reports whether there were more.
func cut(rows []map[string]any, limit int) ([]map[string]any, bool) {
	if len(rows) > limit {
		return rows[:limit], true
	}
	return rows, false
}

func hostRow(id, name string) map[string]any {
	return map[string]any{"host_id": id, "host": name}
}

// --- runners ---

func askHostsByPosture(ctx context.Context, q *db.Queries, p askcat.Params, hosts hostSel, now time.Time, limit int) (askOut, error) {
	all, err := q.ListFleetSecurityHosts(ctx)
	if err != nil {
		return askOut{}, err
	}
	want := askStr(p, "posture")
	type hp struct {
		id, name string
		risk     *int32
		last     *time.Time
	}
	var keep []hp
	for _, h := range all {
		if !hosts.has(h.HostID) || FleetPosture(h.Posture, h.LastReportAt.Time, h.EffectiveIntervalS, now) != want {
			continue
		}
		keep = append(keep, hp{h.HostID, hostLabel(h.FriendlyName, h.Hostname), h.RiskScore, pgTimePtr(h.LastReportAt)})
	}
	slices.SortFunc(keep, func(a, b hp) int { return cmp.Or(cmp.Compare(a.name, b.name), cmp.Compare(a.id, b.id)) })
	rows := make([]map[string]any, 0, len(keep))
	for _, h := range keep {
		r := hostRow(h.id, h.name)
		r["posture"] = want
		r["risk_score"] = h.risk
		r["last_report"] = h.last
		rows = append(rows, r)
	}
	rows, more := cut(rows, limit)
	return askOut{Rows: rows, Truncated: more}, nil
}

func askHostsNotReporting(ctx context.Context, q *db.Queries, p askcat.Params, hosts hostSel, now time.Time, limit int) (askOut, error) {
	got, err := q.AskHostsNotReporting(ctx, db.AskHostsNotReportingParams{
		Before: askTS(now.Add(-time.Duration(askInt(p, "hours")) * time.Hour)), AllHosts: hosts.All, HostIds: hosts.ids(), RowLimit: int32(limit + 1),
	})
	if err != nil {
		return askOut{}, err
	}
	rows := make([]map[string]any, 0, len(got))
	for _, h := range got {
		r := hostRow(h.HostID, h.HostName)
		r["last_report"] = pgTimePtr(h.LastReportAt)
		r["posture"] = FleetPosture(h.Posture, h.LastReportAt.Time, h.EffectiveIntervalS, now)
		rows = append(rows, r)
	}
	rows, more := cut(rows, limit)
	return askOut{Rows: rows, Truncated: more}, nil
}

// addrScope says how a listener address is reachable, in the words the
// results use.
func addrScope(addr string) string {
	switch {
	case security.ListenerReachable(addr):
		return "non-loopback"
	case security.Loopback(addr):
		return "loopback"
	}
	return "unknown"
}

func askListeners(ctx context.Context, q *db.Queries, p askcat.Params, hosts hostSel, _ time.Time, limit int) (askOut, error) {
	scope := askStr(p, "scope")
	if _, ok := p["scope"]; !ok {
		scope = "network" // listeners_network_exposed
	}
	got, err := q.AskListeners(ctx, db.AskListenersParams{
		AllHosts: hosts.All, HostIds: hosts.ids(), Port: int32(askInt(p, "port")), Program: askStr(p, "program"), InputCap: askListenerCap,
	})
	if err != nil {
		return askOut{}, err
	}
	rows := []map[string]any{}
	for _, l := range got {
		sc := addrScope(l.Addr)
		if (scope == "network" && sc != "non-loopback") || (scope == "loopback" && sc != "loopback") {
			continue
		}
		r := hostRow(l.HostID, l.HostName)
		r["proto"], r["addr"], r["port"], r["program"], r["package"], r["scope"] = l.Proto, l.Addr, l.Port, l.Proc, l.Pkg, sc
		rows = append(rows, r)
	}
	rows, more := cut(rows, limit)
	return askOut{Rows: rows, Truncated: more, Incomplete: len(got) >= askListenerCap}, nil
}

func askPeers(ctx context.Context, q *db.Queries, p askcat.Params, hosts hostSel, now time.Time, limit int) (askOut, error) {
	program := askStr(p, "program")
	like, _ := askcat.LikePattern(program)
	address := askStr(p, "address")
	var prefix netip.Prefix
	inputCap := int32(limit + 1)
	if address != "" {
		var ok bool
		if prefix, ok = askcat.Prefix(address); !ok {
			return askOut{}, &askcat.Error{Param: "address", Reason: "not an address or network"}
		}
		inputCap = askPeerCap
	}
	got, err := q.AskPeers(ctx, db.AskPeersParams{
		AllHosts: hosts.All, HostIds: hosts.ids(), Since: daysAgo(now, askInt(p, "days")),
		Program: program, ProgramLike: like, Rport: int32(askInt(p, "port")), InputCap: inputCap,
	})
	if err != nil {
		return askOut{}, err
	}
	rows := []map[string]any{}
	for _, c := range got {
		remote := c.Raddr
		if IsRedactedPeer(c.Raddr) {
			// Stored redacted: only the network is known. It matches an
			// address filter it overlaps, and never shows its hash.
			network, ok := ParseRedactedPeer(c.Raddr)
			if address != "" && (!ok || !prefix.Overlaps(network)) {
				continue
			}
			remote = "redacted"
			if ok {
				remote = network.String() + " (redacted)"
			}
		} else if address != "" {
			a, err := netip.ParseAddr(c.Raddr)
			if err != nil || !prefix.Contains(a.Unmap()) {
				continue // unparsable rows are skipped, never fail the query
			}
		}
		prog := c.Comm
		if prog == "" {
			prog = path.Base(c.Exe)
		}
		r := hostRow(c.HostID, c.HostName)
		r["program"], r["remote_address"], r["remote_port"], r["last_seen"] = prog, remote, c.Rport, pgTimePtr(c.LastSeen)
		rows = append(rows, r)
	}
	rows, more := cut(rows, limit)
	return askOut{Rows: rows, Truncated: more, Incomplete: address != "" && len(got) >= askPeerCap}, nil
}

func patchRow(hostID, hostName string, it security.PatchItem) map[string]any {
	r := hostRow(hostID, hostName)
	ports := it.Ports
	if ports == nil {
		ports = []string{}
	}
	r["package"], r["tier"], r["security"], r["current"], r["available"] = it.Package, string(it.Tier), it.Security, it.Current, it.Available
	r["ports"], r["pending_since"] = ports, it.PendingSince
	return r
}

// askPendingByTier uses the fleet list for the tiers it holds, filtered by
// host before truncation, and ranks each selected host for the others.
func askPendingByTier(ctx context.Context, q *db.Queries, p askcat.Params, hosts hostSel, _ time.Time, limit int) (askOut, error) {
	tier := security.Exposure(askStr(p, "tier"))
	secOnly := askBool(p, "security_only")
	rows := []map[string]any{}
	if _, fleet := fleetTiers[tier]; fleet {
		items, _, _, err := fleetPatchItems(ctx, q)
		if err != nil {
			return askOut{}, err
		}
		for _, it := range items {
			if it.Tier != tier || !hosts.has(it.HostID) || (secOnly && !it.Security) {
				continue
			}
			rows = append(rows, patchRow(it.HostID, it.HostName, it.PatchItem))
		}
		rows, more := cut(rows, limit)
		return askOut{Rows: rows, Truncated: more}, nil
	}
	if hosts.All || len(hosts.IDs) > askPerHostMax {
		return askOut{}, &askcat.Error{Param: "group", Reason: "too many hosts; pick one host or a smaller group"}
	}
	named, err := q.AskHostsExist(ctx, hosts.IDs)
	if err != nil {
		return askOut{}, err
	}
	slices.SortFunc(named, func(a, b db.AskHostsExistRow) int {
		return cmp.Or(cmp.Compare(a.Name, b.Name), cmp.Compare(a.ID, b.ID))
	})
	for _, h := range named {
		pp, err := hostPatchPriority(ctx, q, h.ID)
		if errors.Is(err, pgx.ErrNoRows) {
			continue
		}
		if err != nil {
			return askOut{}, err
		}
		for _, it := range pp.Items {
			if it.Tier == tier && (!secOnly || it.Security) {
				rows = append(rows, patchRow(h.ID, h.Name, it))
			}
		}
	}
	rows, more := cut(rows, limit)
	return askOut{Rows: rows, Truncated: more}, nil
}

func askPendingPackage(ctx context.Context, q *db.Queries, p askcat.Params, hosts hostSel, _ time.Time, limit int) (askOut, error) {
	pattern, _ := askcat.LikePattern(askStr(p, "package"))
	got, err := q.AskPendingPackage(ctx, db.AskPendingPackageParams{Pattern: pattern, AllHosts: hosts.All, HostIds: hosts.ids(), InputCap: askPendingCap})
	if err != nil {
		return askOut{}, err
	}
	want := askStr(p, "listening")
	rows := []map[string]any{}
	for _, g := range got {
		listening := "none"
		for _, a := range g.ListenAddrs {
			if security.ListenerReachable(a) {
				listening = "non-loopback"
				break
			}
			listening = "loopback only"
		}
		if (want == "network" && listening != "non-loopback") || (want == "none" && listening != "none") {
			continue
		}
		r := hostRow(g.HostID, g.HostName)
		avail := ""
		if g.AvailableVersion != nil {
			avail = *g.AvailableVersion
		}
		r["package"], r["current"], r["available"], r["security"] = g.Name, g.CurrentVersion, avail, g.IsSecurityUpdate
		r["listening"], r["pending_since"] = listening, pgTimePtr(g.FirstSeenPending)
		rows = append(rows, r)
	}
	rows, more := cut(rows, limit)
	return askOut{Rows: rows, Truncated: more, Incomplete: len(got) >= askPendingCap}, nil
}

func askPendingSecurity(ctx context.Context, q *db.Queries, p askcat.Params, hosts hostSel, _ time.Time, limit int) (askOut, error) {
	got, err := q.AskPendingSecurityCounts(ctx, db.AskPendingSecurityCountsParams{
		AllHosts: hosts.All, HostIds: hosts.ids(), MinCount: int32(askInt(p, "min_count")), RowLimit: int32(limit + 1),
	})
	if err != nil {
		return askOut{}, err
	}
	rows := make([]map[string]any, 0, len(got))
	for _, g := range got {
		r := hostRow(g.HostID, g.HostName)
		r["security_updates"], r["total_updates"] = g.SecurityUpdates, g.TotalUpdates
		rows = append(rows, r)
	}
	rows, more := cut(rows, limit)
	return askOut{Rows: rows, Truncated: more}, nil
}

// askEvents reads events of one type ("" for the event_type param) with a
// fixed state ("" for the state param, "open" for events_open).
func askEvents(typ, state string) askRunner {
	return func(ctx context.Context, q *db.Queries, p askcat.Params, hosts hostSel, now time.Time, limit int) (askOut, error) {
		arg := db.AskEventsParams{
			AllHosts: hosts.All, HostIds: hosts.ids(), EventType: typ, Severity: askEnum(p, "severity"),
			State: state, Since: askTS(time.Unix(0, 0)), RowLimit: int32(limit + 1),
		}
		if typ == "" {
			arg.EventType = askEnum(p, "event_type")
		}
		if state == "" {
			arg.State = askEnum(p, "state")
			arg.Since = daysAgo(now, askInt(p, "days"))
		}
		got, err := q.AskEvents(ctx, arg)
		if err != nil {
			return askOut{}, err
		}
		rows := make([]map[string]any, 0, len(got))
		for _, e := range got {
			r := hostRow(e.HostID, e.HostName)
			r["event_id"], r["severity"], r["first_seen"], r["last_seen"] = e.EventID, e.Severity, pgTimePtr(e.FirstSeen), pgTimePtr(e.LastSeen)
			st := "open"
			if e.ResolvedAt.Valid {
				st = "resolved"
			}
			switch {
			case typ == "ssh_key_change":
				r["account"], r["key_file"], r["state"] = e.EvUser, e.EvPath, st
			case typ == "listener_missing":
				r["port"], r["state"] = e.EvDetail, st
			case typ == "config_perm_change":
				r["path"], r["state"] = e.EvPath, st
			case typ == "mac_denial":
				r["denial"], r["state"] = e.EvDetail, st
			case typ != "":
				r["state"] = st
			default:
				r["type"], r["count"] = e.Type, e.Count
				if state == "" {
					r["resolved_at"] = pgTimePtr(e.ResolvedAt)
				}
			}
			rows = append(rows, r)
		}
		rows, more := cut(rows, limit)
		return askOut{Rows: rows, Truncated: more}, nil
	}
}

// askMetricTotals sums one report metric per host over the last {days}
// days. Reports from agents that do not send the metric are skipped.
func askMetricTotals(metric string) askRunner {
	return func(ctx context.Context, q *db.Queries, p askcat.Params, hosts hostSel, now time.Time, limit int) (askOut, error) {
		got, err := q.AskMetricTotals(ctx, db.AskMetricTotalsParams{
			Metric: metric, AllHosts: hosts.All, HostIds: hosts.ids(), Since: daysAgo(now, askInt(p, "days")), RowLimit: int32(limit + 1),
		})
		if err != nil {
			return askOut{}, err
		}
		rows := make([]map[string]any, 0, len(got))
		for _, m := range got {
			r := hostRow(m.HostID, m.HostName)
			r["total"], r["last_seen"] = int(m.Total), pgTimePtr(m.LastSeen)
			rows = append(rows, r)
		}
		rows, more := cut(rows, limit)
		return askOut{Rows: rows, Truncated: more}, nil
	}
}

func diffKind(p, source string) string { return security.PathKind(p, source == "unit") }

// askDiffMeta serves config_changes_since (path_kind filtered in Go) and
// config_changes_to_path (path matched in SQL).
func askDiffMeta(ctx context.Context, q *db.Queries, p askcat.Params, hosts hostSel, now time.Time, limit int) (askOut, error) {
	kind := askEnum(p, "path_kind")
	pattern := ""
	if v := askStr(p, "path"); v != "" {
		pattern, _ = askcat.LikePattern(v)
	}
	rowLimit := int32(limit + 1)
	if kind != "" {
		rowLimit = askDiffMetaCap
	}
	got, err := q.AskConfigDiffMeta(ctx, db.AskConfigDiffMetaParams{
		AllHosts: hosts.All, HostIds: hosts.ids(), Since: daysAgo(now, askInt(p, "days")), PathPattern: pattern, RowLimit: rowLimit,
	})
	if err != nil {
		return askOut{}, err
	}
	rows := []map[string]any{}
	for _, d := range got {
		k := diffKind(d.Path, d.Source)
		if kind != "" && k != kind {
			continue
		}
		r := hostRow(d.HostID, d.HostName)
		r["diff_id"], r["path"], r["kind"], r["added"], r["removed"], r["changed_at"] = d.DiffID, d.Path, k, d.Added, d.Removed, pgTimePtr(d.CreatedAt)
		rows = append(rows, r)
	}
	rows, more := cut(rows, limit)
	return askOut{Rows: rows, Truncated: more, Incomplete: kind != "" && len(got) >= askDiffMetaCap}, nil
}

// askDiffFlags reads recent diffs with their lines and keeps those whose
// flags include the one asked for. Lines never leave this function.
func askDiffFlags(ctx context.Context, q *db.Queries, p askcat.Params, hosts hostSel, now time.Time, limit int) (askOut, error) {
	flag := askStr(p, "flag")
	got, err := q.AskConfigDiffs(ctx, db.AskConfigDiffsParams{
		AllHosts: hosts.All, HostIds: hosts.ids(), Since: daysAgo(now, askInt(p, "days")), InputCap: askDiffLinesCap,
	})
	if err != nil {
		return askOut{}, err
	}
	rows := []map[string]any{}
	for _, d := range got {
		var lines []security.DiffLine
		if len(d.Lines) == 0 || json.Unmarshal(d.Lines, &lines) != nil {
			continue
		}
		var codes []string
		for _, f := range security.ConfigFlags(d.Path, d.Source == "unit", lines) {
			if !slices.Contains(codes, f.Code) {
				codes = append(codes, f.Code)
			}
		}
		if !slices.Contains(codes, flag) {
			continue
		}
		r := hostRow(d.HostID, d.HostName)
		r["diff_id"], r["path"], r["kind"], r["flags"], r["changed_at"] = d.DiffID, d.Path, diffKind(d.Path, d.Source), codes, pgTimePtr(d.CreatedAt)
		rows = append(rows, r)
	}
	rows, more := cut(rows, limit)
	return askOut{Rows: rows, Truncated: more, Incomplete: len(got) >= askDiffLinesCap}, nil
}

func baselineKeys(ctx context.Context, q *db.Queries, kind, source, pattern string, hosts hostSel, limit int) ([]db.AskBaselineKeysRow, error) {
	return q.AskBaselineKeys(ctx, db.AskBaselineKeysParams{
		Kind: kind, AllHosts: hosts.All, HostIds: hosts.ids(), Source: source, KeyPattern: pattern, RowLimit: int32(limit + 1),
	})
}

// sshKeyOptions describes the part of an ssh_key baseline key after the
// user: the options of a parsed key, or what an unparsed entry is.
func sshKeyOptions(k string) string {
	_, rest, _ := strings.Cut(k, "|")
	switch {
	case strings.HasPrefix(rest, "big:"):
		return "oversized file"
	case strings.HasPrefix(rest, "link:"):
		v := strings.TrimPrefix(rest, "link:")
		if i := strings.LastIndexByte(v, '#'); i > 0 {
			v = v[:i]
		}
		return "symlink to " + v
	case strings.HasPrefix(rest, "SHA256:"):
		_, opts, _ := strings.Cut(rest, "|")
		return opts
	}
	return rest // bad:, principal: or a bounded key, as stored
}

func askSSHKeys(ctx context.Context, q *db.Queries, p askcat.Params, hosts hostSel, _ time.Time, limit int) (askOut, error) {
	got, err := baselineKeys(ctx, q, "ssh_key", askEnum(p, "source"), "", hosts, limit)
	if err != nil {
		return askOut{}, err
	}
	rows := make([]map[string]any, 0, len(got))
	for _, k := range got {
		r := hostRow(k.HostID, k.HostName)
		r["user"], r["fingerprint"], r["options"], r["source"], r["first_seen"] = sshKeyUser(k.Key), sshKeyFP(k.Key), sshKeyOptions(k.Key), k.Source, pgTimePtr(k.FirstSeen)
		rows = append(rows, r)
	}
	rows, more := cut(rows, limit)
	return askOut{Rows: rows, Truncated: more}, nil
}

func askModules(ctx context.Context, q *db.Queries, p askcat.Params, hosts hostSel, _ time.Time, limit int) (askOut, error) {
	pattern := ""
	if askBool(p, "tainted_only") {
		pattern = "%|%" // moduleKey adds |taint only for a tainting module
	}
	got, err := baselineKeys(ctx, q, "module", "", pattern, hosts, limit)
	if err != nil {
		return askOut{}, err
	}
	rows := make([]map[string]any, 0, len(got))
	for _, k := range got {
		name, taint, _ := strings.Cut(k.Key, "|")
		r := hostRow(k.HostID, k.HostName)
		r["module"], r["taint"], r["source"], r["first_seen"] = name, taint, k.Source, pgTimePtr(k.FirstSeen)
		rows = append(rows, r)
	}
	rows, more := cut(rows, limit)
	return askOut{Rows: rows, Truncated: more}, nil
}

func askSetuid(ctx context.Context, q *db.Queries, p askcat.Params, hosts hostSel, _ time.Time, limit int) (askOut, error) {
	pattern := ""
	if v := askStr(p, "path"); v != "" {
		var exact bool
		pattern, exact = askcat.LikePattern(v)
		if exact {
			pattern += "@%" // keys are path@sha[;caps=..]
		}
	}
	got, err := baselineKeys(ctx, q, "setuid", "", pattern, hosts, limit)
	if err != nil {
		return askOut{}, err
	}
	rows := make([]map[string]any, 0, len(got))
	for _, k := range got {
		file, rest := splitPathKey(k.Key)
		sum, caps, _ := strings.Cut(rest, ";")
		caps = strings.TrimPrefix(caps, "caps=")
		if len(sum) > 12 {
			sum = sum[:12]
		}
		r := hostRow(k.HostID, k.HostName)
		r["path"], r["sha256"], r["caps"], r["source"], r["first_seen"] = file, sum, caps, k.Source, pgTimePtr(k.FirstSeen)
		rows = append(rows, r)
	}
	rows, more := cut(rows, limit)
	return askOut{Rows: rows, Truncated: more}, nil
}

func askIncidents(ctx context.Context, q *db.Queries, p askcat.Params, hosts hostSel, now time.Time, limit int) (askOut, error) {
	got, err := q.AskIncidents(ctx, db.AskIncidentsParams{
		AllHosts: hosts.All, HostIds: hosts.ids(), Status: askEnum(p, "status"), Kind: askEnum(p, "incident_kind"),
		Since: daysAgo(now, askInt(p, "days")), RowLimit: int32(limit + 1),
	})
	if err != nil {
		return askOut{}, err
	}
	rows := make([]map[string]any, 0, len(got))
	for _, in := range got {
		ids, names := []string{}, []string{}
		for i, id := range in.HostIds {
			if hosts.has(id) {
				ids = append(ids, id)
				if i < len(in.HostNames) {
					names = append(names, in.HostNames[i])
				} else {
					names = append(names, id)
				}
			}
		}
		rows = append(rows, map[string]any{
			"kind": in.Kind, "indicator": in.Indicator, "hosts": names, "host_ids": ids,
			"first_seen": pgTimePtr(in.FirstSeen), "last_seen": pgTimePtr(in.LastSeen), "status": in.Status,
		})
	}
	rows, more := cut(rows, limit)
	return askOut{Rows: rows, Truncated: more}, nil
}

func askAttackers(ctx context.Context, q *db.Queries, p askcat.Params, hosts hostSel, now time.Time, limit int) (askOut, error) {
	got, err := q.AskAttackers(ctx, db.AskAttackersParams{
		Since: daysAgo(now, askInt(p, "days")), AllHosts: hosts.All, HostIds: hosts.ids(),
		MinHosts: int32(askInt(p, "min_hosts")), RowLimit: int32(limit + 1),
	})
	if err != nil {
		return askOut{}, err
	}
	rows := make([]map[string]any, 0, len(got))
	for _, a := range got {
		rows = append(rows, map[string]any{
			"address": a.Ip, "hosts": a.HostNames, "host_ids": a.HostIds, "failures": a.Failures, "last_seen": pgTimePtr(a.LastSeen),
		})
	}
	rows, more := cut(rows, limit)
	return askOut{Rows: rows, Truncated: more}, nil
}

// AskNames names hosts and groups, keyed "host:<id>" and "group:<id>". An
// unknown id is left out.
func (s *SecurityStore) AskNames(ctx context.Context, hostIDs, groupIDs []string) (map[string]string, error) {
	q := s.db.DB(ctx).Queries
	out := map[string]string{}
	if len(hostIDs) > 0 {
		rows, err := q.AskHostsExist(ctx, hostIDs)
		if err != nil {
			return nil, err
		}
		for _, r := range rows {
			out["host:"+r.ID] = r.Name
		}
	}
	if len(groupIDs) > 0 {
		rows, err := q.AskGroupsExist(ctx, groupIDs)
		if err != nil {
			return nil, err
		}
		for _, r := range rows {
			out["group:"+r.ID] = r.Name
		}
	}
	return out, nil
}

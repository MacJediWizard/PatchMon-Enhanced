package store

import (
	"context"
	"encoding/json"
	"maps"
	"slices"
	"time"

	"github.com/PatchMon/PatchMon/server-source-code/internal/db"
)

// SecurityOpenCount is the number of open events of one type and severity.
type SecurityOpenCount struct {
	Type     string `json:"type"`
	Severity string `json:"severity"`
	Events   int    `json:"events"`
}

// HostSecuritySettingsRow is one host in the bulk settings view. Hosts with
// the watchdog off are included so it can be turned on from there.
type HostSecuritySettingsRow struct {
	HostID             string     `json:"host_id"`
	Name               string     `json:"name"`
	OSType             string     `json:"os_type"`
	AgentVersion       string     `json:"agent_version"`
	Enabled            bool       `json:"enabled"`
	Collectors         []string   `json:"collectors"`
	IntervalS          *int       `json:"interval_s"`
	EffectiveIntervalS int        `json:"effective_interval_s"`
	LastReportAt       *time.Time `json:"last_report_at"`
	// ApiID is used to look up whether the agent is connected; not sent.
	ApiID string `json:"-"`
}

// ListHostSettings returns every host's watchdog settings.
func (s *SecurityStore) ListHostSettings(ctx context.Context) ([]HostSecuritySettingsRow, error) {
	rows, err := s.db.DB(ctx).Queries.ListHostSecuritySettings(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]HostSecuritySettingsRow, 0, len(rows))
	for _, r := range rows {
		row := HostSecuritySettingsRow{
			HostID: r.HostID, Name: hostDisplayName(r.FriendlyName, r.Hostname), OSType: r.OsType,
			Enabled: r.SecurityEnabled, Collectors: enabledCollectors(r.SecurityCollectors),
			EffectiveIntervalS: int(r.EffectiveIntervalS), LastReportAt: pgTimePtr(r.LastReportAt), ApiID: r.ApiID,
		}
		if r.AgentVersion != nil {
			row.AgentVersion = *r.AgentVersion
		}
		if r.SecurityIntervalS != nil {
			v := int(*r.SecurityIntervalS)
			row.IntervalS = &v
		}
		out = append(out, row)
	}
	return out, nil
}

// enabledCollectors lists a host's turned-on checks in display order.
func enabledCollectors(raw []byte) []string {
	on := parseCollectors(raw)
	out := make([]string, 0, len(on))
	for _, name := range SecurityCollectors {
		if on[name] {
			out = append(out, name)
		}
	}
	return out
}

// SecurityBulkChange is one change applied to several hosts. Fields left nil
// keep each host's own value. Collectors is a patch: true turns a check on,
// false turns it off, a check left out stays as it is on each host.
type SecurityBulkChange struct {
	HostIDs     []string
	Enabled     *bool
	Collectors  map[string]bool
	IntervalSet bool
	IntervalS   *int // with IntervalSet, nil means use the global interval
	// Audit, when set, gives the audit entry for each changed host. Entries
	// are written in the same transaction, so a change is never saved
	// without its audit trail.
	Audit func(SecurityBulkHost) AuditEntry
}

// SecurityBulkHost is a host's settings after a bulk change.
type SecurityBulkHost struct {
	HostID     string   `json:"host_id"`
	Name       string   `json:"name"`
	Enabled    bool     `json:"enabled"`
	Collectors []string `json:"collectors"`
	// IntervalS is the host's own interval; nil means the global one.
	IntervalS *int32 `json:"interval_s"`
	// Before is what the host had, for the audit log.
	BeforeEnabled    bool     `json:"-"`
	BeforeCollectors []string `json:"-"`
	BeforeIntervalS  *int32   `json:"-"`
}

// BulkUpdateSettings applies one change to several hosts in a single
// transaction: either every host takes it or none does. It returns the hosts
// changed and the requested ids that matched no host.
func (s *SecurityStore) BulkUpdateSettings(ctx context.Context, in SecurityBulkChange) ([]SecurityBulkHost, []string, error) {
	for name := range in.Collectors {
		if !slices.Contains(SecurityCollectors, name) {
			return nil, nil, invalidf("unknown collector %q", name)
		}
	}
	var interval *int32
	if in.IntervalSet && in.IntervalS != nil {
		if err := ValidateSecurityInterval("interval_s", *in.IntervalS); err != nil {
			return nil, nil, err
		}
		v := int32(*in.IntervalS)
		interval = &v
	}
	if in.Enabled == nil && len(in.Collectors) == 0 && !in.IntervalSet {
		return nil, nil, invalidf("nothing to change")
	}

	d := s.db.DB(ctx)
	tx, err := d.Begin(ctx)
	if err != nil {
		return nil, nil, err
	}
	defer func() { _ = tx.Rollback(context.WithoutCancel(ctx)) }()
	q := d.Queries.WithTx(tx)

	rows, err := q.LockHostSecuritySettings(ctx, in.HostIDs)
	if err != nil {
		return nil, nil, err
	}
	found := make(map[string]bool, len(rows))
	out := make([]SecurityBulkHost, 0, len(rows))
	for _, r := range rows {
		found[r.HostID] = true
		name := hostDisplayName(r.FriendlyName, r.Hostname)
		cur := parseCollectors(r.SecurityCollectors)
		next := maps.Clone(cur)
		for k, on := range in.Collectors {
			if on {
				next[k] = true
			} else {
				delete(next, k)
			}
		}
		enabled := r.SecurityEnabled
		if in.Enabled != nil {
			enabled = *in.Enabled
		}
		if enabled && len(next) == 0 {
			return nil, nil, invalidf("%s would have the watchdog on with no checks; turn on at least one check", name)
		}
		raw, err := json.Marshal(next)
		if err != nil {
			return nil, nil, err
		}
		if err := q.UpdateHostSecuritySettings(ctx, db.UpdateHostSecuritySettingsParams{
			ID: r.HostID, SecurityEnabled: enabled, SecurityCollectors: raw,
		}); err != nil {
			return nil, nil, err
		}
		if in.IntervalSet {
			if _, err := q.SetHostSecurityInterval(ctx, db.SetHostSecurityIntervalParams{IntervalS: interval, ID: r.HostID}); err != nil {
				return nil, nil, err
			}
		}
		if enabled {
			if _, err := ensureSalt(ctx, q, r.HostID); err != nil {
				return nil, nil, err
			}
		}
		after := r.SecurityIntervalS
		if in.IntervalSet {
			after = interval
		}
		host := SecurityBulkHost{
			HostID: r.HostID, Name: name, Enabled: enabled, Collectors: enabledCollectors(raw), IntervalS: after,
			BeforeEnabled: r.SecurityEnabled, BeforeCollectors: enabledCollectors(r.SecurityCollectors),
			BeforeIntervalS: r.SecurityIntervalS,
		}
		if in.Audit != nil {
			if err := insertAuditLog(ctx, q, in.Audit(host)); err != nil {
				return nil, nil, err
			}
		}
		out = append(out, host)
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, nil, err
	}
	missing := []string{}
	for _, id := range in.HostIDs {
		if !found[id] {
			missing = append(missing, id)
		}
	}
	return out, missing, nil
}

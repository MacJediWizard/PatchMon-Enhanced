package store

import (
	"context"
	"encoding/json"
	"time"

	"github.com/PatchMon/PatchMon/server-source-code/internal/ai/insights"
	"github.com/PatchMon/PatchMon/server-source-code/internal/security"
)

// Brief period limits, in hours.
const (
	BriefMinHours     = 1
	BriefDefaultHours = 24
	BriefMaxHours     = 7 * 24
)

// SecurityBrief is the watchdog picture for one period: the summary shown in
// a report and the same data shaped for an AI brief.
type SecurityBrief struct {
	Hours   int
	Since   time.Time
	Summary *FleetSecuritySummary // limited to the period and the hosts in scope
	Input   insights.BriefInput
	Names   []insights.HostName // every host, so any name in free text is aliased
}

// ClampBriefHours keeps a brief period between one hour and a week.
func ClampBriefHours(h int) int {
	if h <= 0 {
		return BriefDefaultHours
	}
	return min(max(h, BriefMinHours), BriefMaxHours)
}

// Brief returns the security picture for the last hours. scope limits it to
// some hosts; nil means every host and an empty map means none. Host counts
// and postures are current; events and incidents are those seen in the
// period, or still open.
func (s *SecurityStore) Brief(ctx context.Context, hours int, scope map[string]struct{}, now time.Time) (*SecurityBrief, error) {
	hours = ClampBriefHours(hours)
	since := now.Add(-time.Duration(hours) * time.Hour)
	sum, err := s.FleetSummary(ctx, FleetSecurityDays[0], now)
	if err != nil {
		return nil, err
	}
	in := func(id string) bool {
		if scope == nil {
			return true
		}
		_, ok := scope[id]
		return ok
	}
	anyIn := func(ids []string) bool {
		for _, id := range ids {
			if in(id) {
				return true
			}
		}
		return false
	}

	out := &FleetSecuritySummary{
		Postures: map[string]int{}, Hosts: []FleetSecurityHost{}, Events: []FleetSecurityEvent{},
		Trend: []FleetSecurityTrendRow{}, Incidents: []SecurityIncident{}, Attackers: []FleetAttacker{},
		Days: sum.Days, Bucket: sum.Bucket,
	}
	attention := 0
	for _, h := range sum.Hosts {
		if !in(h.HostID) {
			continue
		}
		out.Hosts = append(out.Hosts, h)
		out.Postures[h.Posture]++
		out.OpenEvents += h.OpenEvents
		out.CriticalEvents += h.CriticalEvents
		out.CoverageOK += h.CoverageOK
		out.CoverageTotal += h.CoverageTotal
		if needsALook(h.Posture) {
			attention++
		}
	}
	out.EnabledHosts = len(out.Hosts)
	out.TotalHosts = sum.TotalHosts
	if scope != nil {
		out.TotalHosts = len(scope)
	}
	for _, e := range sum.Events {
		if in(e.HostID) && !e.LastSeen.Before(since) {
			out.Events = append(out.Events, e)
		}
	}
	for _, i := range sum.Incidents {
		if anyIn(i.HostIDs) && (i.Status == "open" || !i.LastSeen.Before(since)) {
			out.Incidents = append(out.Incidents, i)
		}
	}
	for _, a := range sum.Attackers {
		if anyIn(a.HostIDs) {
			out.Attackers = append(out.Attackers, a)
		}
	}

	names, err := s.db.DB(ctx).Queries.ListHostNamesForAliasing(ctx)
	if err != nil {
		return nil, err
	}
	b := &SecurityBrief{Hours: hours, Since: since, Summary: out, Names: make([]insights.HostName, len(names))}
	for i, n := range names {
		b.Names[i] = insights.HostName{ID: n.ID, FriendlyName: n.FriendlyName}
		if n.Hostname != nil {
			b.Names[i].Hostname = *n.Hostname
		}
	}
	b.Input = insights.BriefInput{
		Hours: hours, WatchedHosts: out.EnabledHosts, AttentionHosts: attention, Postures: out.Postures,
		OpenEvents: out.OpenEvents, CriticalEvents: out.CriticalEvents,
	}
	for _, e := range out.Events {
		b.Input.Events = append(b.Input.Events, briefEvent(e))
	}
	for _, i := range out.Incidents {
		b.Input.Incidents = append(b.Input.Incidents, insights.Incident{
			ID: i.ID, Kind: i.Kind, Indicator: i.Indicator, HostIDs: i.HostIDs,
			Events: make([]insights.Event, i.EventCount), FirstSeen: i.FirstSeen, LastSeen: i.LastSeen, Status: i.Status,
		})
	}
	for _, a := range out.Attackers {
		b.Input.Attackers = append(b.Input.Attackers, insights.Attacker{IP: a.IP, HostIDs: a.HostIDs, Failures: a.Failures})
	}
	watched := make([]string, 0, len(out.Hosts))
	for _, h := range out.Hosts {
		watched = append(watched, h.HostID)
	}
	if b.Input.Compliance, err = ComplianceList(ctx, s.db.DB(ctx).Queries, watched); err != nil {
		return nil, err
	}
	return b, nil
}

// needsALook is true for a posture a person should look at: a raised risk,
// or a host that stopped reporting.
func needsALook(posture string) bool {
	switch posture {
	case security.PostureElevated, security.PostureHigh, security.PostureCritical, security.PostureStale:
		return true
	}
	return false
}

func briefEvent(e FleetSecurityEvent) insights.Event {
	var ev map[string]any
	if len(e.Evidence) > 0 {
		_ = json.Unmarshal(e.Evidence, &ev)
	}
	return insights.Event{
		ID: e.ID, HostID: e.HostID, Type: e.Type, Severity: e.Severity, Evidence: ev,
		FirstSeen: e.FirstSeen, LastSeen: e.LastSeen, Count: int(e.Count), Resolved: e.ResolvedAt != nil,
	}
}

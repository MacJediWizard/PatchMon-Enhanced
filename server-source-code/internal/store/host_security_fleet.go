package store

import (
	"context"
	"time"

	"github.com/PatchMon/PatchMon/server-source-code/internal/db"
	"github.com/PatchMon/PatchMon/server-source-code/internal/pgtime"
	"github.com/PatchMon/PatchMon/server-source-code/internal/security"
)

// PostureWaiting is shown for a host whose watchdog is on but that has not
// sent its first report. It is never counted as healthy.
const PostureWaiting = "WAITING"

// Summary limits.
const fleetSecurityEvents = 50

// FleetSecurityDays are the trend ranges the Insights tab offers.
var FleetSecurityDays = []int{7, 30, 90}

// FleetSecuritySummary is the Insights tab and dashboard card data.
type FleetSecuritySummary struct {
	TotalHosts     int            `json:"total_hosts"`
	EnabledHosts   int            `json:"enabled_hosts"`
	Postures       map[string]int `json:"postures"` // shown posture -> host count
	CoverageOK     int            `json:"coverage_ok"`
	CoverageTotal  int            `json:"coverage_total"`
	OpenEvents     int            `json:"open_events"`
	CriticalEvents int            `json:"critical_events"`
	// OpenBreakdown counts every open event by type and severity; Events
	// holds only the newest few.
	OpenBreakdown []SecurityOpenCount     `json:"open_breakdown"`
	Hosts         []FleetSecurityHost     `json:"hosts"`
	Events        []FleetSecurityEvent    `json:"events"`
	Trend         []FleetSecurityTrendRow `json:"trend"`
	Incidents     []SecurityIncident      `json:"incidents"` // open, then closed within the range
	Attackers     []FleetAttacker         `json:"attackers"` // failing on several hosts in the last day
	Days          int                     `json:"days"`
	Bucket        string                  `json:"bucket"` // hour or day
}

// FleetSecurityHost is one host in the summary.
type FleetSecurityHost struct {
	HostID         string     `json:"host_id"`
	Name           string     `json:"name"`
	Posture        string     `json:"posture"` // after the stale and waiting overrides
	RiskScore      *int32     `json:"risk_score"`
	Phase          string     `json:"phase,omitempty"`
	SampleCount    int        `json:"sample_count"`
	CoverageOK     int        `json:"coverage_ok"`
	CoverageTotal  int        `json:"coverage_total"`
	OpenEvents     int        `json:"open_events"`
	CriticalEvents int        `json:"critical_events"`
	LastReportAt   *time.Time `json:"last_report_at"`
	// CheckNowSupported is whether the host's agent runs check-now requests
	// (see SecurityCheckNowSupported).
	CheckNowSupported bool `json:"check_now_supported"`
	// AgentOnline is whether the agent is connected to this server. The
	// handler fills it in; the store has no view of agent connections.
	AgentOnline bool `json:"agent_online"`
	// ApiID is the agent's identity, used to look up its connection. Not sent.
	ApiID string `json:"-"`
}

// FleetSecurityEvent is one open event with its host.
type FleetSecurityEvent struct {
	SecurityEventView
	HostID   string `json:"host_id"`
	HostName string `json:"host_name"`
}

// SecurityIncident is the same problem seen on several hosts at once.
type SecurityIncident struct {
	ID         string     `json:"id"`
	Kind       string     `json:"kind"`      // see the Incident* kinds
	Indicator  string     `json:"indicator"` // what the hosts share
	HostIDs    []string   `json:"host_ids"`
	HostNames  []string   `json:"host_names"` // line up with host_ids
	EventIDs   []string   `json:"event_ids"`
	EventCount int        `json:"event_count"`
	FirstSeen  time.Time  `json:"first_seen"`
	LastSeen   time.Time  `json:"last_seen"`
	Status     string     `json:"status"` // open or resolved
	ResolvedAt *time.Time `json:"resolved_at"`
	AITitle    *string    `json:"ai_title"`   // AI-written name; nil until named
	AISummary  *string    `json:"ai_summary"` // AI-written summary; may be wrong
}

// FleetAttacker is an address that failed logins on several hosts.
type FleetAttacker struct {
	IP        string    `json:"ip"`
	HostIDs   []string  `json:"host_ids"`
	HostNames []string  `json:"host_names"` // line up with host_ids
	Failures  int64     `json:"failures"`
	FirstSeen time.Time `json:"first_seen"`
	LastSeen  time.Time `json:"last_seen"`
}

// fleetSecurityCorrelations caps incidents and attackers in the summary.
const fleetSecurityCorrelations = 50

// FleetSecurityTrendRow is one bucket of the trend.
type FleetSecurityTrendRow struct {
	Start        time.Time `json:"start"`
	MaxRisk      int32     `json:"max_risk"`
	AvgRisk      float64   `json:"avg_risk"`
	AuthFailures int32     `json:"auth_failures"`
	Events       int32     `json:"events"`
	Hosts        int32     `json:"hosts"`
}

// ScoredPostures are the postures that come with a current risk score. Other
// postures (learning, stale, waiting, not supported) show no score.
var ScoredPostures = []string{
	security.PostureHealthy, security.PostureLow, security.PostureElevated,
	security.PostureHigh, security.PostureCritical,
}

// FleetPosture is the posture shown for a host. A host that has not reported
// is WAITING, an unsupported host stays UNSUPPORTED, and a host that stopped
// reporting is STALE whatever its last score said. intervalS is the host's
// effective check interval (effective_interval_s); 0 means the default.
func FleetPosture(posture *string, lastReport time.Time, intervalS int32, now time.Time) string {
	if posture == nil {
		return PostureWaiting
	}
	if *posture == security.PostureUnsupported {
		return security.PostureUnsupported
	}
	if security.IsStale(lastReport, SecurityInterval(intervalS), now) {
		return security.PostureStale
	}
	return *posture
}

// fleetCoverage counts a host's working checks out of the checks turned on.
// Only a current report counts: a waiting or stale host has none working as
// far as PatchMon knows.
func fleetCoverage(posture string, enabled, reportOK, reportTotal int) (ok, total int) {
	total = enabled
	if total == 0 {
		total = reportTotal
	}
	if posture == PostureWaiting || posture == security.PostureStale {
		return 0, total
	}
	return min(reportOK, total), total
}

func hostDisplayName(friendly string, hostname *string) string {
	if friendly != "" {
		return friendly
	}
	if hostname != nil {
		return *hostname
	}
	return ""
}

// FleetSummary returns the security picture across every host. days must be
// one of FleetSecurityDays; 7 days is shown by hour, longer ranges by day.
func (s *SecurityStore) FleetSummary(ctx context.Context, days int, now time.Time) (*FleetSecuritySummary, error) {
	q := s.db.DB(ctx).Queries
	bucket := "day"
	if days <= 7 {
		bucket = "hour"
	}
	out := &FleetSecuritySummary{
		Postures:  map[string]int{},
		Hosts:     []FleetSecurityHost{},
		Events:    []FleetSecurityEvent{},
		Trend:     []FleetSecurityTrendRow{},
		Incidents: []SecurityIncident{},
		Attackers: []FleetAttacker{},
		Days:      days,
		Bucket:    bucket,
	}

	counts, err := q.CountHostsBySecurityEnabled(ctx)
	if err != nil {
		return nil, err
	}
	out.TotalHosts, out.EnabledHosts = int(counts.Total), int(counts.Enabled)

	hosts, err := q.ListFleetSecurityHosts(ctx)
	if err != nil {
		return nil, err
	}
	for _, h := range hosts {
		posture := FleetPosture(h.Posture, h.LastReportAt.Time, h.EffectiveIntervalS, now)
		enabled := 0
		for _, on := range parseCollectors(h.SecurityCollectors) {
			if on {
				enabled++
			}
		}
		ok, total := fleetCoverage(posture, enabled, int(h.CoverageOk), int(h.CoverageTotal))
		view := FleetSecurityHost{
			HostID: h.HostID, Name: hostDisplayName(h.FriendlyName, h.Hostname), Posture: posture,
			RiskScore: h.RiskScore, CoverageOK: ok, CoverageTotal: total,
			OpenEvents: int(h.OpenEvents), CriticalEvents: int(h.CriticalEvents),
			LastReportAt:      pgTimePtr(h.LastReportAt),
			CheckNowSupported: SecurityCheckNowSupported(h.AgentVersion),
			ApiID:             h.ApiID,
		}
		if h.Phase != nil {
			view.Phase = *h.Phase
		}
		if h.SampleCount != nil {
			view.SampleCount = int(*h.SampleCount)
		}
		out.Hosts = append(out.Hosts, view)
		out.Postures[posture]++
		out.CoverageOK += ok
		out.CoverageTotal += total
		out.OpenEvents += view.OpenEvents
		out.CriticalEvents += view.CriticalEvents
	}

	breakdown, err := q.CountFleetOpenSecurityEvents(ctx)
	if err != nil {
		return nil, err
	}
	out.OpenBreakdown = make([]SecurityOpenCount, 0, len(breakdown))
	for _, c := range breakdown {
		out.OpenBreakdown = append(out.OpenBreakdown, SecurityOpenCount{Type: c.Type, Severity: c.Severity, Events: int(c.Events)})
	}

	events, err := q.ListFleetOpenSecurityEvents(ctx, fleetSecurityEvents)
	if err != nil {
		return nil, err
	}
	for _, e := range events {
		out.Events = append(out.Events, FleetSecurityEvent{
			SecurityEventView: SecurityEventView{
				ID: e.ID, Type: e.Type, Severity: e.Severity, Evidence: rawOrEmpty(e.Evidence),
				FirstSeen: e.FirstSeen.Time, LastSeen: e.LastSeen.Time, Count: e.Count,
				Acceptable: acceptableEvent(e.Type, e.Evidence),
			},
			HostID: e.HostID, HostName: hostDisplayName(e.FriendlyName, e.Hostname),
		})
	}

	since := now.Add(-time.Duration(days) * 24 * time.Hour).Truncate(time.Hour)
	trend, err := q.ListFleetSecurityTrend(ctx, db.ListFleetSecurityTrendParams{Bucket: bucket, Since: pgtime.From(since)})
	if err != nil {
		return nil, err
	}
	for _, t := range trend {
		out.Trend = append(out.Trend, FleetSecurityTrendRow{
			Start: t.BucketStart.Time, MaxRisk: t.MaxRisk, AvgRisk: t.AvgRisk,
			AuthFailures: t.AuthFailures, Events: t.Events, Hosts: t.Hosts,
		})
	}

	incidents, err := q.ListSecurityIncidents(ctx, db.ListSecurityIncidentsParams{
		ResolvedSince: pgtime.From(since), RowLimit: fleetSecurityCorrelations,
	})
	if err != nil {
		return nil, err
	}
	for _, i := range incidents {
		out.Incidents = append(out.Incidents, SecurityIncident{
			ID: i.ID, Kind: i.Kind, Indicator: i.Indicator, HostIDs: i.HostIds, HostNames: i.HostNames,
			EventIDs: nonNilStrings(i.EventIds), EventCount: len(i.EventIds), FirstSeen: i.FirstSeen.Time, LastSeen: i.LastSeen.Time,
			Status: i.Status, ResolvedAt: pgTimePtr(i.ResolvedAt), AITitle: i.AiTitle, AISummary: i.AiSummary,
		})
	}

	attackers, err := q.ListFleetAttackers(ctx, db.ListFleetAttackersParams{
		Since: pgtime.From(now.Add(-FleetAttackerWindow)), MinHosts: FleetAttackerMinHosts, RowLimit: fleetSecurityCorrelations,
	})
	if err != nil {
		return nil, err
	}
	for _, a := range attackers {
		out.Attackers = append(out.Attackers, FleetAttacker{
			IP: a.Ip, HostIDs: a.HostIds, HostNames: a.HostNames, Failures: a.Failures,
			FirstSeen: a.FirstSeen.Time, LastSeen: a.LastSeen.Time,
		})
	}
	return out, nil
}

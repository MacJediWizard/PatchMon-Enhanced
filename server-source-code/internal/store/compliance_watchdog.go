package store

import (
	"cmp"
	"context"
	"slices"
	"time"

	"github.com/PatchMon/PatchMon/server-source-code/internal/compliancemap"
	"github.com/PatchMon/PatchMon/server-source-code/internal/db"
	"github.com/jackc/pgx/v5/pgtype"
)

// WatchdogHostEvidence is one host's findings for one watchdog signal.
type WatchdogHostEvidence struct {
	HostID       string
	FriendlyName string
	Hostname     *string
	Open         int        // events still open (always 0 for factors)
	Total        int        // events open or seen in the window; 1 for a factor
	LastSeen     *time.Time // newest event, or the report carrying the factor
}

// WatchdogSignalEvidence is what the security watchdog found for one signal,
// host by host, newest first.
type WatchdogSignalEvidence struct {
	Open     int
	Total    int
	LastSeen *time.Time
	Hosts    []WatchdogHostEvidence
}

// WatchdogEvidence is the watchdog's findings for the mapped signals, keyed
// by WatchdogKey.
type WatchdogEvidence struct {
	WatchedHosts int
	Since        time.Time
	Signals      map[string]WatchdogSignalEvidence
}

// WatchdogKey is the Signals key for a signal.
func WatchdogKey(kind, code string) string { return kind + "/" + code }

// LoadWatchdogEvidence collects the watchdog findings behind the framework
// pages: per mapped signal, events still open or seen since since, and hosts
// whose latest score carries a mapped factor. Only hosts with the watchdog on
// count. hostID narrows it to one host.
func (s *ComplianceStore) LoadWatchdogEvidence(ctx context.Context, hostID *string, since time.Time) (*WatchdogEvidence, error) {
	q := s.db.DB(ctx).Queries
	var events, factors []string
	for _, sig := range compliancemap.WatchdogSignals() {
		if sig.Kind == compliancemap.SignalEvent {
			events = append(events, sig.Code)
		} else {
			factors = append(factors, sig.Code)
		}
	}
	watched, err := q.CountWatchedHosts(ctx, hostID)
	if err != nil {
		return nil, err
	}
	out := &WatchdogEvidence{WatchedHosts: int(watched), Since: since, Signals: map[string]WatchdogSignalEvidence{}}
	if watched == 0 {
		return out, nil
	}
	evRows, err := q.ListWatchdogEvidenceEvents(ctx, db.ListWatchdogEvidenceEventsParams{
		Types: events, Since: pgtype.Timestamp{Time: since.UTC(), Valid: true}, HostID: hostID,
	})
	if err != nil {
		return nil, err
	}
	for _, r := range evRows {
		out.add(WatchdogKey(compliancemap.SignalEvent, r.Type), WatchdogHostEvidence{
			HostID: r.HostID, FriendlyName: r.FriendlyName, Hostname: r.Hostname,
			Open: int(r.Open), Total: int(r.Total), LastSeen: pgTimePtr(r.LastSeen),
		})
	}
	fRows, err := q.ListWatchdogEvidenceFactors(ctx, db.ListWatchdogEvidenceFactorsParams{Codes: factors, HostID: hostID})
	if err != nil {
		return nil, err
	}
	for _, r := range fRows {
		out.add(WatchdogKey(compliancemap.SignalFactor, r.Code), WatchdogHostEvidence{
			HostID: r.HostID, FriendlyName: r.FriendlyName, Hostname: r.Hostname,
			Total: 1, LastSeen: pgTimePtr(r.LastReportAt),
		})
	}
	for k, v := range out.Signals {
		slices.SortFunc(v.Hosts, func(a, b WatchdogHostEvidence) int {
			if c := cmp.Compare(timeOrZero(b.LastSeen).UnixNano(), timeOrZero(a.LastSeen).UnixNano()); c != 0 {
				return c
			}
			return cmp.Compare(a.HostID, b.HostID)
		})
		out.Signals[k] = v
	}
	return out, nil
}

func (e *WatchdogEvidence) add(key string, h WatchdogHostEvidence) {
	v := e.Signals[key]
	v.Open += h.Open
	v.Total += h.Total
	if h.LastSeen != nil && (v.LastSeen == nil || h.LastSeen.After(*v.LastSeen)) {
		v.LastSeen = h.LastSeen
	}
	v.Hosts = append(v.Hosts, h)
	e.Signals[key] = v
}

func timeOrZero(t *time.Time) time.Time {
	if t == nil {
		return time.Time{}
	}
	return *t
}

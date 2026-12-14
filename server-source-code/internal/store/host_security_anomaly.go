package store

import (
	"context"
	"maps"
	"strings"

	"github.com/PatchMon/PatchMon/server-source-code/internal/db"
	"github.com/PatchMon/PatchMon/server-source-code/internal/security"
)

// anomalyEvent is the event a surge or audit anomaly check opens, and the
// check its data comes from.
type anomalyEvent struct {
	eventType, collector string
}

// securityAnomalyEvents maps each security.AnomalyChecks key to its event.
// These close by hysteresis (anomalyClearReports normal reports in a row),
// not by resolveQuietEvents, so they are kept out of securityEventSources.
var securityAnomalyEvents = map[string]anomalyEvent{
	security.AnomalyProcessSurge:                           {"process_surge", CollectorProcesses},
	security.AnomalyConnectionSurge:                        {"connection_surge", CollectorConnections},
	security.AnomalyAuditPrefix + security.AuditFileAccess: {"audit_anomaly", CollectorFileAccess},
	security.AnomalyAuditPrefix + security.AuditPrivescSu:  {"audit_anomaly", CollectorPrivesc},
	security.AnomalyAuditPrefix + security.AuditMacDenials: {"audit_anomaly", CollectorMacDenials},
}

// anomalyClearReports is how many normal reports in a row close a surge or
// audit anomaly event, so a value hovering at the threshold does not flap.
const anomalyClearReports = 2

func anomalyConditionKey(hostID, key string) string { return "anom:" + hostID + ":" + key }

// anomalyEvidence is what the event shows: the value now and the usual.
func anomalyEvidence(in security.Input, key string) map[string]any {
	var m security.Metric
	switch key {
	case security.AnomalyProcessSurge:
		m = *in.Processes
	case security.AnomalyConnectionSurge:
		m = *in.Connections
	default:
		metric := strings.TrimPrefix(key, security.AnomalyAuditPrefix)
		m = in.Audit[metric]
		return map[string]any{"metric": metric, "count": m.Value, "baseline": m.Stats.Mu()}
	}
	return map[string]any{"count": m.Value, "baseline": m.Stats.Mu()}
}

// stepAnomalies applies one report to the surge and audit anomaly alert
// state. It returns the events to open (or repeat), the condition keys to
// resolve, and the next state. A check this report could not run keeps its
// state; a check the operator turned off closes at once.
func stepAnomalies(hostID string, in security.Input, factors []security.Factor, enabled map[string]bool,
	prev SecurityAnomalyState) (events []secEvent, resolve []string, next SecurityAnomalyState) {
	checks := security.AnomalyChecks(in, factors)
	next = maps.Clone(prev)
	if next == nil {
		next = SecurityAnomalyState{}
	}
	for key, ae := range securityAnomalyEvents {
		mark, had := next[key]
		ck := anomalyConditionKey(hostID, key)
		holds, reported := checks[key]
		switch {
		case !enabled[ae.collector]:
			if had {
				resolve = append(resolve, ck)
				delete(next, key)
			}
		case !reported:
		case holds:
			events = append(events, secEvent{ae.eventType, "warning", ck, anomalyEvidence(in, key)})
			next[key] = SecurityAnomalyMark{Open: true}
		case mark.Open:
			mark.Below++
			if mark.Below >= anomalyClearReports {
				resolve = append(resolve, ck)
				delete(next, key)
			} else {
				next[key] = mark
			}
		}
	}
	return events, resolve, next
}

// resolveAnomalies closes the surge and audit anomaly events stepAnomalies
// chose to close.
func resolveAnomalies(ctx context.Context, q *db.Queries, hostID string, keys []string) error {
	for _, ck := range keys {
		if _, err := q.ResolveHostSecurityEvent(ctx, db.ResolveHostSecurityEventParams{HostID: hostID, ConditionKey: ck}); err != nil {
			return err
		}
	}
	return nil
}

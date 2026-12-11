package store

import (
	"cmp"
	"context"
	"encoding/json"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/PatchMon/PatchMon/server-source-code/internal/db"
	"github.com/PatchMon/PatchMon/server-source-code/internal/pgtime"
	"github.com/PatchMon/PatchMon/server-source-code/internal/security"
	"github.com/google/uuid"
)

// Correlation across hosts.
const (
	// FleetAttackerMinHosts is how many hosts one address must fail logins on,
	// within FleetAttackerWindow, to count as attacking several hosts.
	FleetAttackerMinHosts = 3
	FleetAttackerWindow   = 24 * time.Hour

	// IncidentWindow: events on different hosts are grouped when both were
	// seen within this long of the correlation run.
	IncidentWindow = 30 * time.Minute
	// IncidentQuiet: an open incident closes once none of its hosts has shown
	// the indicator for this long.
	IncidentQuiet = 24 * time.Hour

	// IncidentMinHosts is how many hosts must share an indicator to open an
	// incident.
	IncidentMinHosts = 2
)

// Incident kinds: what the hosts had in common.
const (
	IncidentSourceIP     = "source_ip"     // brute force from the same address
	IncidentTmpProgram   = "tmp_program"   // the same program (by sha256) run from a temp folder, or a known miner
	IncidentConfigChange = "config_change" // a config file changed to the same content
	IncidentListener     = "listener"      // the same new listening port and program
	IncidentSSHKey       = "ssh_key"       // the same new SSH login key (by fingerprint)
	IncidentSetuid       = "setuid"        // the same privileged program (path and sha256)
	IncidentPermChange   = "perm_change"   // the same file given the same mode and owner
)

// incidentEventTypes are the event types that can be shared across hosts.
// Of the detection events only config_perm_change is: its new mode and owner
// on one path are specific. listener_missing on several hosts is an outage
// or maintenance, mac_denial groups repeat fleet-wide after a policy or
// package update, and sensitive_file_change has no content hash, so the same
// path and program on two hosts says nothing about a shared cause.
var incidentEventTypes = []string{"brute_force", "tmp_exec", "config_drift", "new_listener", "suspicious_process",
	"ssh_key_change", "unit_change", "setuid_change", "config_perm_change"}

// incidentIndicator returns what an event could share with the same event on
// another host. ok is false when the event says too little to tell two hosts
// apart from coincidence: a temp-folder program with no hash (the same path
// on two hosts is not the same program) or evidence missing its fields.
func incidentIndicator(eventType string, evidence []byte) (kind, indicator string, ok bool) {
	var ev map[string]any
	if json.Unmarshal(evidence, &ev) != nil {
		return "", "", false
	}
	str := func(k string) string { s, _ := ev[k].(string); return s }
	switch eventType {
	case "brute_force":
		kind, indicator = IncidentSourceIP, str("ip")
	case "tmp_exec":
		kind, indicator = IncidentTmpProgram, str("sha256")
	case "suspicious_process":
		// Only patterns tied to one binary: the same file on several hosts is
		// one campaign. Shell and downloader patterns have no shared file.
		if p := str("pattern"); p == processRunningFromTmp || p == processMinerName {
			kind, indicator = IncidentTmpProgram, str("sha256")
		}
	case "config_drift":
		if p, sha := str("path"), str("sha256"); p != "" && sha != "" {
			kind, indicator = IncidentConfigChange, p+"@"+sha
		}
	case "unit_change":
		if p, sha := str("path"), str("sha256"); p != "" && sha != "" {
			kind, indicator = IncidentConfigChange, p+"@"+sha
		}
	case "setuid_change":
		if p, sha := str("path"), str("sha256"); p != "" && sha != "" {
			kind, indicator = IncidentSetuid, p+"@"+sha
		}
	case "config_perm_change":
		// The owner may name a person, so only its hash is shared.
		if p, mode, owner := str("path"), str("mode"), str("owner"); p != "" && (mode != "" || owner != "") {
			kind, indicator = IncidentPermChange, p+"@"+mode+":"+h16(owner)
		}
	case "ssh_key_change":
		// Users are salted per host, so the fingerprints are what hosts share.
		// Entries with no key (unreadable lines, principals) do not correlate.
		keys, _ := ev["keys"].([]any)
		var fps []string
		for _, k := range keys {
			if m, ok := k.(map[string]any); ok {
				if fp, _ := m["fp"].(string); fp != "" {
					fps = append(fps, fp)
				}
			}
		}
		switch len(fps) {
		case 0:
		case 1:
			kind, indicator = IncidentSSHKey, fps[0]
		default:
			slices.Sort(fps)
			kind, indicator = IncidentSSHKey, h16(strings.Join(fps, "\n"))
		}
	case "new_listener":
		port, _ := ev["port"].(float64)
		proto := str("proto")
		if proto == "" || port < 1 {
			return "", "", false
		}
		l := security.Listener{Proto: proto, Port: int(port), Proc: str("proc"), Addr: str("addr")}
		kind, indicator = IncidentListener, l.Key()
		if key := l.BaselineKey(); key != l.Key() {
			// Random ports differ by host; the same program is what matches.
			indicator = key
		} else if l.Proc != "" {
			indicator += " " + l.Proc
		}
	}
	if kind == "" || indicator == "" {
		return "", "", false
	}
	return kind, indicator, true
}

type incidentGroup struct {
	kind, indicator string
	hosts           map[string]bool
	events          []string
	first, last     time.Time
}

// CorrelationResult says what one correlation run changed.
type CorrelationResult struct {
	Opened   int // new incidents
	Updated  int // open incidents that gained a host or event, or were seen again
	Resolved int // incidents closed after IncidentQuiet without their indicator
}

// CorrelateSecurityIncidents groups open watchdog events that two or more
// hosts share into incidents, keeps open incidents alive while any of their
// hosts still shows the indicator, and closes incidents gone quiet. It is
// deterministic: the same events always give the same incidents.
func CorrelateSecurityIncidents(ctx context.Context, q *db.Queries, now time.Time) (CorrelationResult, error) {
	var res CorrelationResult
	rows, err := q.ListOpenSecurityEventsSince(ctx, db.ListOpenSecurityEventsSinceParams{
		Since: pgtime.From(now.Add(-IncidentWindow)), Types: incidentEventTypes,
	})
	if err != nil {
		return res, err
	}
	groups := map[[2]string]*incidentGroup{}
	for _, r := range rows {
		kind, ind, ok := incidentIndicator(r.Type, r.Evidence)
		if !ok {
			continue
		}
		k := [2]string{kind, ind}
		g := groups[k]
		if g == nil {
			g = &incidentGroup{kind: kind, indicator: ind, hosts: map[string]bool{}, first: r.FirstSeen.Time, last: r.LastSeen.Time}
			groups[k] = g
		}
		g.hosts[r.HostID] = true
		g.events = append(g.events, r.ID)
		if r.FirstSeen.Time.Before(g.first) {
			g.first = r.FirstSeen.Time
		}
		if r.LastSeen.Time.After(g.last) {
			g.last = r.LastSeen.Time
		}
	}

	keys := slices.SortedFunc(maps.Keys(groups), func(a, b [2]string) int {
		return cmp.Or(cmp.Compare(a[0], b[0]), cmp.Compare(a[1], b[1]))
	})
	for _, k := range keys {
		g := groups[k]
		hosts := slices.Sorted(maps.Keys(g.hosts))
		slices.Sort(g.events)
		if len(hosts) >= IncidentMinHosts {
			row, err := q.UpsertSecurityIncident(ctx, db.UpsertSecurityIncidentParams{
				ID: uuid.NewString(), Kind: g.kind, Indicator: g.indicator,
				HostIds: hosts, EventIds: g.events,
				FirstSeen: pgtime.From(g.first), LastSeen: pgtime.From(g.last),
			})
			if err != nil {
				return res, err
			}
			if row.Inserted {
				res.Opened++
			} else {
				res.Updated++
			}
			continue
		}
		n, err := q.TouchOpenSecurityIncident(ctx, db.TouchOpenSecurityIncidentParams{
			Kind: g.kind, Indicator: g.indicator, HostIds: hosts, EventIds: g.events, LastSeen: pgtime.From(g.last),
		})
		if err != nil {
			return res, err
		}
		res.Updated += int(n)
	}

	n, err := q.ResolveQuietSecurityIncidents(ctx, db.ResolveQuietSecurityIncidentsParams{
		Now: pgtime.From(now), Before: pgtime.From(now.Add(-IncidentQuiet)),
	})
	if err != nil {
		return res, err
	}
	res.Resolved = int(n)
	return res, nil
}

// recordAttackSources stores the addresses that failed logins in this report
// and returns those that have now failed on FleetAttackerMinHosts or more
// hosts within FleetAttackerWindow, for the FLEET_ATTACKER factor.
func recordAttackSources(ctx context.Context, q *db.Queries, hostID string, sources map[string]int, now time.Time) (map[string]bool, error) {
	if len(sources) == 0 {
		return nil, nil
	}
	ips := slices.Sorted(maps.Keys(sources))
	for _, ip := range ips {
		if err := q.UpsertHostSecurityAttackIP(ctx, db.UpsertHostSecurityAttackIPParams{
			Ip: ip, HostID: hostID, Seen: pgtime.From(now), Failures: int64(sources[ip]),
			RestartBefore: pgtime.From(now.Add(-FleetAttackerWindow)),
		}); err != nil {
			return nil, err
		}
	}
	fleet, err := q.ListFleetAttackerIPsAmong(ctx, db.ListFleetAttackerIPsAmongParams{
		Ips: ips, Since: pgtime.From(now.Add(-FleetAttackerWindow)), MinHosts: FleetAttackerMinHosts,
	})
	if err != nil {
		return nil, err
	}
	out := make(map[string]bool, len(fleet))
	for _, ip := range fleet {
		out[ip] = true
	}
	return out, nil
}

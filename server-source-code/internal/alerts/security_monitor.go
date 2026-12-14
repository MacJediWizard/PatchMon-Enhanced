package alerts

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"slices"
	"strings"
	"time"

	"github.com/PatchMon/PatchMon/server-source-code/internal/database"
	"github.com/PatchMon/PatchMon/server-source-code/internal/db"
	"github.com/PatchMon/PatchMon/server-source-code/internal/notifications"
	"github.com/PatchMon/PatchMon/server-source-code/internal/pgtime"
	"github.com/PatchMon/PatchMon/server-source-code/internal/security"
	"github.com/PatchMon/PatchMon/server-source-code/internal/store"
	"github.com/jackc/pgx/v5"
)

// SecurityReferenceType marks notifications about one security watchdog
// condition. The reference id is the condition key, so two conditions on the
// same host (two attacking addresses, say) never merge or cancel each other.
const SecurityReferenceType = "host_security"

// securityCondition is one thing that is currently wrong on one host, or
// for a check across hosts, on several (hostIDs set, hostID empty).
type securityCondition struct {
	ref      string // condition key, unique across hosts
	hostID   string
	hostIDs  []string
	hostName string // for several hosts, their names in one line
	severity string // empty: the alert type's configured severity
	title    string
	message  string
	meta     map[string]interface{}
	hold     bool // keep the condition but send no reminders (the host is down or stale)
}

// securityData is what the checks read, loaded once per run.
type securityData struct {
	events   []db.ListOpenHostSecurityEventsForAlertsRow
	hosts    []db.ListHostSecurityMonitorRowsRow
	hostDown map[string]bool
	now      time.Time
	tuning   security.Tuning // the admin's score bands; zero means the defaults

	attackers []db.ListFleetAttackersRow
	incidents []db.ListSecurityIncidentsRow // open only
}

type securityCheck struct {
	alertType       string
	resolvedType    string
	label           string // plain words for titles, e.g. "Brute-force login attempts"
	defaultSeverity string
	eventType       string // host_security_events type it mirrors; empty for state checks
	fleet           bool   // reads attackers and incidents across hosts
	conditions      func(securityData, map[string]activeSecurityAlert) []securityCondition
	resolvedReason  string
}

var securityChecks = []securityCheck{
	eventCheck("brute_force", "warning", "Brute-force login attempts", "No more failed logins from that address",
		func(host string, ev evidence) (string, string) {
			return fmt.Sprintf("Brute-force login attempts on %s from %s", host, ev.str("ip")),
				fmt.Sprintf("%s failed logins from %s on %s in one report.", ev.num("failures"), ev.str("ip"), host)
		}),
	eventCheck("tmp_exec", "critical", "Program run from a temp folder", "No new runs for 24 hours",
		func(host string, ev evidence) (string, string) {
			msg := fmt.Sprintf("%s ran from a temporary folder on %s.", ev.str("path"), host)
			if sha, ok := ev["sha256"].(string); ok && sha != "" {
				msg += " sha256 " + sha + "."
			}
			return fmt.Sprintf("Program run from a temp folder on %s", host), msg
		}),
	eventCheck("password_change", "warning", "Password file changed", "No new change for 24 hours",
		func(host string, ev evidence) (string, string) {
			return fmt.Sprintf("Password file changed on %s", host),
				fmt.Sprintf("%s changed on %s outside a package update.", ev.str("path"), host)
		}),
	eventCheck("new_listener", "warning", "New listening port", "The port is closed or now expected",
		func(host string, ev evidence) (string, string) {
			proc := ev.str("proc")
			if proc == "" {
				proc = "A program"
			}
			return fmt.Sprintf("New listening port %s/%s on %s", ev.str("proto"), ev.num("port"), host),
				fmt.Sprintf("%s is listening on %s port %s (%s) on %s, which this host has not done before.", proc, ev.str("proto"), ev.num("port"), ev.str("addr"), host)
		}),
	eventCheck("new_auth_source", "informational", "Login from a new address", "No new logins from that address",
		func(host string, ev evidence) (string, string) {
			return fmt.Sprintf("Login from a new address on %s", host),
				fmt.Sprintf("Someone logged in to %s from %s, an address this host has not seen before.", host, ev.str("ip"))
		}),
	eventCheck("config_drift", "warning", "Config file changed", "The file is back to a known version",
		func(host string, ev evidence) (string, string) {
			return fmt.Sprintf("Config file changed on %s", host),
				fmt.Sprintf("%s changed on %s outside a package update.", ev.str("path"), host)
		}),
	eventCheckWithSeverity("suspicious_process", "critical", "Suspicious program", "The program stopped running and a day passed",
		suspiciousProcessText),
	eventCheck("privesc_anomaly", "warning", "Unusual sudo or su use", "sudo and su use is back to normal",
		func(host string, ev evidence) (string, string) {
			return fmt.Sprintf("Unusual sudo or su use on %s", host),
				fmt.Sprintf("sudo, su or pkexec ran %s times on %s in one report; it usually runs about %s times.", ev.num("count"), host, ev.num("baseline"))
		}),
	eventCheck("process_surge", "warning", "Unusual number of processes", "The number of processes is back to normal",
		func(host string, ev evidence) (string, string) {
			return fmt.Sprintf("Unusual number of processes on %s", host),
				fmt.Sprintf("%s processes are running on %s; it usually runs about %s.", ev.num("count"), host, ev.about("baseline"))
		}),
	eventCheck("connection_surge", "warning", "Unusual number of connections", "The number of connections is back to normal",
		func(host string, ev evidence) (string, string) {
			return fmt.Sprintf("Unusual number of connections on %s", host),
				fmt.Sprintf("%s has %s connections open; it usually has about %s.", host, ev.num("count"), ev.about("baseline"))
		}),
	eventCheck("audit_anomaly", "warning", "Unusual audit activity", "Audit activity is back to normal", auditAnomalyText),
	eventCheck("config_world_writable", "warning", "Config file anyone can change", "The file is no longer writable by everyone",
		func(host string, ev evidence) (string, string) {
			return fmt.Sprintf("Config file anyone can change on %s", host),
				fmt.Sprintf("%s on %s has mode %s, so any user or program on the host can change it. Remove write access for others (chmod o-w).", ev.str("path"), host, ev.str("mode"))
		}),
	eventCheck("attacker_contact", "critical", "Connection to an attacking address", "The connection to that address ended",
		func(host string, ev evidence) (string, string) {
			return fmt.Sprintf("%s connected to an attacking address", host),
				fmt.Sprintf("%s on %s has a connection open to %s port %s. That address has tried to log in to your hosts and failed, so this host may be under its control.",
					connectionProgram(ev), host, ev.str("ip"), ev.num("port"))
		}),
	eventCheck("new_outbound", "warning", "New outbound connection", "The program stopped connecting there",
		func(host string, ev evidence) (string, string) {
			return fmt.Sprintf("New outbound connection from %s", host),
				fmt.Sprintf("%s on %s connected to %s port %s, a port it has not used before.", connectionProgram(ev), host, ev.str("ip"), ev.num("port"))
		}),
	eventCheckWithSeverity("ssh_key_change", "warning", "New SSH key", "The key was removed or accepted", sshKeyText),
	eventCheck("unit_change", "warning", "systemd unit changed", "The unit is back to a known version",
		func(host string, ev evidence) (string, string) {
			title := fmt.Sprintf("systemd unit changed on %s", host)
			if link := ev.opt("link"); link != "" {
				return title, fmt.Sprintf("%s on %s now points to %s (enabled or masked outside a package update).", ev.str("path"), host, link)
			}
			return title, fmt.Sprintf("%s changed on %s outside a package update.", ev.str("path"), host)
		}),
	eventCheck("new_kernel_module", "warning", "New kernel module", "The module was unloaded or accepted",
		func(host string, ev evidence) (string, string) {
			return fmt.Sprintf("New kernel module on %s", host),
				fmt.Sprintf("%s (%s: out-of-tree/unsigned) was loaded on %s; this host has not loaded it before.", ev.str("module"), ev.str("taint"), host)
		}),
	eventCheck("kernel_taint", "warning", "Hidden kernel module", "The host rebooted or the taint was accepted",
		func(host string, ev evidence) (string, string) {
			return fmt.Sprintf("Kernel taint with no visible module on %s", host),
				fmt.Sprintf("The kernel on %s is tainted (%s) but no loaded module accounts for it; a module may be hiding itself.", host, ev.str("flags"))
		}),
	eventCheckWithSeverity("setuid_change", "critical", "Setuid program added or changed", "The file is back to a known version",
		func(host string, ev evidence) (string, string) {
			title := fmt.Sprintf("Privileged program changed on %s", host)
			if isNew, _ := ev["new"].(bool); isNew {
				mode := ev.str("mode")
				if caps := ev.opt("caps"); caps != "" {
					mode += ", capabilities " + caps
				}
				return title, fmt.Sprintf("%s on %s is a new program that runs with elevated rights (mode %s).", ev.str("path"), host, mode)
			}
			return title, fmt.Sprintf("%s on %s changed outside a package update and runs with elevated rights.", ev.str("path"), host)
		}),
	eventCheck("listener_missing", "warning", "Expected port not listening", "The port is listening again or no longer expected",
		func(host string, ev evidence) (string, string) {
			proc := ev.opt("proc")
			if proc == "" {
				proc = "the program that used it"
			}
			return fmt.Sprintf("Expected port %s/%s not listening on %s", ev.str("proto"), ev.num("port"), host),
				fmt.Sprintf("%s port %s on %s has not been listening for %s reports in a row (last opened by %s). The service may have stopped or been replaced.",
					ev.str("proto"), ev.num("port"), host, ev.num("misses"), proc)
		}),
	eventCheck("mac_denial", "warning", "Security module denial", "No new denial for 24 hours",
		func(host string, ev evidence) (string, string) {
			lsm := ev.str("lsm")
			switch lsm {
			case "selinux":
				lsm = "SELinux"
			case "apparmor":
				lsm = "AppArmor"
			}
			msg := fmt.Sprintf("%s on %s denied %s (%s) by %s under profile %s, %s time(s) in one report.",
				lsm, host, ev.str("op"), ev.opt("denied"), ev.str("comm"), ev.str("profile"), ev.num("count"))
			if t := ev.opt("target"); t != "" {
				msg += " Target: " + t + "."
			}
			if m := ev.opt("mode"); m == "permissive" || m == "complain" {
				msg += " The module is in " + m + " mode, so the action was logged but not blocked."
			}
			return fmt.Sprintf("%s denial on %s", lsm, host), msg
		}),
	eventCheck("config_perm_change", "warning", "File permissions changed", "The file is back to a known mode and owner",
		func(host string, ev evidence) (string, string) {
			title := fmt.Sprintf("File permissions changed on %s", host)
			if ww, _ := ev["world_writable"].(bool); ww {
				return title, fmt.Sprintf("%s on %s became writable by everyone (mode %s, was %s). Remove write access for others (chmod o-w).",
					ev.str("path"), host, ev.str("mode"), ev.opt("mode_before"))
			}
			return title, fmt.Sprintf("%s on %s changed mode or owner without a content change: mode %s to %s, owner %s to %s.",
				ev.str("path"), host, ev.opt("mode_before"), ev.str("mode"), ev.opt("owner_before"), ev.opt("owner"))
		}),
	eventCheck("sensitive_file_change", "warning", "Sensitive file changed", "No new change for 24 hours",
		func(host string, ev evidence) (string, string) {
			what := "was written to"
			if ev.opt("op") == "attr" {
				what = "had its permissions or owner changed"
			}
			by := ev.opt("exe")
			if by == "" {
				by = "an unknown program"
			}
			more := ""
			if n, _ := ev["files"].(float64); n > 1 {
				more = fmt.Sprintf(", along with %d other watched file(s)", int(n)-1)
			}
			return fmt.Sprintf("Sensitive file changed on %s", host),
				fmt.Sprintf("%s on %s %s by %s (%s time(s) in one report)%s.", ev.str("path"), host, what, by, ev.num("count"), more)
		}),
	{
		alertType: "security_risk_high", resolvedType: "security_risk_high_resolved",
		label: "High security risk", defaultSeverity: "warning",
		conditions:     riskHighConditions,
		resolvedReason: "Risk score fell back below the clear level",
	},
	{
		alertType: "security_report_stale", resolvedType: "security_report_stale_resolved",
		label: "Security reports stopped", defaultSeverity: "warning",
		conditions:     staleConditions,
		resolvedReason: "Security reports arrived again",
	},
	{
		alertType: "security_collector_degraded", resolvedType: "security_collector_degraded_resolved",
		label: "Security check not working", defaultSeverity: "informational",
		conditions:     degradedConditions,
		resolvedReason: "The check is working again",
	},
	{
		alertType: "security_fleet_attacker", resolvedType: "security_fleet_attacker_resolved",
		label: "Address attacking several hosts", defaultSeverity: "warning", fleet: true,
		conditions:     fleetAttackerConditions,
		resolvedReason: "No failed logins from that address on several hosts for 24 hours",
	},
	{
		alertType: "security_incident", resolvedType: "security_incident_resolved",
		label: "Same problem on several hosts", defaultSeverity: "warning", fleet: true,
		conditions:     incidentConditions,
		resolvedReason: "None of the hosts has shown it for 24 hours",
	},
}

func init() {
	for _, chk := range securityChecks {
		notifications.RegisterCancelPair(chk.resolvedType, chk.alertType)
	}
}

// SecurityAlertTypes lists the alert types the security monitor raises.
func SecurityAlertTypes() []string {
	out := make([]string, len(securityChecks))
	for i, chk := range securityChecks {
		out[i] = chk.alertType
	}
	return out
}

// eventCheck builds a check that raises one alert per open watchdog event,
// at the alert type's configured severity.
func eventCheck(eventType, severity, label, resolvedReason string, text func(host string, ev evidence) (string, string)) securityCheck {
	return newEventCheck(eventType, severity, label, resolvedReason, false, text)
}

// eventCheckWithSeverity is eventCheck for event types whose events carry
// their own severity (a web shell is critical, a cron download a warning):
// each alert takes its event's severity instead of the configured one.
func eventCheckWithSeverity(eventType, severity, label, resolvedReason string, text func(host string, ev evidence) (string, string)) securityCheck {
	return newEventCheck(eventType, severity, label, resolvedReason, true, text)
}

func newEventCheck(eventType, severity, label, resolvedReason string, perEvent bool, text func(host string, ev evidence) (string, string)) securityCheck {
	return securityCheck{
		alertType:       "security_" + eventType,
		resolvedType:    "security_" + eventType + "_resolved",
		label:           label,
		defaultSeverity: severity,
		eventType:       eventType,
		resolvedReason:  resolvedReason,
		conditions: func(data securityData, _ map[string]activeSecurityAlert) []securityCondition {
			var out []securityCondition
			for _, e := range data.events {
				if e.Type != eventType {
					continue
				}
				host := displayName(e.FriendlyName, e.Hostname, e.HostID)
				ev := parseEvidence(e.Evidence)
				title, msg := text(host, ev)
				if e.Count > 1 {
					msg += fmt.Sprintf(" Seen in %d reports since %s.", e.Count, e.FirstSeen.Time.UTC().Format(time.RFC3339))
				}
				sev := ""
				if perEvent {
					sev = eventAlertSeverity(e.Severity)
				}
				out = append(out, securityCondition{
					ref: e.ConditionKey, hostID: e.HostID, hostName: host, severity: sev, title: title, message: msg,
					meta: map[string]interface{}{
						"event_id": e.ID, "event_type": e.Type, "evidence": map[string]interface{}(ev),
						"first_seen": e.FirstSeen.Time.UTC().Format(time.RFC3339), "count": e.Count,
					},
				})
			}
			return out
		},
	}
}

// eventAlertSeverity maps a watchdog event severity to an alert severity;
// empty for anything unknown, so the configured severity is used.
func eventAlertSeverity(sev string) string {
	switch sev {
	case "critical", "error", "warning":
		return sev
	case "info", "informational":
		return "informational"
	}
	return ""
}

// sshKeyText describes an ssh_key_change event: a CA, a symlink, a file too
// large to read, or new login entries for one user.
func sshKeyText(host string, ev evidence) (string, string) {
	title := fmt.Sprintf("New SSH key on %s", host)
	path := ev.str("path")
	var shown []string
	keys, _ := ev["keys"].([]interface{})
	for _, k := range keys {
		if m, ok := k.(map[string]interface{}); ok {
			t, _ := m["type"].(string)
			fp, _ := m["fp"].(string)
			shown = append(shown, strings.TrimSpace(t+" "+fp))
		}
	}
	switch {
	case ev.str("scope") == "ca":
		return title, fmt.Sprintf("A new trusted SSH certificate authority (%s) was added on %s; any certificate it signs can log in.", strings.Join(shown, ", "), host)
	case ev.opt("link_target") != "":
		return title, fmt.Sprintf("%s on %s is a symlink to %s; sshd will read whatever it points to.", path, host, ev.str("link_target"))
	case ev["big"] == true:
		return title, fmt.Sprintf("%s on %s is too large to check.", path, host)
	}
	accept, _ := ev["accept"].([]interface{})
	n := len(accept)
	entries := "entries"
	if n == 1 {
		entries = "entry"
	}
	what := strings.Join(shown, ", ")
	if what == "" {
		what = "unreadable lines or principals"
	}
	return title, fmt.Sprintf("%d new login %s for %s in %s on %s: %s.", n, entries, ev.str("user"), path, host, what)
}

// suspiciousProcessPatterns names each process_tree pattern in plain words.
var suspiciousProcessPatterns = map[string]string{
	"web_shell":        "Web server started a shell",
	"db_shell":         "Database started a shell",
	"cron_downloader":  "Scheduled job downloading",
	"miner_name":       "Known crypto-miner",
	"running_from_tmp": "Running from a temp folder",
	"deleted_exe":      "Running a deleted program",
	"shell_surge":      "Unusual number of shells",
}

func suspiciousProcessText(host string, ev evidence) (string, string) {
	title := fmt.Sprintf("Suspicious program on %s", host)
	pattern, _ := ev["pattern"].(string)
	label, ok := suspiciousProcessPatterns[pattern]
	if !ok {
		label = "Suspicious program"
	}
	if pattern == "shell_surge" {
		return title, fmt.Sprintf("%s shells are running on %s; it usually runs about %s (%s).", ev.num("count"), host, ev.num("baseline"), label)
	}
	name := ev.str("comm")
	if exe, ok := ev["exe"].(string); ok && exe != "" {
		name = exe
	}
	var parents []string
	if chain, ok := ev["chain"].([]interface{}); ok && len(chain) > 1 {
		for _, c := range chain[1:] {
			if s, ok := c.(string); ok && s != "" {
				parents = append(parents, s)
			}
		}
	}
	msg := fmt.Sprintf("%s is running on %s (%s).", name, host, label)
	if len(parents) > 0 {
		msg = fmt.Sprintf("%s was started by %s on %s (%s).", name, strings.Join(parents, " <- "), host, label)
	}
	if sha, ok := ev["sha256"].(string); ok && sha != "" {
		msg += " sha256 " + sha + "."
	}
	return title, msg
}

// connectionProgram names the program behind a connection: its path when
// known, else its name, else a placeholder.
func connectionProgram(ev evidence) string {
	if exe, ok := ev["exe"].(string); ok && exe != "" {
		return exe
	}
	if comm, ok := ev["comm"].(string); ok && comm != "" {
		return comm
	}
	return "A program"
}

// auditAnomalyText words an audit_anomaly event by the total that rose.
func auditAnomalyText(host string, ev evidence) (string, string) {
	title := fmt.Sprintf("Unusual audit activity on %s", host)
	n, usual := ev.num("count"), ev.about("baseline")
	switch ev.opt("metric") {
	case security.AuditFileAccess:
		return title, fmt.Sprintf("Sensitive files were accessed %s times on %s in one report; usually about %s.", n, host, usual)
	case security.AuditPrivescSu:
		return title, fmt.Sprintf("sudo, su or pkexec ran %s times on %s in one report; usually about %s.", n, host, usual)
	case security.AuditMacDenials:
		return title, fmt.Sprintf("SELinux or AppArmor blocked %s actions on %s in one report; usually about %s.", n, host, usual)
	}
	return title, fmt.Sprintf("%s recorded %s audit events in one report; usually about %s.", host, n, usual)
}

// riskSeverity maps a risk score to an alert severity with the default
// bands.
func riskSeverity(risk int) string { return riskSeverityWith(security.Tuning{}, risk) }

// riskSeverityWith maps a risk score to an alert severity by the admin's
// bands. While the alert is held open by hysteresis the score can sit in the
// LOW band; the configured severity is used then.
func riskSeverityWith(t security.Tuning, risk int) string {
	switch t.Band(risk) {
	case security.PostureCritical:
		return "critical"
	case security.PostureHigh:
		return "error"
	case security.PostureElevated:
		return "warning"
	}
	return ""
}

func riskHighConditions(data securityData, _ map[string]activeSecurityAlert) []securityCondition {
	var out []securityCondition
	for _, h := range data.hosts {
		if !h.RiskHighSince.Valid || h.Phase == security.PhaseLearning || h.RiskScore == nil {
			continue
		}
		host := displayName(h.FriendlyName, h.Hostname, h.HostID)
		risk := int(*h.RiskScore)
		out = append(out, securityCondition{
			ref: "risk:" + h.HostID, hostID: h.HostID, hostName: host, severity: riskSeverityWith(data.tuning, risk),
			title:   fmt.Sprintf("High security risk on %s (score %d)", host, risk),
			message: fmt.Sprintf("%s has a security risk score of %d (%s) since %s. Open the host's Security tab to see why.", host, risk, data.tuning.Band(risk), h.RiskHighSince.Time.UTC().Format(time.RFC3339)),
			meta:    map[string]interface{}{"risk_score": risk, "band": data.tuning.Band(risk), "since": h.RiskHighSince.Time.UTC().Format(time.RFC3339)},
			hold:    isSecurityStale(h, data.now),
		})
	}
	return out
}

func isSecurityStale(h db.ListHostSecurityMonitorRowsRow, now time.Time) bool {
	return security.IsStale(h.LastReportAt.Time, store.SecurityInterval(h.EffectiveIntervalS), now)
}

// staleConditions flags hosts whose agent stopped sending security reports.
// A host that is down already has a host_down alert, so it gets no second
// alert; one raised before the host went down stays open without reminders.
func staleConditions(data securityData, active map[string]activeSecurityAlert) []securityCondition {
	var out []securityCondition
	for _, h := range data.hosts {
		if !isSecurityStale(h, data.now) {
			continue
		}
		ref := "stale:" + h.HostID
		down := data.hostDown[h.HostID]
		if _, open := active[ref]; down && !open {
			continue
		}
		host := displayName(h.FriendlyName, h.Hostname, h.HostID)
		last := h.LastReportAt.Time.UTC().Format(time.RFC3339)
		out = append(out, securityCondition{
			ref: ref, hostID: h.HostID, hostName: host, hold: down,
			title:   fmt.Sprintf("Security reports stopped on %s", host),
			message: fmt.Sprintf("%s has not sent a security report since %s. The agent may be stopped, outdated or unable to reach PatchMon.", host, last),
			meta:    map[string]interface{}{"last_report_at": last},
		})
	}
	return out
}

// degradedConditions flags enabled checks whose last report said they could
// not run.
func degradedConditions(data securityData, _ map[string]activeSecurityAlert) []securityCondition {
	var out []securityCondition
	for _, h := range data.hosts {
		var enabled map[string]bool
		var statuses map[string]string
		_ = json.Unmarshal(h.SecurityCollectors, &enabled)
		_ = json.Unmarshal(h.CollectorStatus, &statuses)
		host := displayName(h.FriendlyName, h.Hostname, h.HostID)
		stale := isSecurityStale(h, data.now)
		for _, c := range store.SecurityCollectors {
			st := statuses[c]
			if !enabled[c] || (st != security.CollectorError && st != security.CollectorUnavailable) {
				continue
			}
			out = append(out, securityCondition{
				ref: "deg:" + h.HostID + ":" + c, hostID: h.HostID, hostName: host, hold: stale,
				title:   fmt.Sprintf("Security check %s not working on %s", c, host),
				message: fmt.Sprintf("The %s check on %s reported %q in its last report. Open the host's Security tab for the reason.", c, host, st),
				meta:    map[string]interface{}{"collector": c, "status": st},
			})
		}
	}
	return out
}

// hostList names hosts in one line: "a, b and c", or "a, b, c and 4 more".
func hostList(names []string) string {
	const show = 3
	switch {
	case len(names) == 0:
		return "no hosts"
	case len(names) == 1:
		return names[0]
	case len(names) <= show:
		return strings.Join(names[:len(names)-1], ", ") + " and " + names[len(names)-1]
	}
	return fmt.Sprintf("%s and %d more", strings.Join(names[:show], ", "), len(names)-show)
}

// fleetAttackerConditions flags addresses that failed logins on at least
// store.FleetAttackerMinHosts watched hosts in the last day.
func fleetAttackerConditions(data securityData, _ map[string]activeSecurityAlert) []securityCondition {
	out := make([]securityCondition, 0, len(data.attackers))
	for _, a := range data.attackers {
		hosts := hostList(a.HostNames)
		out = append(out, securityCondition{
			ref: "fa:" + a.Ip, hostIDs: a.HostIds, hostName: hosts,
			title: fmt.Sprintf("%s is trying to log in to %d hosts", a.Ip, len(a.HostIds)),
			message: fmt.Sprintf("%d failed logins from %s on %s since %s. One address failing on several hosts usually means someone is scanning your network.",
				a.Failures, a.Ip, hosts, a.FirstSeen.Time.UTC().Format(time.RFC3339)),
			meta: map[string]interface{}{
				"ip": a.Ip, "host_ids": a.HostIds, "host_names": a.HostNames, "failures": a.Failures,
				"first_seen": a.FirstSeen.Time.UTC().Format(time.RFC3339), "last_seen": a.LastSeen.Time.UTC().Format(time.RFC3339),
			},
		})
	}
	return out
}

// incidentText says in plain words what the hosts of an incident share.
func incidentText(kind, indicator, hosts string, n int) (string, string) {
	switch kind {
	case store.IncidentSourceIP:
		return fmt.Sprintf("Repeated failed logins from %s on %d hosts", indicator, n),
			fmt.Sprintf("%s is trying passwords on %s at the same time.", indicator, hosts)
	case store.IncidentTmpProgram:
		return fmt.Sprintf("The same program ran from a temp folder on %d hosts", n),
			fmt.Sprintf("A program with sha256 %s ran from a temporary folder on %s. The same file on several hosts can mean an attack is spreading.", indicator, hosts)
	case store.IncidentConfigChange:
		path, sha, _ := strings.Cut(indicator, "@")
		return fmt.Sprintf("%s changed the same way on %d hosts", path, n),
			fmt.Sprintf("%s changed to the same content (sha256 %s) on %s outside a package update.", path, sha, hosts)
	case store.IncidentListener:
		return fmt.Sprintf("The same new listening port on %d hosts", n),
			fmt.Sprintf("%s started listening on %s, which these hosts had not done before.", indicator, hosts)
	case store.IncidentSSHKey:
		return fmt.Sprintf("The same new SSH key on %d hosts", n),
			fmt.Sprintf("The same SSH login key (%s) was added on %s. A planned key rollout looks like this; an unexpected one can mean an attacker is keeping access.", indicator, hosts)
	case store.IncidentPermChange:
		path, mode := indicator, ""
		if i := strings.LastIndexByte(indicator, '@'); i > 0 {
			path = indicator[:i]
			mode, _, _ = strings.Cut(indicator[i+1:], ":")
		}
		if mode == "" {
			mode = "unchanged"
		}
		return fmt.Sprintf("%s got the same permissions on %d hosts", path, n),
			fmt.Sprintf("%s changed mode (now %s) or owner the same way on %s, with its content unchanged. Fine if you rolled it out yourself.", path, mode, hosts)
	case store.IncidentSetuid:
		path, sha, _ := strings.Cut(indicator, "@")
		return fmt.Sprintf("The same privileged program on %d hosts", n),
			fmt.Sprintf("%s changed to the same content (sha256 %s) on %s and runs with elevated rights.", path, sha, hosts)
	}
	return fmt.Sprintf("Same problem on %d hosts", n), fmt.Sprintf("%s (%s) on %s.", indicator, kind, hosts)
}

// incidentConditions raises one alert per open incident. A program run from
// a temp folder on several hosts is critical; the rest use the configured
// severity.
func incidentConditions(data securityData, _ map[string]activeSecurityAlert) []securityCondition {
	out := make([]securityCondition, 0, len(data.incidents))
	for _, inc := range data.incidents {
		hosts := hostList(inc.HostNames)
		title, msg := incidentText(inc.Kind, inc.Indicator, hosts, len(inc.HostIds))
		severity := ""
		if inc.Kind == store.IncidentTmpProgram {
			severity = "critical"
		}
		out = append(out, securityCondition{
			ref: "inc:" + inc.ID, hostIDs: inc.HostIds, hostName: hosts, severity: severity,
			title: title, message: msg,
			meta: map[string]interface{}{
				"incident_id": inc.ID, "kind": inc.Kind, "indicator": inc.Indicator,
				"host_ids": inc.HostIds, "host_names": inc.HostNames, "event_ids": inc.EventIds,
				"first_seen": inc.FirstSeen.Time.UTC().Format(time.RFC3339),
			},
		})
	}
	return out
}

// maxFleetConditions caps the attackers and incidents one run alerts on.
const maxFleetConditions = 500

type dueSecurityCheck struct {
	securityCheck
	cfg *store.AlertConfigWithUser
}

// ProcessSecurityMonitor turns security watchdog events and host state into
// alerts, sends reminders, and resolves alerts whose condition has cleared.
// Each alert type runs on its own check interval.
func ProcessSecurityMonitor(ctx context.Context, d *database.DB, tenantHost string, emit *notifications.Emitter, log *slog.Logger) (int, error) {
	return processSecurityMonitor(ctx, d, tenantHost, emit, log, nil, time.Now())
}

// ProcessSecurityMonitorWithTriage is ProcessSecurityMonitor with AI triage:
// a new single-host alert may be held back briefly so the AI can explain it
// before it is sent. A nil Triager sends everything at once.
func ProcessSecurityMonitorWithTriage(ctx context.Context, d *database.DB, tenantHost string, emit *notifications.Emitter, log *slog.Logger, tr Triager) (int, error) {
	return processSecurityMonitor(ctx, d, tenantHost, emit, log, tr, time.Now())
}

// HeldAlert is a new security alert kept back for AI triage. Event is
// exactly what would have been sent.
type HeldAlert struct {
	AlertType string
	HostID    string
	EventID   string // the watchdog event behind the alert; empty for state checks
	Event     notifications.Event
	HeldAt    time.Time
}

// Triager holds new alerts back for AI triage. Every alert it accepts in
// Hold must later be sent with SendHeldAlert, by the triage worker or by
// Sweep, unless its condition clears first (Cancel): the condition is
// already marked as notified, so nothing else will send it.
type Triager interface {
	// Hold keeps the alert back. False means it was not held and must be
	// sent now.
	Hold(ctx context.Context, d *database.DB, tenantHost string, h HeldAlert) bool
	// Cancel drops held alerts whose condition has cleared.
	Cancel(ctx context.Context, tenantHost, alertType string, refs []string)
	// Sweep sends held alerts that have waited too long for the AI.
	Sweep(ctx context.Context, d *database.DB, tenantHost string, emit *notifications.Emitter, log *slog.Logger)
}

// SendHeldAlert sends a held alert, unless alerts or its alert type were
// turned off while it waited. When sending fails the condition is
// forgotten, so the next monitor run raises it again.
func SendHeldAlert(ctx context.Context, d *database.DB, tenantHost string, emit *notifications.Emitter, h HeldAlert) bool {
	if emit == nil || d == nil {
		return false
	}
	if enabled, err := IsAlertsEnabled(ctx, d); err != nil || !enabled {
		return false
	}
	if cfg, err := GetConfigForType(ctx, d, h.AlertType); err != nil || !cfg.IsEnabled {
		return false
	}
	if emit.EmitEventChecked(ctx, d, tenantHost, h.Event) {
		return true
	}
	emit.ForgetConditions(ctx, tenantHost, h.AlertType, []string{h.Event.ReferenceID})
	return false
}

func processSecurityMonitor(ctx context.Context, d *database.DB, tenantHost string, emit *notifications.Emitter, log *slog.Logger, tr Triager, now time.Time) (int, error) {
	if tr != nil {
		tr.Sweep(ctx, d, tenantHost, emit, log)
	}
	enabled, err := IsAlertsEnabled(ctx, d)
	if err != nil || !enabled {
		if err == nil {
			for _, chk := range securityChecks {
				emit.ClearConditions(ctx, tenantHost, chk.alertType)
			}
		}
		log.Debug("security_monitor: alerts disabled")
		return 0, nil
	}

	var due []dueSecurityCheck
	for _, chk := range securityChecks {
		cfg, err := GetConfigForType(ctx, d, chk.alertType)
		if errors.Is(err, pgx.ErrNoRows) || (err == nil && !cfg.IsEnabled) {
			emit.ClearConditions(ctx, tenantHost, chk.alertType)
			continue
		}
		if err != nil {
			log.Debug("security_monitor: config lookup failed", "alert_type", chk.alertType, "error", err)
			continue
		}
		if !emit.ClaimCheckDue(ctx, tenantHost, chk.alertType, thresholdInterval(cfg), now) {
			continue
		}
		due = append(due, dueSecurityCheck{securityCheck: chk, cfg: cfg})
	}
	if len(due) == 0 {
		return 0, nil
	}

	data, err := loadSecurityData(ctx, d, due, now)
	if err != nil {
		for _, chk := range due {
			emit.ReleaseCheck(ctx, tenantHost, chk.alertType)
		}
		return 0, err
	}

	created := 0
	for _, chk := range due {
		n, retry, err := evaluateSecurityCheck(ctx, d, tenantHost, emit, tr, chk, data, now)
		if err != nil {
			log.Warn("security_monitor: evaluation failed", "alert_type", chk.alertType, "error", err)
		}
		if err != nil || retry {
			emit.ReleaseCheck(ctx, tenantHost, chk.alertType)
		}
		created += n
	}
	return created, nil
}

func loadSecurityData(ctx context.Context, d *database.DB, due []dueSecurityCheck, now time.Time) (securityData, error) {
	data := securityData{now: now, hostDown: map[string]bool{}}
	var eventTypes []string
	stateChecks, fleetChecks := false, false
	for _, chk := range due {
		switch {
		case chk.fleet:
			fleetChecks = true
		case chk.eventType != "":
			eventTypes = append(eventTypes, chk.eventType)
		default:
			stateChecks = true
		}
	}
	var err error
	if fleetChecks {
		if data.attackers, err = d.Queries.ListFleetAttackers(ctx, db.ListFleetAttackersParams{
			Since: pgtime.From(now.Add(-store.FleetAttackerWindow)), MinHosts: store.FleetAttackerMinHosts, RowLimit: maxFleetConditions,
		}); err != nil {
			return data, err
		}
		// Resolved since now: none, so only open incidents come back.
		if data.incidents, err = d.Queries.ListSecurityIncidents(ctx, db.ListSecurityIncidentsParams{
			ResolvedSince: pgtime.From(now.Add(time.Hour)), RowLimit: maxFleetConditions,
		}); err != nil {
			return data, err
		}
	}
	if len(eventTypes) > 0 {
		if data.events, err = d.Queries.ListOpenHostSecurityEventsForAlerts(ctx, eventTypes); err != nil {
			return data, err
		}
	}
	if stateChecks {
		if data.hosts, err = d.Queries.ListHostSecurityMonitorRows(ctx); err != nil {
			return data, err
		}
		if data.tuning, err = store.LoadSecurityScoring(ctx, d.Queries); err != nil {
			return data, err
		}
		down, err := activeAlertsByHostID(ctx, d, "host_down")
		if err != nil {
			return data, err
		}
		for id := range down {
			data.hostDown[id] = true
		}
	}
	return data, nil
}

type securityDecision struct {
	touch, notify, reminder bool
}

// decideSecurity mirrors decideThreshold for a condition that is active now:
// a new condition notifies once, an existing alert is touched, and a due
// reminder is skipped while the alert is silenced.
func decideSecurity(hasAlert, silenced, entered, reminderDue bool) securityDecision {
	reminderDue = reminderDue && (!hasAlert || !silenced)
	return securityDecision{
		touch:    hasAlert,
		notify:   (entered && !hasAlert) || reminderDue,
		reminder: reminderDue && !entered,
	}
}

// conditionRun is one alert type's evaluation: what to raise, what to send
// when a condition clears, and the type's configuration.
type conditionRun struct {
	alertType, resolvedType string
	label                   string
	defaultSeverity         string
	resolvedReason          string
	referenceType           string
	cfg                     *store.AlertConfigWithUser
}

func evaluateSecurityCheck(ctx context.Context, d *database.DB, tenantHost string, emit *notifications.Emitter, tr Triager, chk dueSecurityCheck, data securityData, now time.Time) (int, bool, error) {
	active, err := activeAlertsByCondition(ctx, d, chk.alertType)
	if err != nil {
		return 0, false, err
	}
	run := conditionRun{
		alertType: chk.alertType, resolvedType: chk.resolvedType, label: chk.label,
		defaultSeverity: chk.defaultSeverity, resolvedReason: chk.resolvedReason,
		referenceType: SecurityReferenceType, cfg: chk.cfg,
	}
	return evaluateConditions(ctx, d, tenantHost, emit, tr, run, chk.conditions(data, active), active, now)
}

// evaluateConditions raises an alert for each new condition, sends due
// reminders, and resolves active alerts whose condition is gone. It reports
// how many alerts it sent and whether some failed to send, so the caller
// retries the check soon.
func evaluateConditions(ctx context.Context, d *database.DB, tenantHost string, emit *notifications.Emitter, tr Triager, chk conditionRun, conds []securityCondition, active map[string]activeSecurityAlert, now time.Time) (int, bool, error) {
	slices.SortFunc(conds, func(a, b securityCondition) int {
		switch {
		case a.ref < b.ref:
			return -1
		case a.ref > b.ref:
			return 1
		}
		return 0
	})
	refs := make([]string, 0, len(conds))
	current := make(map[string]bool, len(conds))
	var hold []string
	for _, c := range conds {
		refs = append(refs, c.ref)
		current[c.ref] = true
		if c.hold || active[c.ref].silenced {
			hold = append(hold, c.ref)
		}
	}
	synced, err := emit.SyncConditions(ctx, tenantHost, chk.alertType, refs, reminderInterval(chk.cfg), hold, now)
	if err != nil {
		return 0, false, err
	}
	isNew := toSet(synced.Entered)
	remind := toSet(synced.Reminded)
	if len(synced.Left) > 0 {
		recovered := make(map[string]time.Time, len(synced.Left))
		for _, ref := range synced.Left {
			recovered[ref] = now
		}
		emit.CancelPending(ctx, tenantHost, chk.alertType, recovered)
		if tr != nil {
			tr.Cancel(ctx, tenantHost, chk.alertType, synced.Left)
		}
	}

	alertsStore := store.NewAlertsStore(d)
	created := 0
	var undelivered, undeliveredReminders []string
	for _, c := range conds {
		a, hasAlert := active[c.ref]
		decision := decideSecurity(hasAlert, a.silenced, isNew[c.ref], remind[c.ref])
		if decision.touch {
			_ = d.Queries.UpdateAlert(ctx, a.id)
		}
		if !decision.notify || emit == nil {
			continue
		}
		meta := map[string]interface{}{"host_name": c.hostName, "condition_key": c.ref}
		if c.hostID != "" {
			meta["host_id"] = c.hostID
		}
		for k, v := range c.meta {
			meta[k] = v
		}
		title := c.title
		if decision.reminder {
			title = "Reminder: " + title
			meta["reminder"] = true
		}
		severity := c.severity
		if severity == "" {
			severity = DefaultSeverity(chk.cfg.DefaultSeverity, chk.defaultSeverity)
		}
		ev := notifications.Event{
			Type: chk.alertType, Severity: severity, Title: title, Message: c.message,
			ReferenceType: chk.referenceType, ReferenceID: c.ref, Metadata: meta,
		}
		// A new alert about one host may wait for AI triage; the triager
		// sends it. Reminders and alerts across hosts go out at once.
		if tr != nil && !decision.reminder && c.hostID != "" {
			eventID, _ := c.meta["event_id"].(string)
			if tr.Hold(ctx, d, tenantHost, HeldAlert{
				AlertType: chk.alertType, HostID: c.hostID, EventID: eventID, Event: ev, HeldAt: now,
			}) {
				continue
			}
		}
		ok := emit.EmitEventChecked(ctx, d, tenantHost, ev)
		if !ok {
			if decision.reminder {
				undeliveredReminders = append(undeliveredReminders, c.ref)
			} else {
				undelivered = append(undelivered, c.ref)
			}
			continue
		}
		created++
	}

	for ref, a := range active {
		if current[ref] {
			continue
		}
		_ = alertsStore.UpdateResolved(ctx, a.id, nil)
		_ = alertsStore.RecordHistory(ctx, a.id, nil, "resolved", map[string]interface{}{
			"resolved_reason": chk.resolvedReason,
			"system_action":   true,
		})
		if emit != nil {
			// The alert row is already resolved; a lost clear is only logged.
			if !emit.EmitEventChecked(ctx, d, tenantHost, notifications.Event{
				Type:          chk.resolvedType,
				Severity:      ResolveSeverity(ctx, d, chk.resolvedType, "informational"),
				Title:         fmt.Sprintf("%s cleared on %s", chk.label, a.hostName),
				Message:       fmt.Sprintf("%s on %s has cleared: %s.", chk.label, a.hostName, chk.resolvedReason),
				ReferenceType: chk.referenceType,
				ReferenceID:   ref,
				Metadata:      a.resolvedMeta(ref, chk.alertType),
			}) {
				slog.Warn("security monitor: resolution notification not sent", "alert_type", chk.resolvedType, "resolves", chk.alertType, "ref", ref)
			}
		}
	}
	emit.ForgetConditions(ctx, tenantHost, chk.alertType, undelivered)
	emit.RewindConditions(ctx, tenantHost, chk.alertType, undeliveredReminders)
	return created, len(undelivered)+len(undeliveredReminders) > 0, nil
}

type activeSecurityAlert struct {
	id       string
	hostID   string
	hostIDs  []string // an alert about several hosts
	hostName string
	silenced bool
	severity string                 // the alert's own severity
	meta     map[string]interface{} // the alert's metadata, for checks that keep state in it
}

// resolvedMeta is the metadata for the event that says an alert cleared, with
// the same hosts as the alert so routes filtered by host still match. It names
// the alert type it clears and that alert's severity, so a route's severity
// floor delivers the clear wherever it delivered the alert.
func (a activeSecurityAlert) resolvedMeta(ref, alertType string) map[string]interface{} {
	meta := map[string]interface{}{"host_name": a.hostName, "condition_key": ref, "resolves": alertType}
	if a.severity != "" {
		meta["alert_severity"] = a.severity
	}
	if a.hostID != "" {
		meta["host_id"] = a.hostID
	} else if len(a.hostIDs) > 0 {
		meta["host_ids"] = a.hostIDs
	}
	return meta
}

// activeAlertsByCondition maps each active alert of a type to its condition key.
func activeAlertsByCondition(ctx context.Context, d *database.DB, alertType string) (map[string]activeSecurityAlert, error) {
	rows, err := store.NewAlertsStore(d).ActiveByTypeWithState(ctx, alertType)
	if err != nil {
		return nil, err
	}
	m := make(map[string]activeSecurityAlert, len(rows))
	for _, a := range rows {
		var meta struct {
			ConditionKey string   `json:"condition_key"`
			HostID       string   `json:"host_id"`
			HostIDs      []string `json:"host_ids"`
			HostName     string   `json:"host_name"`
		}
		if len(a.Metadata) == 0 || json.Unmarshal(a.Metadata, &meta) != nil || meta.ConditionKey == "" {
			continue
		}
		var raw map[string]interface{}
		_ = json.Unmarshal(a.Metadata, &raw)
		m[meta.ConditionKey] = activeSecurityAlert{id: a.ID, hostID: meta.HostID, hostIDs: meta.HostIDs, hostName: meta.HostName, silenced: store.IsSilencedState(a.Action), severity: a.Severity, meta: raw}
	}
	return m, nil
}

func displayName(friendly string, hostname *string, id string) string {
	if friendly != "" {
		return friendly
	}
	if hostname != nil && *hostname != "" {
		return *hostname
	}
	return id
}

// evidence is an event's evidence JSON, with helpers that print missing
// fields as "?" instead of failing.
type evidence map[string]interface{}

func parseEvidence(raw []byte) evidence {
	ev := evidence{}
	_ = json.Unmarshal(raw, &ev)
	return ev
}

func (ev evidence) str(k string) string {
	if s, ok := ev[k].(string); ok && s != "" {
		return s
	}
	return "?"
}

// about is num rounded to a whole number, for "usually about N".
func (ev evidence) about(k string) string {
	if v, ok := ev[k].(float64); ok {
		return fmt.Sprintf("%.0f", math.Round(v))
	}
	return ev.num(k)
}

// opt is str for optional fields: empty, not "?", when missing.
func (ev evidence) opt(k string) string {
	s, _ := ev[k].(string)
	return s
}

func (ev evidence) num(k string) string {
	switch v := ev[k].(type) {
	case float64:
		if v == float64(int64(v)) {
			return fmt.Sprintf("%d", int64(v))
		}
		return fmt.Sprintf("%.1f", v)
	case string:
		return v
	}
	return "?"
}

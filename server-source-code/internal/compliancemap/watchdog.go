package compliancemap

import "slices"

// Watchdog signal kinds.
const (
	// SignalEvent is a host_security_events type.
	SignalEvent = "event"
	// SignalFactor is a risk factor code in a host's latest score.
	SignalFactor = "factor"
)

// WatchdogSignal is one kind of security watchdog finding and the controls it
// is evidence for. Watchdog evidence never changes a control's status: it
// shows monitoring that the control asks for, and what that monitoring found.
type WatchdogSignal struct {
	Kind  string // SignalEvent or SignalFactor
	Code  string // the event type or factor code
	Label string
	// Refs are control ids in each basis space: 800-53 Rev 5 and 800-171 Rev 2.
	Refs map[Source][]string
}

func sig(kind, code, label string, n53, n171 []string) WatchdogSignal {
	return WatchdogSignal{Kind: kind, Code: code, Label: label, Refs: map[Source][]string{
		SourceNIST80053: n53, SourceNIST800171: n171,
	}}
}

func ids(v ...string) []string { return v }

// watchdogSignals maps each watchdog finding to the controls it supports.
// 800-171 ids follow the 800-53 mapping in SP 800-171 Rev 2 Appendix D.
// Factors are listed only when no event carries the same finding, so one
// finding is never counted twice.
var watchdogSignals = []WatchdogSignal{
	sig(SignalEvent, "brute_force", "Repeated failed logins from one address",
		ids("AC-7", "SI-4"), ids("3.1.8", "3.14.6")),
	sig(SignalEvent, "new_auth_source", "Login from a new address",
		ids("AC-2", "SI-4"), ids("3.1.1", "3.14.7")),
	sig(SignalEvent, "password_change", "Password changed",
		ids("AC-2", "IA-5"), ids("3.1.1", "3.14.7")),
	sig(SignalEvent, "ssh_key_change", "SSH authorized keys changed",
		ids("AC-2", "IA-5"), ids("3.1.1", "3.14.7")),
	sig(SignalEvent, "privesc_anomaly", "Unusual privilege escalation",
		ids("AC-6", "SI-4"), ids("3.1.7", "3.14.7")),
	sig(SignalEvent, "mac_denial", "SELinux or AppArmor denials",
		ids("AC-3", "AC-6"), ids("3.1.2", "3.1.5")),
	sig(SignalEvent, "setuid_change", "Set-user-ID program changed",
		ids("AC-6", "CM-6"), ids("3.1.5", "3.4.2")),
	sig(SignalEvent, "config_drift", "Watched config file changed",
		ids("CM-3", "CM-6"), ids("3.4.2", "3.4.3")),
	sig(SignalEvent, "sensitive_file_change", "Sensitive file changed",
		ids("CM-3", "SI-7"), ids("3.4.3", "3.14.7")),
	sig(SignalEvent, "config_world_writable", "Config file anyone can write",
		ids("CM-6", "AC-6"), ids("3.4.2", "3.1.5")),
	sig(SignalEvent, "config_perm_change", "Config file permissions changed",
		ids("CM-3", "CM-6"), ids("3.4.2", "3.4.3")),
	sig(SignalEvent, "unit_change", "Service or timer added or changed",
		ids("CM-3", "CM-7"), ids("3.4.3", "3.4.7")),
	sig(SignalEvent, "new_kernel_module", "New kernel module loaded",
		ids("CM-7", "SI-7"), ids("3.4.7", "3.14.7")),
	sig(SignalEvent, "kernel_taint", "Kernel marked tainted",
		ids("SI-7", "SI-4"), ids("3.14.7", "3.14.6")),
	sig(SignalEvent, "tmp_exec", "Program run from a temp folder",
		ids("CM-7", "SI-4"), ids("3.4.7", "3.4.8")),
	sig(SignalEvent, "suspicious_process", "Suspicious process",
		ids("SI-3", "SI-4"), ids("3.14.2", "3.14.6")),
	sig(SignalEvent, "new_listener", "New listening port",
		ids("CM-7", "SI-4"), ids("3.4.7", "3.14.6")),
	sig(SignalEvent, "listener_missing", "Expected listening port gone",
		ids("SI-4"), ids("3.14.6")),
	sig(SignalEvent, "new_outbound", "New outbound destination",
		ids("SC-7", "SI-4"), ids("3.13.1", "3.14.6")),
	sig(SignalEvent, "attacker_contact", "Contact with a known attacker",
		ids("SC-7", "SI-4"), ids("3.13.1", "3.14.6")),
	sig(SignalEvent, "process_surge", "Process count surge",
		ids("SI-4"), ids("3.14.6")),
	sig(SignalEvent, "connection_surge", "Connection count surge",
		ids("SI-4"), ids("3.14.6")),
	sig(SignalEvent, "audit_anomaly", "Unusual audit activity",
		ids("AU-6", "SI-4"), ids("3.3.5", "3.14.6")),
	sig(SignalFactor, "COVERAGE_GAP", "A security check could not run",
		ids("AU-2", "AU-5", "AU-12"), ids("3.3.1", "3.3.4")),
	sig(SignalFactor, "VULN_EXPOSED", "Vulnerable package on an exposed port",
		ids("RA-5", "SI-2"), ids("3.11.2", "3.14.1")),
}

// WatchdogSignals returns every mapped watchdog signal. The values are shared
// and must not be modified.
func WatchdogSignals() []WatchdogSignal { return watchdogSignals }

// WatchdogSignalsFor returns the signals that are evidence for c, matched on
// exact ids in fw's basis space. A framework without a basis (cis_docker) has
// none.
func WatchdogSignalsFor(fw Framework, c Control) []WatchdogSignal {
	if fw.Basis == "" {
		return nil
	}
	var out []WatchdogSignal
	for _, s := range watchdogSignals {
		for _, ref := range s.Refs[fw.Basis] {
			if slices.Contains(c.RefIDs, ref) {
				out = append(out, s)
				break
			}
		}
	}
	return out
}

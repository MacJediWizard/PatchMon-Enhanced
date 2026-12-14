package askcat

// Shared enum values. The store's tests check these against the code they
// mirror (event types, config flags, tiers and postures).
var (
	SeverityValues  = []string{"any", "critical", "warning", "info"}
	EventTypeValues = []string{"any",
		"attacker_contact", "audit_anomaly", "brute_force", "config_drift", "config_perm_change", "config_world_writable",
		"connection_surge", "kernel_taint", "listener_missing", "mac_denial", "new_auth_source", "new_kernel_module",
		"new_listener", "new_outbound", "password_change", "persistence_note", "privesc_anomaly", "process_surge",
		"salt_rotated", "sensitive_file_change", "setuid_change", "ssh_key_change", "suspicious_process",
		"tmp_exec", "unit_change"}
	StateValues        = []string{"open", "resolved", "any"}
	IncidentKindValues = []string{"any", "source_ip", "tmp_program", "config_change", "listener", "ssh_key", "setuid", "perm_change"}
	TierValues         = []string{"exposed_security", "exposed", "kernel_or_library", "local_only", "no_listener_linked", "unknown"}
	PathKindValues     = []string{"any", "sshd", "sudoers", "pam", "cron", "preload", "unit"}
	FlagValues         = []string{
		"cron_at_reboot", "cron_download_exec", "cron_encoded", "cron_tmp_exec",
		"pam_exec", "pam_module_from_tmp", "pam_module_removed", "pam_nullok", "pam_permit",
		"preload_added",
		"ssh_allow_list_removed", "ssh_empty_passwords", "ssh_force_command_removed", "ssh_forwarding",
		"ssh_kbd_auth", "ssh_keys_command", "ssh_keys_location", "ssh_listen_changed",
		"ssh_password_auth", "ssh_root_login", "ssh_strict_modes_off",
		"sudo_env_preload", "sudo_full_root", "sudo_logging_removed", "sudo_no_auth",
		"sudo_nopasswd", "sudo_nopasswd_all",
		"unit_download_exec", "unit_tmp_exec"}
	SourceValues    = []string{"any", "learned", "accepted", "pinned"}
	ScopeValues     = []string{"any", "network", "loopback"}
	ListeningValues = []string{"any", "network", "none"}
	PostureValues   = []string{"HEALTHY", "LOW", "ELEVATED", "HIGH", "CRITICAL", "LEARNING", "CALIBRATING", "STALE", "UNSUPPORTED", "WAITING"}
)

// Notes shown under results.
const (
	noteListeners = "Firewalls, NAT and cloud security groups are not checked. Ports published by Docker without docker-proxy, and listeners inside containers, may not appear."
	notePeers     = "Backup, monitoring and config-management traffic often dominates these results. Only connections seen by the agent are listed."
	noteSSHKeys   = "PatchMon records host, account (hashed) and time, not who made the change."
	noteDiffs     = "Open goes to the host's Security tab, where the alert for each change shows the changed lines. At most 10 flags are recorded per change."
	noteListening = "Listening is worked out from the program's package and linked libraries; it can miss services started by scripts."
	noteAttackers = "Counts failed logins seen by the agent; addresses blocked earlier by a firewall do not appear."
	noteMissing   = "A port is expected once it is accepted, pinned or learned; it is listed after 3 reports in a row without it."
	noteMac       = "Counted from the audit log or the kernel journal. Denials while a profile is in complain or permissive mode are logged, not blocked."
	noteSu        = "Only agents that count su apart from sudo report it; the privesc check needs auditd and the PatchMon audit rules."
)

func enum(name, label string, values []string, def string, required bool) Param {
	p := Param{Name: name, Label: label, Kind: KindEnum, Values: values, Required: required}
	if def != "" {
		p.Default = def
	}
	return p
}

func intP(name, label string, lo, hi, def int) Param {
	return Param{Name: name, Label: label, Kind: KindInt, Min: lo, Max: hi, Default: def}
}

func boolP(name, label string) Param {
	return Param{Name: name, Label: label, Kind: KindBool, Default: false}
}

func req(name, label string, kind ParamKind) Param {
	return Param{Name: name, Label: label, Kind: kind, Required: true}
}

func col(key, label, kind string) Column { return Column{Key: key, Label: label, Kind: kind} }

var (
	daysP         = intP("days", "Days back", 1, 90, 7)
	peerDaysP     = intP("days", "Days back", 1, 30, 7)
	severityP     = enum("severity", "Severity", SeverityValues, "any", false)
	eventTypeP    = enum("event_type", "Alert type", EventTypeValues, "any", false)
	stateAnyP     = enum("state", "State", StateValues, "any", false)
	scopeP        = enum("scope", "Address", ScopeValues, "any", false)
	sourceP       = enum("source", "How it became known", SourceValues, "any", false)
	hostCol       = col("host", "Host", "host")
	listenerCols  = []Column{hostCol, col("proto", "Protocol", "text"), col("addr", "Address", "text"), col("port", "Port", "int"), col("program", "Program", "text"), col("package", "Package", "text"), col("scope", "Scope", "text")}
	peerCols      = []Column{hostCol, col("program", "Program", "text"), col("remote_address", "Remote address", "text"), col("remote_port", "Remote port", "int"), col("last_seen", "Last seen", "time")}
	eventCols     = []Column{hostCol, col("type", "Type", "text"), col("severity", "Severity", "severity"), col("first_seen", "First seen", "time"), col("last_seen", "Last seen", "time"), col("count", "Count", "int"), col("event_id", "Alert", "link")}
	changeCols    = []Column{hostCol, col("severity", "Severity", "severity"), col("first_seen", "First seen", "time"), col("last_seen", "Last seen", "time"), col("state", "State", "text"), col("event_id", "Alert", "link")}
	diffMetaCols  = []Column{hostCol, col("path", "Path", "text"), col("kind", "Kind", "text"), col("added", "Added", "int"), col("removed", "Removed", "int"), col("changed_at", "Changed", "time"), col("diff_id", "Diff", "link")}
	diffFlagCols  = []Column{hostCol, col("path", "Path", "text"), col("kind", "Kind", "text"), col("flags", "Flags", "list"), col("changed_at", "Changed", "time"), col("diff_id", "Diff", "link")}
	pendingCols   = []Column{hostCol, col("package", "Package", "text"), col("tier", "Exposure", "tier"), col("security", "Security", "bool"), col("current", "Installed", "text"), col("available", "Available", "text"), col("ports", "Ports", "list"), col("pending_since", "Pending since", "time")}
	pkgPendCols   = []Column{hostCol, col("package", "Package", "text"), col("current", "Installed", "text"), col("available", "Available", "text"), col("security", "Security", "bool"), col("listening", "Listening", "text"), col("pending_since", "Pending since", "time")}
	eventsSinceCs = append(append([]Column{}, eventCols...), col("resolved_at", "Resolved", "time"))
)

func buildCatalogue() []Query {
	qs := []Query{
		{ID: "hosts_by_posture", Title: "Hosts with a given posture", Group: "Hosts", Coverage: CoverSecurity,
			Words:   "Watched hosts whose posture is {posture}",
			Params:  []Param{enum("posture", "Posture", PostureValues, "", true)},
			Columns: []Column{hostCol, col("posture", "Posture", "text"), col("risk_score", "Risk score", "int"), col("last_report", "Last report", "time")}},
		{ID: "hosts_not_reporting", Title: "Watched hosts that stopped reporting", Group: "Hosts", Coverage: CoverSecurity,
			Words:   "Watched hosts with no security report in the last {hours} hours",
			Params:  []Param{intP("hours", "Hours", 1, 168, 24)},
			Columns: []Column{hostCol, col("last_report", "Last report", "time"), col("posture", "Posture", "text")}},
		{ID: "listeners_on_port", Title: "Hosts with a port open", Group: "Listening ports", Coverage: CoverSecurity, Check: CheckListeners, Note: noteListeners,
			Words:  "Hosts with port {port} open{+scope}",
			Params: []Param{req("port", "Port", KindPort), scopeP}, Columns: listenerCols},
		{ID: "listeners_by_program", Title: "Ports a program listens on", Group: "Listening ports", Coverage: CoverSecurity, Check: CheckListeners, Note: noteListeners,
			Words:  "Listening ports opened by {program}{+scope}",
			Params: []Param{req("program", "Program or package", KindProgram), scopeP}, Columns: listenerCols},
		{ID: "listeners_network_exposed", Title: "Ports open on a non-loopback address", Group: "Listening ports", Coverage: CoverSecurity, Check: CheckListeners, Note: noteListeners,
			Words:   "Listening ports on a non-loopback address",
			Columns: listenerCols},
		{ID: "listeners_missing", Title: "Expected ports not listening", Group: "Listening ports", Coverage: CoverSecurity, Check: CheckListeners, Note: noteMissing,
			Words:  "Expected ports not listening{+state} in the last {days} days",
			Params: []Param{daysP, stateAnyP}, Columns: append([]Column{hostCol, col("port", "Port", "text")}, changeCols[1:]...)},
		{ID: "peers_to_address", Title: "Connections to an address", Group: "Connections", Coverage: CoverSecurity, Check: CheckConnections, Note: notePeers,
			Words:  "Connections to {address} in the last {days} days",
			Params: []Param{req("address", "Address or network", KindAddress), peerDaysP}, Columns: peerCols},
		{ID: "peers_by_program", Title: "Connections made by a program", Group: "Connections", Coverage: CoverSecurity, Check: CheckConnections, Note: notePeers,
			Words:  "Connections made by {program} in the last {days} days",
			Params: []Param{req("program", "Program", KindProgram), peerDaysP}, Columns: peerCols},
		{ID: "peers_to_port", Title: "Connections to a remote port", Group: "Connections", Coverage: CoverSecurity, Check: CheckConnections, Note: notePeers,
			Words:  "Connections to remote port {port} in the last {days} days",
			Params: []Param{req("port", "Remote port", KindPort), peerDaysP}, Columns: peerCols},
		{ID: "pending_by_tier", Title: "Pending updates by exposure", Group: "Updates", Coverage: CoverPackages,
			Words:  "Pending updates with exposure {tier}{+security_only}",
			Params: []Param{enum("tier", "Exposure", TierValues, "", true), boolP("security_only", "Security updates only")}, Columns: pendingCols},
		{ID: "pending_package", Title: "Hosts with an update pending for a package", Group: "Updates", Coverage: CoverPackages, Note: noteListening,
			Words:  "Hosts with a pending update to {package}{+listening}",
			Params: []Param{req("package", "Package", KindPackage), enum("listening", "Listening", ListeningValues, "any", false)}, Columns: pkgPendCols},
		{ID: "pending_security_by_host", Title: "Hosts with pending security updates", Group: "Updates", Coverage: CoverPackages,
			Words:   "Hosts with at least {min_count} pending security updates",
			Params:  []Param{intP("min_count", "At least", 1, 1000, 1)},
			Columns: []Column{hostCol, col("security_updates", "Security updates", "int"), col("total_updates", "All updates", "int")}},
		{ID: "events_open", Title: "Open alerts", Group: "Alerts", Coverage: CoverSecurity,
			Words:  "Open alerts{+severity}{+event_type}",
			Params: []Param{severityP, eventTypeP}, Columns: eventCols},
		{ID: "events_since", Title: "Alerts seen recently", Group: "Alerts", Coverage: CoverSecurity,
			Words:  "Alerts{+severity}{+event_type}{+state} seen in the last {days} days",
			Params: []Param{daysP, severityP, eventTypeP, stateAnyP}, Columns: eventsSinceCs},
		{ID: "config_changes_since", Title: "Config changes", Group: "Config changes", Coverage: CoverSecurity, Check: CheckConfigs, Note: noteDiffs,
			Words:  "Config changes{+path_kind} in the last {days} days",
			Params: []Param{daysP, enum("path_kind", "File kind", PathKindValues, "any", false)}, Columns: diffMetaCols},
		{ID: "config_changes_with_flag", Title: "Config changes with a flag", Group: "Config changes", Coverage: CoverSecurity, Check: CheckConfigs, Note: noteDiffs,
			Words:  "Config changes flagged {flag} in the last {days} days",
			Params: []Param{enum("flag", "Flag", FlagValues, "", true), daysP}, Columns: diffFlagCols},
		{ID: "config_changes_to_path", Title: "Changes to a file", Group: "Config changes", Coverage: CoverSecurity, Check: CheckConfigs, Note: noteDiffs,
			Words:  "Changes to {path} in the last {days} days",
			Params: []Param{req("path", "Path", KindPath), daysP}, Columns: diffMetaCols},
		{ID: "perm_changes_since", Title: "Permission or owner changes", Group: "Config changes", Coverage: CoverSecurity, Check: CheckConfigs,
			Words:  "Watched files whose permissions or owner changed{+state} in the last {days} days",
			Params: []Param{daysP, stateAnyP}, Columns: append([]Column{hostCol, col("path", "Path", "text")}, changeCols[1:]...)},
		{ID: "ssh_key_changes_since", Title: "SSH key changes", Group: "SSH keys", Coverage: CoverSecurity, Check: CheckSSHKeys, Note: noteSSHKeys,
			Words:  "SSH key changes{+state} in the last {days} days",
			Params: []Param{daysP, stateAnyP},
			Columns: []Column{hostCol, col("account", "Account (hashed)", "text"), col("key_file", "Key file", "text"), col("severity", "Severity", "severity"),
				col("first_seen", "First seen", "time"), col("last_seen", "Last seen", "time"), col("state", "State", "text"), col("event_id", "Alert", "link")}},
		{ID: "ssh_keys_on_host", Title: "Known SSH keys on a host", Group: "SSH keys", Coverage: CoverSecurity, Check: CheckSSHKeys, Note: noteSSHKeys,
			Words:  "Known SSH keys{+source}",
			Params: []Param{sourceP},
			Columns: []Column{hostCol, col("user", "User (hashed)", "text"), col("fingerprint", "Fingerprint", "text"), col("options", "Options", "text"),
				col("source", "Source", "text"), col("first_seen", "First seen", "time")}},
		{ID: "unit_changes_since", Title: "Service unit changes", Group: "Services and modules", Coverage: CoverSecurity, Check: CheckUnits,
			Words:  "Service unit changes{+state} in the last {days} days",
			Params: []Param{daysP, stateAnyP}, Columns: changeCols},
		{ID: "kernel_modules", Title: "Known kernel modules", Group: "Services and modules", Coverage: CoverSecurity, Check: CheckModules,
			Words:   "Known kernel modules{+tainted_only}",
			Params:  []Param{boolP("tainted_only", "Only modules that taint the kernel")},
			Columns: []Column{hostCol, col("module", "Module", "text"), col("taint", "Taint", "text"), col("source", "Source", "text"), col("first_seen", "First seen", "time")}},
		{ID: "setuid_changes_since", Title: "Setuid program changes", Group: "Setuid programs", Coverage: CoverSecurity, Check: CheckSetuid,
			Words:  "Setuid program changes{+state} in the last {days} days",
			Params: []Param{daysP, stateAnyP}, Columns: changeCols},
		{ID: "setuid_programs_on_host", Title: "Known setuid programs on a host", Group: "Setuid programs", Coverage: CoverSecurity, Check: CheckSetuid,
			Words:  "Known setuid programs{+path}",
			Params: []Param{{Name: "path", Label: "Path", Kind: KindPath}},
			Columns: []Column{hostCol, col("path", "Path", "text"), col("sha256", "SHA-256", "text"), col("caps", "Capabilities", "text"),
				col("source", "Source", "text"), col("first_seen", "First seen", "time")}},
		{ID: "mac_denials_since", Title: "New security module denials", Group: "Security module", Coverage: CoverSecurity, Check: CheckMacDenials, Note: noteMac,
			Words:  "New SELinux or AppArmor denials{+state} in the last {days} days",
			Params: []Param{daysP, stateAnyP}, Columns: append([]Column{hostCol, col("denial", "Denial", "text")}, changeCols[1:]...)},
		{ID: "mac_denial_counts", Title: "Hosts with security module denials", Group: "Security module", Coverage: CoverSecurity, Check: CheckMacDenials, Note: noteMac,
			Words:   "Hosts with SELinux or AppArmor denials in the last {days} days",
			Params:  []Param{daysP},
			Columns: []Column{hostCol, col("total", "Denials", "int"), col("last_seen", "Last report", "time")}},
		{ID: "su_use", Title: "Hosts where su was used", Group: "Privilege use", Coverage: CoverSecurity, Check: CheckPrivesc, Note: noteSu,
			Words:   "Hosts where su was used in the last {days} days",
			Params:  []Param{daysP},
			Columns: []Column{hostCol, col("total", "su runs", "int"), col("last_seen", "Last report", "time")}},
		{ID: "incidents", Title: "Incidents", Group: "Incidents", Coverage: CoverSecurity,
			Words: "Incidents{+incident_kind}{+status} seen in the last {days} days",
			Params: []Param{enum("status", "State", StateValues, "open", false), enum("incident_kind", "Kind", IncidentKindValues, "any", false),
				intP("days", "Days back", 1, 90, 30)},
			Columns: []Column{col("kind", "Kind", "text"), col("indicator", "Shared indicator", "text"), col("hosts", "Hosts", "list"),
				col("first_seen", "First seen", "time"), col("last_seen", "Last seen", "time"), col("status", "State", "text")}},
		{ID: "attackers_recent", Title: "Addresses failing logins", Group: "Incidents", Coverage: CoverSecurity, Check: CheckAuth, Note: noteAttackers,
			Words:   "Addresses that failed logins on at least {min_hosts} hosts in the last {days} days",
			Params:  []Param{daysP, intP("min_hosts", "On at least this many hosts", 1, 50, 1)},
			Columns: []Column{col("address", "Address", "text"), col("hosts", "Hosts", "list"), col("failures", "Failures", "int"), col("last_seen", "Last seen", "time")}},
	}
	for i := range qs {
		hostRequired := qs[i].ID == "ssh_keys_on_host" || qs[i].ID == "setuid_programs_on_host"
		qs[i].Params = append(append([]Param{}, qs[i].Params...), hostParam(hostRequired), groupParam, limitParam)
	}
	return qs
}

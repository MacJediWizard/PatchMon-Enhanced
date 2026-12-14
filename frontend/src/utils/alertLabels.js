/**
 * Display label overrides for alert types. The internal alert_type IDs (the
 * keys here) MUST stay unchanged across the codebase — they are used by the
 * DB, the API, and external integrations. This map renames the user-visible
 * label only.
 */
export const ALERT_LABEL_OVERRIDES = {
	host_down: "Host Agent Down",
	host_recovered: "Host Agent Recovered",
	// Security watchdog
	security_risk_high: "High security risk",
	security_risk_high_resolved: "High security risk cleared",
	security_brute_force: "Brute-force login attempts",
	security_brute_force_resolved: "Brute-force login attempts cleared",
	security_tmp_exec: "Program run from a temp folder",
	security_tmp_exec_resolved: "Program run from a temp folder cleared",
	security_password_change: "Password file changed",
	security_password_change_resolved: "Password file changed cleared",
	security_new_listener: "New listening port",
	security_new_listener_resolved: "New listening port cleared",
	security_new_auth_source: "Login from a new address",
	security_new_auth_source_resolved: "Login from a new address cleared",
	security_config_drift: "Config file changed",
	security_config_drift_resolved: "Config file changed cleared",
	security_privesc_anomaly: "Unusual sudo or su use",
	security_privesc_anomaly_resolved: "Unusual sudo or su use cleared",
	security_report_stale: "Security reports stopped",
	security_report_stale_resolved: "Security reports stopped cleared",
	security_collector_degraded: "Security check not working",
	security_collector_degraded_resolved: "Security check not working cleared",
	security_fleet_attacker: "Address attacking several hosts",
	security_fleet_attacker_resolved: "Address attacking several hosts cleared",
	security_incident: "Same problem on several hosts",
	security_incident_resolved: "Same problem on several hosts cleared",
	security_suspicious_process: "Suspicious program",
	security_suspicious_process_resolved: "Suspicious program cleared",
	security_config_world_writable: "Config file anyone can change",
	security_config_world_writable_resolved:
		"Config file anyone can change cleared",
	security_attacker_contact: "Contact with an attacking address",
	security_attacker_contact_resolved:
		"Contact with an attacking address cleared",
	security_new_outbound: "New outbound connection",
	security_new_outbound_resolved: "New outbound connection cleared",
	security_ssh_key_change: "New SSH key",
	security_ssh_key_change_resolved: "New SSH key cleared",
	security_unit_change: "systemd unit changed",
	security_unit_change_resolved: "systemd unit changed cleared",
	security_new_kernel_module: "Out-of-tree kernel module",
	security_new_kernel_module_resolved: "Out-of-tree kernel module cleared",
	security_kernel_taint: "Hidden kernel module",
	security_kernel_taint_resolved: "Hidden kernel module cleared",
	security_setuid_change: "Privileged program added or changed",
	security_setuid_change_resolved:
		"Privileged program added or changed cleared",
	security_listener_missing: "Expected port not listening",
	security_listener_missing_resolved: "Expected port not listening cleared",
	security_mac_denial: "Security module denial",
	security_mac_denial_resolved: "Security module denial cleared",
	security_config_perm_change: "File permissions changed",
	security_config_perm_change_resolved: "File permissions changed cleared",
	security_sensitive_file_change: "Sensitive file changed",
	security_sensitive_file_change_resolved: "Sensitive file changed cleared",
	security_process_surge: "Unusual number of processes",
	security_process_surge_resolved: "Unusual number of processes cleared",
	security_connection_surge: "Unusual number of connections",
	security_connection_surge_resolved: "Unusual number of connections cleared",
	security_audit_anomaly: "Unusual audit activity",
	security_audit_anomaly_resolved: "Unusual audit activity cleared",
	// Host health checks
	host_patch_sla_breached: "Security updates waiting too long",
	host_patch_sla_breached_resolved: "Security updates waiting too long cleared",
	host_reboot_overdue: "Reboot overdue",
	host_reboot_overdue_resolved: "Reboot overdue cleared",
	host_disk_filling: "Disk filling up",
	host_disk_filling_resolved: "Disk filling up cleared",
	host_inventory_stale: "Package list out of date",
	host_inventory_stale_resolved: "Package list out of date cleared",
	container_restart_loop: "Container restarting",
	container_restart_loop_resolved: "Container restarting cleared",
	compliance_score_dropped: "Compliance score dropped",
	compliance_score_dropped_resolved: "Compliance score dropped cleared",
	host_group_drift: "Different from its group",
	host_group_drift_resolved: "Different from its group cleared",
	// Add future overrides here.
};

/**
 * Resolve a human-readable label for an alert type. Falls back to a Title Case
 * conversion of the snake_case identifier when no override exists.
 */
export const formatAlertType = (type) => {
	if (!type) return "";
	if (ALERT_LABEL_OVERRIDES[type]) return ALERT_LABEL_OVERRIDES[type];
	return type.replace(/_/g, " ").replace(/\b\w/g, (l) => l.toUpperCase());
};

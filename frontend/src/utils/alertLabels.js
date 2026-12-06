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

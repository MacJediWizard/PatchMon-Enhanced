DROP INDEX IF EXISTS idx_alerts_type_active;

DELETE FROM notification_routes WHERE id = 'internal-alerts-host-security';

DELETE FROM alert_config WHERE alert_type IN (
    'security_risk_high', 'security_brute_force', 'security_tmp_exec', 'security_password_change',
    'security_new_listener', 'security_new_auth_source', 'security_config_drift', 'security_privesc_anomaly',
    'security_report_stale', 'security_collector_degraded',
    'security_risk_high_resolved', 'security_brute_force_resolved', 'security_tmp_exec_resolved',
    'security_password_change_resolved', 'security_new_listener_resolved', 'security_new_auth_source_resolved',
    'security_config_drift_resolved', 'security_privesc_anomaly_resolved', 'security_report_stale_resolved',
    'security_collector_degraded_resolved'
);

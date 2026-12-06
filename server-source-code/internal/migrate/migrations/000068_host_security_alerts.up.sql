-- Security watchdog alert types (PR-8). The security monitor job raises these
-- from host_security_events and host_security_state. Each type has a
-- *_resolved counterpart that fires when the condition clears.
--
-- metadata.threshold on security_brute_force is the failed logins from one
-- address, in one report, that count as brute force. metadata.fd_threshold on
-- security_risk_high is the open-file count above which a process adds to the
-- risk score.
INSERT INTO alert_config (id, alert_type, is_enabled, default_severity, auto_assign_enabled, notification_enabled, category, check_interval_minutes, metadata, updated_at)
VALUES
    (gen_random_uuid()::TEXT, 'security_risk_high', true, 'warning', false, true, 'host_security', 1, '{"fd_threshold": 100}', NOW()),
    (gen_random_uuid()::TEXT, 'security_brute_force', true, 'warning', false, true, 'host_security', 1, '{"threshold": 5}', NOW()),
    (gen_random_uuid()::TEXT, 'security_tmp_exec', true, 'critical', false, true, 'host_security', 1, NULL, NOW()),
    (gen_random_uuid()::TEXT, 'security_password_change', true, 'warning', false, true, 'host_security', 1, NULL, NOW()),
    (gen_random_uuid()::TEXT, 'security_new_listener', false, 'warning', false, true, 'host_security', 1, NULL, NOW()),
    (gen_random_uuid()::TEXT, 'security_new_auth_source', false, 'informational', false, true, 'host_security', 1, NULL, NOW()),
    (gen_random_uuid()::TEXT, 'security_config_drift', false, 'warning', false, true, 'host_security', 1, NULL, NOW()),
    (gen_random_uuid()::TEXT, 'security_privesc_anomaly', false, 'warning', false, true, 'host_security', 1, NULL, NOW()),
    (gen_random_uuid()::TEXT, 'security_report_stale', true, 'warning', false, true, 'host_security', 5, NULL, NOW()),
    (gen_random_uuid()::TEXT, 'security_collector_degraded', false, 'informational', false, true, 'host_security', 5, NULL, NOW()),
    (gen_random_uuid()::TEXT, 'security_risk_high_resolved', true, 'informational', false, true, 'host_security', NULL, NULL, NOW()),
    (gen_random_uuid()::TEXT, 'security_brute_force_resolved', true, 'informational', false, true, 'host_security', NULL, NULL, NOW()),
    (gen_random_uuid()::TEXT, 'security_tmp_exec_resolved', true, 'informational', false, true, 'host_security', NULL, NULL, NOW()),
    (gen_random_uuid()::TEXT, 'security_password_change_resolved', true, 'informational', false, true, 'host_security', NULL, NULL, NOW()),
    (gen_random_uuid()::TEXT, 'security_new_listener_resolved', true, 'informational', false, true, 'host_security', NULL, NULL, NOW()),
    (gen_random_uuid()::TEXT, 'security_new_auth_source_resolved', true, 'informational', false, true, 'host_security', NULL, NULL, NOW()),
    (gen_random_uuid()::TEXT, 'security_config_drift_resolved', true, 'informational', false, true, 'host_security', NULL, NULL, NOW()),
    (gen_random_uuid()::TEXT, 'security_privesc_anomaly_resolved', true, 'informational', false, true, 'host_security', NULL, NULL, NOW()),
    (gen_random_uuid()::TEXT, 'security_report_stale_resolved', true, 'informational', false, true, 'host_security', NULL, NULL, NOW()),
    (gen_random_uuid()::TEXT, 'security_collector_degraded_resolved', true, 'informational', false, true, 'host_security', NULL, NULL, NOW())
ON CONFLICT (alert_type) DO NOTHING;

-- Route the watchdog alert types to the built-in Internal Alerts destination so
-- they show on the Alerts page out of the box, as host_down does. The
-- *_resolved types are left out on purpose: routing them here would open a new
-- alert for every "cleared" notice. Types that are disabled above send nothing
-- until an admin enables them.
INSERT INTO notification_routes (id, destination_id, event_types, min_severity, host_group_ids, host_ids, match_rules, enabled, created_at, updated_at)
SELECT 'internal-alerts-host-security', 'internal-alerts',
    '["security_risk_high", "security_brute_force", "security_tmp_exec", "security_password_change", "security_new_listener", "security_new_auth_source", "security_config_drift", "security_privesc_anomaly", "security_report_stale", "security_collector_degraded"]'::jsonb,
    'informational', '[]'::jsonb, '[]'::jsonb, NULL, true, NOW(), NOW()
WHERE EXISTS (SELECT 1 FROM notification_destinations WHERE id = 'internal-alerts')
ON CONFLICT (id) DO NOTHING;

-- The monitor and the notification worker list active alerts by type.
CREATE INDEX IF NOT EXISTS idx_alerts_type_active ON alerts (type) WHERE is_active;

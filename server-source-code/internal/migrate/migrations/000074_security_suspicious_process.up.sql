-- Suspicious-process alert (E1). The process_tree check reports programs
-- started by a web server or database, cron jobs downloading, known miners,
-- and programs run from temp folders or deleted from disk. Each event carries
-- its own severity (critical or warning); default_severity is the fallback.
INSERT INTO alert_config (id, alert_type, is_enabled, default_severity, auto_assign_enabled, notification_enabled, category, check_interval_minutes, metadata, updated_at)
VALUES
    (gen_random_uuid()::TEXT, 'security_suspicious_process', true, 'critical', false, true, 'host_security', 1, NULL, NOW()),
    (gen_random_uuid()::TEXT, 'security_suspicious_process_resolved', true, 'informational', false, true, 'host_security', NULL, NULL, NOW())
ON CONFLICT (alert_type) DO NOTHING;

-- Show it on the Alerts page like the other watchdog types (see 000068), and
-- send it wherever a route already sends temp-folder runs, its closest
-- relative. Resolutions are opt-in per route and are not added.
UPDATE notification_routes
SET event_types = event_types || '["security_suspicious_process"]'::jsonb,
    updated_at = NOW()
WHERE (id = 'internal-alerts-host-security' OR event_types ? 'security_tmp_exec')
  AND NOT event_types ? 'security_suspicious_process';

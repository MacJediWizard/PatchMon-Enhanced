-- Watchdog gap checks (c-sentinel parity).
--   security_config_world_writable: a watched config file any user can change.
--   security_attacker_contact: an open connection to an address that failed
--     logins on a watched host.
--   security_new_outbound: a program connecting to a remote port it has not
--     used before. Off by default like security_new_listener (000068).
INSERT INTO alert_config (id, alert_type, is_enabled, default_severity, auto_assign_enabled, notification_enabled, category, check_interval_minutes, metadata, updated_at)
VALUES
    (gen_random_uuid()::TEXT, 'security_config_world_writable', true, 'warning', false, true, 'host_security', 1, NULL, NOW()),
    (gen_random_uuid()::TEXT, 'security_config_world_writable_resolved', true, 'informational', false, true, 'host_security', NULL, NULL, NOW()),
    (gen_random_uuid()::TEXT, 'security_attacker_contact', true, 'critical', false, true, 'host_security', 1, NULL, NOW()),
    (gen_random_uuid()::TEXT, 'security_attacker_contact_resolved', true, 'informational', false, true, 'host_security', NULL, NULL, NOW()),
    (gen_random_uuid()::TEXT, 'security_new_outbound', false, 'warning', false, true, 'host_security', 1, NULL, NOW()),
    (gen_random_uuid()::TEXT, 'security_new_outbound_resolved', true, 'informational', false, true, 'host_security', NULL, NULL, NOW())
ON CONFLICT (alert_type) DO NOTHING;

-- Show them on the Alerts page like the other watchdog types, and send each
-- wherever a route already sends its closest relative. Resolutions are
-- opt-in per route and are not added.
UPDATE notification_routes
SET event_types = event_types || '["security_config_world_writable"]'::jsonb,
    updated_at = NOW()
WHERE (id = 'internal-alerts-host-security' OR event_types ? 'security_config_drift')
  AND NOT event_types ? 'security_config_world_writable';
UPDATE notification_routes
SET event_types = event_types || '["security_attacker_contact"]'::jsonb,
    updated_at = NOW()
WHERE (id = 'internal-alerts-host-security' OR event_types ? 'security_tmp_exec')
  AND NOT event_types ? 'security_attacker_contact';
UPDATE notification_routes
SET event_types = event_types || '["security_new_outbound"]'::jsonb,
    updated_at = NOW()
WHERE (id = 'internal-alerts-host-security' OR event_types ? 'security_new_listener')
  AND NOT event_types ? 'security_new_outbound';

-- The connections check learns (program, remote port) pairs.
ALTER TABLE host_security_baseline_keys DROP CONSTRAINT IF EXISTS host_security_baseline_keys_kind_check;
ALTER TABLE host_security_baseline_keys ADD CONSTRAINT host_security_baseline_keys_kind_check
    CHECK (kind IN ('listener', 'config', 'process', 'ip', 'user', 'outbound'));

-- The latest processes and connections detail, shown on the host's Security
-- tab. One row per host, overwritten by each report, so it does not grow.
ALTER TABLE host_security_state ADD COLUMN IF NOT EXISTS latest_detail JSONB;

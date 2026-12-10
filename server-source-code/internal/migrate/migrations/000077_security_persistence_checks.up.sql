-- Host persistence checks: SSH login keys, systemd units, kernel modules and
-- privileged (setuid, setgid, file-capability) programs. Each opens one alert
-- type; the kernel module alert fires only for out-of-tree or unsigned
-- modules, so it is on by default.
INSERT INTO alert_config (id, alert_type, is_enabled, default_severity, auto_assign_enabled, notification_enabled, category, check_interval_minutes, metadata, updated_at)
VALUES
    (gen_random_uuid()::TEXT, 'security_ssh_key_change', true, 'warning', false, true, 'host_security', 1, NULL, NOW()),
    (gen_random_uuid()::TEXT, 'security_ssh_key_change_resolved', true, 'informational', false, true, 'host_security', NULL, NULL, NOW()),
    (gen_random_uuid()::TEXT, 'security_unit_change', true, 'warning', false, true, 'host_security', 1, NULL, NOW()),
    (gen_random_uuid()::TEXT, 'security_unit_change_resolved', true, 'informational', false, true, 'host_security', NULL, NULL, NOW()),
    (gen_random_uuid()::TEXT, 'security_new_kernel_module', true, 'warning', false, true, 'host_security', 1, NULL, NOW()),
    (gen_random_uuid()::TEXT, 'security_new_kernel_module_resolved', true, 'informational', false, true, 'host_security', NULL, NULL, NOW()),
    (gen_random_uuid()::TEXT, 'security_kernel_taint', true, 'warning', false, true, 'host_security', 1, NULL, NOW()),
    (gen_random_uuid()::TEXT, 'security_kernel_taint_resolved', true, 'informational', false, true, 'host_security', NULL, NULL, NOW()),
    (gen_random_uuid()::TEXT, 'security_setuid_change', true, 'critical', false, true, 'host_security', 1, NULL, NOW()),
    (gen_random_uuid()::TEXT, 'security_setuid_change_resolved', true, 'informational', false, true, 'host_security', NULL, NULL, NOW())
ON CONFLICT (alert_type) DO NOTHING;

-- Send each wherever a route already sends its closest relative.
-- Resolutions are opt-in per route and are not added.
UPDATE notification_routes
SET event_types = event_types || '["security_ssh_key_change"]'::jsonb,
    updated_at = NOW()
WHERE (id = 'internal-alerts-host-security' OR event_types ? 'security_config_drift')
  AND NOT event_types ? 'security_ssh_key_change';
UPDATE notification_routes
SET event_types = event_types || '["security_unit_change"]'::jsonb,
    updated_at = NOW()
WHERE (id = 'internal-alerts-host-security' OR event_types ? 'security_config_drift')
  AND NOT event_types ? 'security_unit_change';
UPDATE notification_routes
SET event_types = event_types || '["security_new_kernel_module"]'::jsonb,
    updated_at = NOW()
WHERE (id = 'internal-alerts-host-security' OR event_types ? 'security_new_listener')
  AND NOT event_types ? 'security_new_kernel_module';
UPDATE notification_routes
SET event_types = event_types || '["security_kernel_taint"]'::jsonb,
    updated_at = NOW()
WHERE (id = 'internal-alerts-host-security' OR event_types ? 'security_tmp_exec')
  AND NOT event_types ? 'security_kernel_taint';
UPDATE notification_routes
SET event_types = event_types || '["security_setuid_change"]'::jsonb,
    updated_at = NOW()
WHERE (id = 'internal-alerts-host-security' OR event_types ? 'security_tmp_exec')
  AND NOT event_types ? 'security_setuid_change';

ALTER TABLE host_security_baseline_keys DROP CONSTRAINT IF EXISTS host_security_baseline_keys_kind_check;
ALTER TABLE host_security_baseline_keys ADD CONSTRAINT host_security_baseline_keys_kind_check
    CHECK (kind IN ('listener', 'config', 'process', 'ip', 'user', 'outbound', 'ssh_key', 'unit', 'module', 'setuid'));

-- The same SSH key or privileged program change on several hosts.
ALTER TABLE security_incidents DROP CONSTRAINT IF EXISTS security_incidents_kind_check;
ALTER TABLE security_incidents ADD CONSTRAINT security_incidents_kind_check
    CHECK (kind IN ('source_ip', 'tmp_program', 'config_change', 'listener', 'ssh_key', 'setuid'));

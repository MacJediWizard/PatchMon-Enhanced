-- C-Sentinel detection gaps: expected ports that stopped listening, security
-- module (SELinux/AppArmor) denials, permission and owner changes, writes to
-- sensitive files, and extra watched config paths.

-- Extra config paths to watch: fleet-wide and per host. Validated by the
-- server (absolute, under an allowed root, at most 50).
ALTER TABLE settings ADD COLUMN IF NOT EXISTS security_extra_config_paths JSONB NOT NULL DEFAULT '[]';
ALTER TABLE hosts ADD COLUMN IF NOT EXISTS security_extra_paths JSONB NOT NULL DEFAULT '[]';

-- Expected listener key -> reports in a row it was missing.
ALTER TABLE host_security_state ADD COLUMN IF NOT EXISTS listener_misses JSONB NOT NULL DEFAULT '{}';

-- Last reported mode, owner and modified time of watched config files and
-- systemd units, to tell a permission change from a content change.
CREATE TABLE IF NOT EXISTS host_security_file_attrs (
    host_id TEXT NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
    kind TEXT NOT NULL CHECK (kind IN ('config', 'unit')),
    path TEXT NOT NULL,
    sha256 TEXT NOT NULL DEFAULT '',
    mode TEXT NOT NULL DEFAULT '',
    owner TEXT NOT NULL DEFAULT '',
    mtime TIMESTAMP(3),
    updated_at TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (host_id, kind, path)
);

INSERT INTO alert_config (id, alert_type, is_enabled, default_severity, auto_assign_enabled, notification_enabled, category, check_interval_minutes, metadata, updated_at)
VALUES
    (gen_random_uuid()::TEXT, 'security_listener_missing', true, 'warning', false, true, 'host_security', 1, NULL, NOW()),
    (gen_random_uuid()::TEXT, 'security_listener_missing_resolved', true, 'informational', false, true, 'host_security', NULL, NULL, NOW()),
    (gen_random_uuid()::TEXT, 'security_mac_denial', true, 'warning', false, true, 'host_security', 1, NULL, NOW()),
    (gen_random_uuid()::TEXT, 'security_mac_denial_resolved', true, 'informational', false, true, 'host_security', NULL, NULL, NOW()),
    (gen_random_uuid()::TEXT, 'security_config_perm_change', true, 'warning', false, true, 'host_security', 1, NULL, NOW()),
    (gen_random_uuid()::TEXT, 'security_config_perm_change_resolved', true, 'informational', false, true, 'host_security', NULL, NULL, NOW()),
    (gen_random_uuid()::TEXT, 'security_sensitive_file_change', true, 'warning', false, true, 'host_security', 1, NULL, NOW()),
    (gen_random_uuid()::TEXT, 'security_sensitive_file_change_resolved', true, 'informational', false, true, 'host_security', NULL, NULL, NOW())
ON CONFLICT (alert_type) DO NOTHING;

UPDATE notification_routes
SET event_types = event_types || '["security_listener_missing"]'::jsonb,
    updated_at = NOW()
WHERE (id = 'internal-alerts-host-security' OR event_types ? 'security_new_listener')
  AND NOT event_types ? 'security_listener_missing';
UPDATE notification_routes
SET event_types = event_types || '["security_mac_denial"]'::jsonb,
    updated_at = NOW()
WHERE (id = 'internal-alerts-host-security' OR event_types ? 'security_tmp_exec')
  AND NOT event_types ? 'security_mac_denial';
UPDATE notification_routes
SET event_types = event_types || '["security_config_perm_change"]'::jsonb,
    updated_at = NOW()
WHERE (id = 'internal-alerts-host-security' OR event_types ? 'security_config_drift')
  AND NOT event_types ? 'security_config_perm_change';
UPDATE notification_routes
SET event_types = event_types || '["security_sensitive_file_change"]'::jsonb,
    updated_at = NOW()
WHERE (id = 'internal-alerts-host-security' OR event_types ? 'security_config_drift')
  AND NOT event_types ? 'security_sensitive_file_change';

ALTER TABLE host_security_baseline_keys DROP CONSTRAINT IF EXISTS host_security_baseline_keys_kind_check;
ALTER TABLE host_security_baseline_keys ADD CONSTRAINT host_security_baseline_keys_kind_check
    CHECK (kind IN ('listener', 'config', 'process', 'ip', 'user', 'outbound', 'ssh_key', 'unit', 'module', 'setuid', 'mac_denial'));

-- The same permission change to the same file on several hosts.
ALTER TABLE security_incidents DROP CONSTRAINT IF EXISTS security_incidents_kind_check;
ALTER TABLE security_incidents ADD CONSTRAINT security_incidents_kind_check
    CHECK (kind IN ('source_ip', 'tmp_program', 'config_change', 'listener', 'ssh_key', 'setuid', 'perm_change'));

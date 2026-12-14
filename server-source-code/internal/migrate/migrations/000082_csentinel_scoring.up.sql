-- C-Sentinel scoring: tunable scoring and baselines, a per-host check
-- interval, surge and audit anomaly alerts, and the AI command policy.
-- Every default reproduces the behaviour before this migration.

ALTER TABLE settings ADD COLUMN IF NOT EXISTS security_ewma_alpha DOUBLE PRECISION NOT NULL DEFAULT 0.02;
ALTER TABLE settings ADD COLUMN IF NOT EXISTS security_anomaly_sigmas DOUBLE PRECISION NOT NULL DEFAULT 3;
ALTER TABLE settings ADD COLUMN IF NOT EXISTS security_band_elevated INTEGER NOT NULL DEFAULT 16;
ALTER TABLE settings ADD COLUMN IF NOT EXISTS security_band_high INTEGER NOT NULL DEFAULT 40;
ALTER TABLE settings ADD COLUMN IF NOT EXISTS security_band_critical INTEGER NOT NULL DEFAULT 70;
ALTER TABLE settings ADD COLUMN IF NOT EXISTS security_risk_fire INTEGER NOT NULL DEFAULT 16;
ALTER TABLE settings ADD COLUMN IF NOT EXISTS security_risk_clear INTEGER NOT NULL DEFAULT 12;
ALTER TABLE settings ADD COLUMN IF NOT EXISTS security_interval_s INTEGER NOT NULL DEFAULT 300;
-- strict turns warnings into blocked, permissive allows them; blocked is
-- never relaxed. The allow list is [{"pattern": "...", "match": "exact"|"prefix"}].
ALTER TABLE settings ADD COLUMN IF NOT EXISTS ai_policy_level TEXT NOT NULL DEFAULT 'normal';
ALTER TABLE settings ADD COLUMN IF NOT EXISTS ai_command_allowlist JSONB NOT NULL DEFAULT '[]';

ALTER TABLE settings DROP CONSTRAINT IF EXISTS settings_security_ewma_alpha_check;
ALTER TABLE settings ADD CONSTRAINT settings_security_ewma_alpha_check
    CHECK (security_ewma_alpha BETWEEN 0.005 AND 0.5);
ALTER TABLE settings DROP CONSTRAINT IF EXISTS settings_security_anomaly_sigmas_check;
ALTER TABLE settings ADD CONSTRAINT settings_security_anomaly_sigmas_check
    CHECK (security_anomaly_sigmas BETWEEN 2 AND 6);
ALTER TABLE settings DROP CONSTRAINT IF EXISTS settings_security_bands_check;
ALTER TABLE settings ADD CONSTRAINT settings_security_bands_check
    CHECK (1 <= security_band_elevated AND security_band_elevated < security_band_high
           AND security_band_high < security_band_critical AND security_band_critical <= 100);
ALTER TABLE settings DROP CONSTRAINT IF EXISTS settings_security_risk_alert_check;
ALTER TABLE settings ADD CONSTRAINT settings_security_risk_alert_check
    CHECK (1 <= security_risk_clear AND security_risk_clear < security_risk_fire AND security_risk_fire <= 100);
ALTER TABLE settings DROP CONSTRAINT IF EXISTS settings_security_interval_s_check;
ALTER TABLE settings ADD CONSTRAINT settings_security_interval_s_check
    CHECK (security_interval_s BETWEEN 60 AND 3600);
ALTER TABLE settings DROP CONSTRAINT IF EXISTS settings_ai_policy_level_check;
ALTER TABLE settings ADD CONSTRAINT settings_ai_policy_level_check
    CHECK (ai_policy_level IN ('strict', 'normal', 'permissive'));

-- NULL means the host uses the global interval.
ALTER TABLE hosts ADD COLUMN IF NOT EXISTS security_interval_s INTEGER;
ALTER TABLE hosts DROP CONSTRAINT IF EXISTS hosts_security_interval_s_check;
ALTER TABLE hosts ADD CONSTRAINT hosts_security_interval_s_check
    CHECK (security_interval_s IS NULL OR security_interval_s BETWEEN 60 AND 3600);

-- Per metric {"open": bool, "below": int}: surge and audit anomaly alerts
-- stay open until the metric is normal for a few reports in a row.
ALTER TABLE host_security_state ADD COLUMN IF NOT EXISTS anomaly_state JSONB NOT NULL DEFAULT '{}';

INSERT INTO alert_config (id, alert_type, is_enabled, default_severity, auto_assign_enabled, notification_enabled, category, check_interval_minutes, metadata, updated_at)
VALUES
    (gen_random_uuid()::TEXT, 'security_process_surge', true, 'warning', false, true, 'host_security', 1, NULL, NOW()),
    (gen_random_uuid()::TEXT, 'security_process_surge_resolved', true, 'informational', false, true, 'host_security', NULL, NULL, NOW()),
    (gen_random_uuid()::TEXT, 'security_connection_surge', true, 'warning', false, true, 'host_security', 1, NULL, NOW()),
    (gen_random_uuid()::TEXT, 'security_connection_surge_resolved', true, 'informational', false, true, 'host_security', NULL, NULL, NOW()),
    (gen_random_uuid()::TEXT, 'security_audit_anomaly', true, 'warning', false, true, 'host_security', 1, NULL, NOW()),
    (gen_random_uuid()::TEXT, 'security_audit_anomaly_resolved', true, 'informational', false, true, 'host_security', NULL, NULL, NOW())
ON CONFLICT (alert_type) DO NOTHING;

UPDATE notification_routes
SET event_types = event_types || '["security_process_surge"]'::jsonb,
    updated_at = NOW()
WHERE (id = 'internal-alerts-host-security' OR event_types ? 'security_risk_high')
  AND NOT event_types ? 'security_process_surge';
UPDATE notification_routes
SET event_types = event_types || '["security_connection_surge"]'::jsonb,
    updated_at = NOW()
WHERE (id = 'internal-alerts-host-security' OR event_types ? 'security_risk_high')
  AND NOT event_types ? 'security_connection_surge';
UPDATE notification_routes
SET event_types = event_types || '["security_audit_anomaly"]'::jsonb,
    updated_at = NOW()
WHERE (id = 'internal-alerts-host-security' OR event_types ? 'security_privesc_anomaly')
  AND NOT event_types ? 'security_audit_anomaly';

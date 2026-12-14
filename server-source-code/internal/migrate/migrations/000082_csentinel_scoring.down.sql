UPDATE notification_routes
SET event_types = (
        SELECT COALESCE(jsonb_agg(t), '[]'::jsonb)
        FROM jsonb_array_elements_text(event_types) AS x(t)
        WHERE t NOT IN (
            'security_process_surge', 'security_process_surge_resolved',
            'security_connection_surge', 'security_connection_surge_resolved',
            'security_audit_anomaly', 'security_audit_anomaly_resolved'
        )
    ),
    updated_at = NOW()
WHERE event_types ?| ARRAY[
    'security_process_surge', 'security_process_surge_resolved',
    'security_connection_surge', 'security_connection_surge_resolved',
    'security_audit_anomaly', 'security_audit_anomaly_resolved'
];

DELETE FROM alert_config WHERE alert_type IN (
    'security_process_surge', 'security_process_surge_resolved',
    'security_connection_surge', 'security_connection_surge_resolved',
    'security_audit_anomaly', 'security_audit_anomaly_resolved'
);

ALTER TABLE host_security_state DROP COLUMN IF EXISTS anomaly_state;

ALTER TABLE hosts DROP CONSTRAINT IF EXISTS hosts_security_interval_s_check;
ALTER TABLE hosts DROP COLUMN IF EXISTS security_interval_s;

ALTER TABLE settings DROP CONSTRAINT IF EXISTS settings_ai_policy_level_check;
ALTER TABLE settings DROP CONSTRAINT IF EXISTS settings_security_interval_s_check;
ALTER TABLE settings DROP CONSTRAINT IF EXISTS settings_security_risk_alert_check;
ALTER TABLE settings DROP CONSTRAINT IF EXISTS settings_security_bands_check;
ALTER TABLE settings DROP CONSTRAINT IF EXISTS settings_security_anomaly_sigmas_check;
ALTER TABLE settings DROP CONSTRAINT IF EXISTS settings_security_ewma_alpha_check;
ALTER TABLE settings DROP COLUMN IF EXISTS ai_command_allowlist;
ALTER TABLE settings DROP COLUMN IF EXISTS ai_policy_level;
ALTER TABLE settings DROP COLUMN IF EXISTS security_interval_s;
ALTER TABLE settings DROP COLUMN IF EXISTS security_risk_clear;
ALTER TABLE settings DROP COLUMN IF EXISTS security_risk_fire;
ALTER TABLE settings DROP COLUMN IF EXISTS security_band_critical;
ALTER TABLE settings DROP COLUMN IF EXISTS security_band_high;
ALTER TABLE settings DROP COLUMN IF EXISTS security_band_elevated;
ALTER TABLE settings DROP COLUMN IF EXISTS security_anomaly_sigmas;
ALTER TABLE settings DROP COLUMN IF EXISTS security_ewma_alpha;

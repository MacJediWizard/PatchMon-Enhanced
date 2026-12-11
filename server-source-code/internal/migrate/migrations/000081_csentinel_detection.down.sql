DELETE FROM security_incidents WHERE kind = 'perm_change';
ALTER TABLE security_incidents DROP CONSTRAINT IF EXISTS security_incidents_kind_check;
ALTER TABLE security_incidents ADD CONSTRAINT security_incidents_kind_check
    CHECK (kind IN ('source_ip', 'tmp_program', 'config_change', 'listener', 'ssh_key', 'setuid'));

DELETE FROM host_security_baseline_keys WHERE kind = 'mac_denial';
ALTER TABLE host_security_baseline_keys DROP CONSTRAINT IF EXISTS host_security_baseline_keys_kind_check;
ALTER TABLE host_security_baseline_keys ADD CONSTRAINT host_security_baseline_keys_kind_check
    CHECK (kind IN ('listener', 'config', 'process', 'ip', 'user', 'outbound', 'ssh_key', 'unit', 'module', 'setuid'));

UPDATE notification_routes
SET event_types = (
        SELECT COALESCE(jsonb_agg(t), '[]'::jsonb)
        FROM jsonb_array_elements_text(event_types) AS x(t)
        WHERE t NOT IN (
            'security_listener_missing', 'security_listener_missing_resolved',
            'security_mac_denial', 'security_mac_denial_resolved',
            'security_config_perm_change', 'security_config_perm_change_resolved',
            'security_sensitive_file_change', 'security_sensitive_file_change_resolved'
        )
    ),
    updated_at = NOW()
WHERE event_types ?| ARRAY[
    'security_listener_missing', 'security_listener_missing_resolved',
    'security_mac_denial', 'security_mac_denial_resolved',
    'security_config_perm_change', 'security_config_perm_change_resolved',
    'security_sensitive_file_change', 'security_sensitive_file_change_resolved'
];

DELETE FROM alert_config WHERE alert_type IN (
    'security_listener_missing', 'security_listener_missing_resolved',
    'security_mac_denial', 'security_mac_denial_resolved',
    'security_config_perm_change', 'security_config_perm_change_resolved',
    'security_sensitive_file_change', 'security_sensitive_file_change_resolved'
);

DROP TABLE IF EXISTS host_security_file_attrs;
ALTER TABLE host_security_state DROP COLUMN IF EXISTS listener_misses;
ALTER TABLE hosts DROP COLUMN IF EXISTS security_extra_paths;
ALTER TABLE settings DROP COLUMN IF EXISTS security_extra_config_paths;

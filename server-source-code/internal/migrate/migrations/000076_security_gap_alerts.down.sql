ALTER TABLE host_security_state DROP COLUMN IF EXISTS latest_detail;

DELETE FROM host_security_baseline_keys WHERE kind = 'outbound';
ALTER TABLE host_security_baseline_keys DROP CONSTRAINT IF EXISTS host_security_baseline_keys_kind_check;
ALTER TABLE host_security_baseline_keys ADD CONSTRAINT host_security_baseline_keys_kind_check
    CHECK (kind IN ('listener', 'config', 'process', 'ip', 'user'));

UPDATE notification_routes
SET event_types = (
        SELECT COALESCE(jsonb_agg(t), '[]'::jsonb)
        FROM jsonb_array_elements_text(event_types) AS x(t)
        WHERE t NOT IN (
            'security_config_world_writable', 'security_config_world_writable_resolved',
            'security_attacker_contact', 'security_attacker_contact_resolved',
            'security_new_outbound', 'security_new_outbound_resolved'
        )
    ),
    updated_at = NOW()
WHERE event_types ?| ARRAY[
    'security_config_world_writable', 'security_config_world_writable_resolved',
    'security_attacker_contact', 'security_attacker_contact_resolved',
    'security_new_outbound', 'security_new_outbound_resolved'
];

DELETE FROM alert_config WHERE alert_type IN (
    'security_config_world_writable', 'security_config_world_writable_resolved',
    'security_attacker_contact', 'security_attacker_contact_resolved',
    'security_new_outbound', 'security_new_outbound_resolved'
);

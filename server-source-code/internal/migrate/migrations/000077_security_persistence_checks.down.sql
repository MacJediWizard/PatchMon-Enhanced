DELETE FROM security_incidents WHERE kind IN ('ssh_key', 'setuid');
ALTER TABLE security_incidents DROP CONSTRAINT IF EXISTS security_incidents_kind_check;
ALTER TABLE security_incidents ADD CONSTRAINT security_incidents_kind_check
    CHECK (kind IN ('source_ip', 'tmp_program', 'config_change', 'listener'));

DELETE FROM host_security_baseline_keys WHERE kind IN ('ssh_key', 'unit', 'module', 'setuid');
ALTER TABLE host_security_baseline_keys DROP CONSTRAINT IF EXISTS host_security_baseline_keys_kind_check;
ALTER TABLE host_security_baseline_keys ADD CONSTRAINT host_security_baseline_keys_kind_check
    CHECK (kind IN ('listener', 'config', 'process', 'ip', 'user', 'outbound'));

UPDATE notification_routes
SET event_types = (
        SELECT COALESCE(jsonb_agg(t), '[]'::jsonb)
        FROM jsonb_array_elements_text(event_types) AS x(t)
        WHERE t NOT IN (
            'security_ssh_key_change', 'security_ssh_key_change_resolved',
            'security_unit_change', 'security_unit_change_resolved',
            'security_new_kernel_module', 'security_new_kernel_module_resolved',
            'security_kernel_taint', 'security_kernel_taint_resolved',
            'security_setuid_change', 'security_setuid_change_resolved'
        )
    ),
    updated_at = NOW()
WHERE event_types ?| ARRAY[
    'security_ssh_key_change', 'security_ssh_key_change_resolved',
    'security_unit_change', 'security_unit_change_resolved',
    'security_new_kernel_module', 'security_new_kernel_module_resolved',
    'security_kernel_taint', 'security_kernel_taint_resolved',
    'security_setuid_change', 'security_setuid_change_resolved'
];

DELETE FROM alert_config WHERE alert_type IN (
    'security_ssh_key_change', 'security_ssh_key_change_resolved',
    'security_unit_change', 'security_unit_change_resolved',
    'security_new_kernel_module', 'security_new_kernel_module_resolved',
    'security_kernel_taint', 'security_kernel_taint_resolved',
    'security_setuid_change', 'security_setuid_change_resolved'
);

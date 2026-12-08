UPDATE notification_routes
SET event_types = (
        SELECT COALESCE(jsonb_agg(t), '[]'::jsonb)
        FROM jsonb_array_elements_text(event_types) AS x(t)
        WHERE t NOT IN ('security_suspicious_process', 'security_suspicious_process_resolved')
    ),
    updated_at = NOW()
WHERE event_types ?| ARRAY['security_suspicious_process', 'security_suspicious_process_resolved'];

DELETE FROM alert_config WHERE alert_type IN (
    'security_suspicious_process', 'security_suspicious_process_resolved'
);

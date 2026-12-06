UPDATE notification_routes
SET event_types = (
        SELECT COALESCE(jsonb_agg(t), '[]'::jsonb)
        FROM jsonb_array_elements_text(event_types) AS x(t)
        WHERE t NOT IN ('security_fleet_attacker', 'security_incident')
    ),
    updated_at = NOW()
WHERE id = 'internal-alerts-host-security';

DELETE FROM alert_config WHERE alert_type IN (
    'security_fleet_attacker', 'security_incident',
    'security_fleet_attacker_resolved', 'security_incident_resolved'
);

DROP INDEX IF EXISTS idx_host_security_events_open_last;
DROP TABLE IF EXISTS security_incidents;
DROP TABLE IF EXISTS host_security_attack_ips;

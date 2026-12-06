-- Security watchdog correlation across hosts (PR-11).
--
-- host_security_attack_ips: one row per address and host that saw failed
-- logins from it. An address failing on three or more hosts within a day adds
-- the FLEET_ATTACKER factor to each host's risk score and raises
-- security_fleet_attacker. Rows not seen for 30 days are deleted.
CREATE TABLE IF NOT EXISTS host_security_attack_ips (
    ip TEXT NOT NULL,
    host_id TEXT NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
    first_seen TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    last_seen TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    failures BIGINT NOT NULL DEFAULT 0,
    PRIMARY KEY (ip, host_id)
);
CREATE INDEX IF NOT EXISTS idx_host_security_attack_ips_last ON host_security_attack_ips (last_seen);

-- security_incidents: the same thing seen on two or more hosts within 30
-- minutes (one attacking address, one program run from a temp folder, one
-- config file changed to the same content, one new listening port). kind and
-- indicator say what was shared. The ai_* columns are filled by the AI
-- features later and stay empty until then.
CREATE TABLE IF NOT EXISTS security_incidents (
    id TEXT PRIMARY KEY,
    kind TEXT NOT NULL CHECK (kind IN ('source_ip', 'tmp_program', 'config_change', 'listener')),
    indicator TEXT NOT NULL,
    host_ids TEXT[] NOT NULL DEFAULT '{}',
    event_ids TEXT[] NOT NULL DEFAULT '{}',
    first_seen TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    last_seen TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    status TEXT NOT NULL DEFAULT 'open' CHECK (status IN ('open', 'resolved')),
    resolved_at TIMESTAMP(3),
    ai_title TEXT,
    ai_summary TEXT,
    ai_run_id TEXT,
    created_at TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_security_incidents_open ON security_incidents (kind, indicator) WHERE status = 'open';
CREATE INDEX IF NOT EXISTS idx_security_incidents_last ON security_incidents (last_seen DESC);

-- The correlation step reads recent open events across hosts every minute.
CREATE INDEX IF NOT EXISTS idx_host_security_events_open_last ON host_security_events (last_seen) WHERE resolved_at IS NULL;

INSERT INTO alert_config (id, alert_type, is_enabled, default_severity, auto_assign_enabled, notification_enabled, category, check_interval_minutes, metadata, updated_at)
VALUES
    (gen_random_uuid()::TEXT, 'security_fleet_attacker', true, 'warning', false, true, 'host_security', 5, NULL, NOW()),
    (gen_random_uuid()::TEXT, 'security_incident', true, 'warning', false, true, 'host_security', 1, NULL, NOW()),
    (gen_random_uuid()::TEXT, 'security_fleet_attacker_resolved', true, 'informational', false, true, 'host_security', NULL, NULL, NOW()),
    (gen_random_uuid()::TEXT, 'security_incident_resolved', true, 'informational', false, true, 'host_security', NULL, NULL, NOW())
ON CONFLICT (alert_type) DO NOTHING;

-- Show them on the Alerts page like the other watchdog types (see 000068).
UPDATE notification_routes
SET event_types = event_types || (
        SELECT COALESCE(jsonb_agg(t), '[]'::jsonb)
        FROM jsonb_array_elements_text('["security_fleet_attacker", "security_incident"]'::jsonb) AS x(t)
        WHERE NOT event_types ? t
    ),
    updated_at = NOW()
WHERE id = 'internal-alerts-host-security';

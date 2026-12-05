-- 000067: host security watchdog (c-sentinel style) core tables.
--
-- Agents with the "security" integration send a report every interval. The
-- server scores it, keeps per-host baselines and records events. Usernames in
-- reports are already hashed by the agent with a per-host salt
-- (host_security_salts), so the server never stores raw usernames.
--
-- Retention (AgentReportsCleanup): reports and resolved events 30 days, hourly
-- rollups 400 days. Pinned baseline keys are never removed.

ALTER TABLE hosts ADD COLUMN IF NOT EXISTS security_enabled BOOLEAN NOT NULL DEFAULT false;
ALTER TABLE hosts ADD COLUMN IF NOT EXISTS security_collectors JSONB NOT NULL DEFAULT '{}';

CREATE TABLE IF NOT EXISTS host_security_salts (
    host_id TEXT PRIMARY KEY REFERENCES hosts(id) ON DELETE CASCADE,
    salt_id TEXT NOT NULL,
    salt BYTEA NOT NULL,
    created_at TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS host_security_reports (
    id TEXT PRIMARY KEY,
    host_id TEXT NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
    collected_at TIMESTAMP(3) NOT NULL,
    received_at TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    schema_version INTEGER NOT NULL,
    salt_id TEXT,
    coverage_ok INTEGER NOT NULL DEFAULT 0,
    coverage_total INTEGER NOT NULL DEFAULT 0,
    risk_score INTEGER,
    posture TEXT NOT NULL,
    factors JSONB NOT NULL DEFAULT '[]',
    collector_status JSONB NOT NULL DEFAULT '{}',
    metrics JSONB NOT NULL DEFAULT '{}'
);
CREATE INDEX IF NOT EXISTS idx_host_security_reports_host_collected ON host_security_reports (host_id, collected_at DESC);
CREATE INDEX IF NOT EXISTS idx_host_security_reports_received ON host_security_reports (received_at);

-- phase: learning (< 10 samples), calibrating (10-50), learned (> 50).
CREATE TABLE IF NOT EXISTS host_security_state (
    host_id TEXT PRIMARY KEY REFERENCES hosts(id) ON DELETE CASCADE,
    last_report_at TIMESTAMP(3),
    sample_count INTEGER NOT NULL DEFAULT 0,
    phase TEXT NOT NULL DEFAULT 'learning',
    risk_score INTEGER,
    posture TEXT NOT NULL DEFAULT 'LEARNING',
    risk_high_since TIMESTAMP(3),
    below_clear_count INTEGER NOT NULL DEFAULT 0,
    accepted_hashes JSONB NOT NULL DEFAULT '{}',
    expected_salt_id TEXT,
    last_factors JSONB NOT NULL DEFAULT '[]',
    updated_at TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP
);

-- Welford (n <= 50) then EWMA running statistics per numeric metric.
CREATE TABLE IF NOT EXISTS host_security_baselines (
    host_id TEXT NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
    metric TEXT NOT NULL,
    n INTEGER NOT NULL DEFAULT 0,
    mean DOUBLE PRECISION NOT NULL DEFAULT 0,
    m2 DOUBLE PRECISION NOT NULL DEFAULT 0,
    ewma_mean DOUBLE PRECISION NOT NULL DEFAULT 0,
    ewma_var DOUBLE PRECISION NOT NULL DEFAULT 0,
    updated_at TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (host_id, metric)
);

-- Known-good set members. kind: listener, config, process, ip, user.
-- source: learned (auto, only while calibrating), accepted, pinned.
CREATE TABLE IF NOT EXISTS host_security_baseline_keys (
    host_id TEXT NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
    kind TEXT NOT NULL CHECK (kind IN ('listener', 'config', 'process', 'ip', 'user')),
    key TEXT NOT NULL,
    source TEXT NOT NULL DEFAULT 'learned' CHECK (source IN ('learned', 'accepted', 'pinned')),
    first_seen TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    last_seen TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    accepted_by_user_id TEXT REFERENCES users(id) ON DELETE SET NULL,
    PRIMARY KEY (host_id, kind, key)
);

-- One open event per (host, condition_key); a repeat bumps count/last_seen.
-- Event ids are what AI output must cite.
CREATE TABLE IF NOT EXISTS host_security_events (
    id TEXT PRIMARY KEY,
    host_id TEXT NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
    type TEXT NOT NULL,
    severity TEXT NOT NULL,
    condition_key TEXT NOT NULL,
    evidence JSONB NOT NULL DEFAULT '{}',
    first_seen TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    last_seen TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    count INTEGER NOT NULL DEFAULT 1,
    resolved_at TIMESTAMP(3)
);
CREATE INDEX IF NOT EXISTS idx_host_security_events_host_last ON host_security_events (host_id, last_seen DESC);
CREATE UNIQUE INDEX IF NOT EXISTS uq_host_security_events_open ON host_security_events (host_id, condition_key) WHERE resolved_at IS NULL;

CREATE TABLE IF NOT EXISTS host_security_hourly (
    host_id TEXT NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
    hour TIMESTAMP(3) NOT NULL,
    max_risk INTEGER NOT NULL DEFAULT 0,
    risk_sum INTEGER NOT NULL DEFAULT 0,
    reports INTEGER NOT NULL DEFAULT 0,
    auth_failures INTEGER NOT NULL DEFAULT 0,
    events INTEGER NOT NULL DEFAULT 0,
    coverage_ok INTEGER NOT NULL DEFAULT 0,
    coverage_total INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (host_id, hour)
);
CREATE INDEX IF NOT EXISTS idx_host_security_hourly_hour ON host_security_hourly (hour);

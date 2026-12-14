-- C-Sentinel controls: per-report history snapshots and how peer addresses
-- of the connections check are stored. Every default keeps the behaviour
-- before this migration (no history was kept; addresses are stored in full).

-- One snapshot per report: the host's latest detail, listeners, watched files
-- and open events as they stood after the report was read. Kept for
-- security_history_days days, at most security_history_max per host.
CREATE TABLE IF NOT EXISTS host_security_report_details (
    report_id TEXT PRIMARY KEY REFERENCES host_security_reports(id) ON DELETE CASCADE,
    host_id TEXT NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
    collected_at TIMESTAMP(3) NOT NULL,
    received_at TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    detail JSONB NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_host_security_report_details_host
    ON host_security_report_details (host_id, received_at DESC);
CREATE INDEX IF NOT EXISTS idx_host_security_report_details_received
    ON host_security_report_details (received_at);

ALTER TABLE settings ADD COLUMN IF NOT EXISTS security_history_days INTEGER NOT NULL DEFAULT 7;
ALTER TABLE settings ADD COLUMN IF NOT EXISTS security_history_max INTEGER NOT NULL DEFAULT 500;
-- full keeps peer addresses as sent; redacted keeps the /24 (IPv4) or /48
-- (IPv6) network and a keyed hash of the address. Addresses on the attack
-- list are always kept in full.
ALTER TABLE settings ADD COLUMN IF NOT EXISTS security_peer_ip_storage TEXT NOT NULL DEFAULT 'full';

ALTER TABLE settings DROP CONSTRAINT IF EXISTS settings_security_history_days_check;
ALTER TABLE settings ADD CONSTRAINT settings_security_history_days_check
    CHECK (security_history_days BETWEEN 1 AND 30);
ALTER TABLE settings DROP CONSTRAINT IF EXISTS settings_security_history_max_check;
ALTER TABLE settings ADD CONSTRAINT settings_security_history_max_check
    CHECK (security_history_max BETWEEN 10 AND 2000);
ALTER TABLE settings DROP CONSTRAINT IF EXISTS settings_security_peer_ip_storage_check;
ALTER TABLE settings ADD CONSTRAINT settings_security_peer_ip_storage_check
    CHECK (security_peer_ip_storage IN ('full', 'redacted'));

-- The server-only key for redacted peer addresses. It is never sent to an
-- agent (the per-host salt is) and never returned by any API, so a stored
-- hash cannot be matched against the 256 (or 2^80) addresses of its network.
CREATE TABLE IF NOT EXISTS security_peer_ip_key (
    id SMALLINT PRIMARY KEY DEFAULT 1 CHECK (id = 1),
    key BYTEA NOT NULL,
    created_at TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP
);

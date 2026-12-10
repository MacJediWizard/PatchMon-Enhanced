-- Exposure facts and AI hints for the security watchdog.
-- host_security_listeners keeps the latest listening set per host, so patch
-- priority can tell which pending updates own a reachable port.
CREATE TABLE IF NOT EXISTS host_security_listeners (
    host_id TEXT NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
    proto TEXT NOT NULL,
    addr TEXT NOT NULL,
    port INTEGER NOT NULL,
    proc TEXT NOT NULL DEFAULT '',
    pkg TEXT NOT NULL DEFAULT '',
    lib_pkgs TEXT[] NOT NULL DEFAULT '{}',
    updated_at TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (host_id, proto, addr, port)
);
CREATE INDEX IF NOT EXISTS idx_host_security_listeners_port ON host_security_listeners (host_id, port);
CREATE INDEX IF NOT EXISTS idx_host_security_listeners_pkg ON host_security_listeners (pkg) WHERE pkg <> '';
CREATE INDEX IF NOT EXISTS idx_host_security_listeners_libs ON host_security_listeners USING GIN (lib_pkgs);

-- Consecutive failed listener reports; rows are dropped at two.
ALTER TABLE host_security_state ADD COLUMN IF NOT EXISTS listener_failures INTEGER NOT NULL DEFAULT 0;

-- Outbound destinations per program, kept 30 days.
CREATE TABLE IF NOT EXISTS host_security_peers (
    host_id TEXT NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
    exe TEXT NOT NULL,
    comm TEXT NOT NULL,
    raddr TEXT NOT NULL,
    rport INTEGER NOT NULL,
    last_seen TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (host_id, exe, raddr, rport)
);
CREATE INDEX IF NOT EXISTS idx_host_security_peers_raddr ON host_security_peers (host_id, raddr);
CREATE INDEX IF NOT EXISTS idx_host_security_peers_last_seen ON host_security_peers (last_seen);

-- Both new AI features are off until an admin turns them on.
ALTER TABLE settings
    ADD COLUMN IF NOT EXISTS ai_accept_hints_enabled BOOLEAN NOT NULL DEFAULT false,
    ADD COLUMN IF NOT EXISTS ai_patch_priority_enabled BOOLEAN NOT NULL DEFAULT false;

ALTER TABLE ai_runs ADD COLUMN IF NOT EXISTS input_digest TEXT NOT NULL DEFAULT '';
ALTER TABLE ai_runs DROP CONSTRAINT IF EXISTS ai_runs_feature_check;
ALTER TABLE ai_runs ADD CONSTRAINT ai_runs_feature_check
    CHECK (feature IN ('triage', 'brief', 'correlation', 'review', 'accept_hint', 'patch_priority'));

-- Make every agent resend its listeners, so the new table fills.
UPDATE host_security_state SET accepted_hashes = accepted_hashes - 'listeners'
WHERE accepted_hashes ? 'listeners';

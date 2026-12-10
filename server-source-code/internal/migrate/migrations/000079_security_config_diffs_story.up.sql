-- Redacted config change diffs sent by agents, and the two optional AI
-- features that explain them and tell an incident's story.
-- One row per change; a resend of the same change never overwrites it.
CREATE TABLE IF NOT EXISTS host_security_config_diffs (
    id            TEXT PRIMARY KEY,
    host_id       TEXT NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
    path          TEXT NOT NULL,
    source        TEXT NOT NULL CHECK (source IN ('config', 'unit')),
    sha256_before TEXT NOT NULL DEFAULT '',
    sha256_after  TEXT NOT NULL,
    status        TEXT NOT NULL CHECK (status IN ('ok', 'too_large', 'binary', 'withheld', 'too_many', 'hidden_only')),
    lines         JSONB NOT NULL DEFAULT '[]'::jsonb CHECK (octet_length(lines::text) <= 65536),
    added         INT NOT NULL DEFAULT 0,
    removed       INT NOT NULL DEFAULT 0,
    redacted      INT NOT NULL DEFAULT 0,
    truncated     BOOLEAN NOT NULL DEFAULT false,
    created_at    TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    UNIQUE (host_id, path, sha256_before, sha256_after)
);
CREATE INDEX IF NOT EXISTS idx_host_security_config_diffs_host_path ON host_security_config_diffs (host_id, path, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_host_security_config_diffs_host_created ON host_security_config_diffs (host_id, created_at);

-- Both AI features are off until an admin turns them on; content capture is
-- on (it is the deterministic core) and can be turned off.
ALTER TABLE settings
    ADD COLUMN IF NOT EXISTS ai_config_explain_enabled BOOLEAN NOT NULL DEFAULT false,
    ADD COLUMN IF NOT EXISTS ai_incident_story_enabled BOOLEAN NOT NULL DEFAULT false,
    ADD COLUMN IF NOT EXISTS security_config_diffs_enabled BOOLEAN NOT NULL DEFAULT true;

ALTER TABLE ai_runs DROP CONSTRAINT IF EXISTS ai_runs_feature_check;
ALTER TABLE ai_runs ADD CONSTRAINT ai_runs_feature_check
    CHECK (feature IN ('triage', 'brief', 'correlation', 'review', 'accept_hint', 'patch_priority', 'config_explain', 'incident_story'));

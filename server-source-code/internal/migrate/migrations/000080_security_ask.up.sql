-- Optional AI that maps a plain-English question to one saved security query.
-- Off until an admin turns it on.
ALTER TABLE settings ADD COLUMN IF NOT EXISTS ai_security_ask_enabled BOOLEAN NOT NULL DEFAULT false;

ALTER TABLE ai_runs DROP CONSTRAINT IF EXISTS ai_runs_feature_check;
ALTER TABLE ai_runs ADD CONSTRAINT ai_runs_feature_check
    CHECK (feature IN ('triage', 'brief', 'correlation', 'review', 'accept_hint', 'patch_priority', 'config_explain', 'incident_story', 'security_ask'));

-- Fleet-wide "since" scans for ask queries (the existing indexes lead with host_id).
CREATE INDEX IF NOT EXISTS idx_host_security_config_diffs_created ON host_security_config_diffs (created_at DESC);
CREATE INDEX IF NOT EXISTS idx_host_security_events_last ON host_security_events (last_seen DESC);

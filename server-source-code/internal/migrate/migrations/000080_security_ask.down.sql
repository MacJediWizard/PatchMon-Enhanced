DROP INDEX IF EXISTS idx_host_security_events_last;
DROP INDEX IF EXISTS idx_host_security_config_diffs_created;

DELETE FROM ai_runs WHERE feature = 'security_ask';
ALTER TABLE ai_runs DROP CONSTRAINT IF EXISTS ai_runs_feature_check;
ALTER TABLE ai_runs ADD CONSTRAINT ai_runs_feature_check
    CHECK (feature IN ('triage', 'brief', 'correlation', 'review', 'accept_hint', 'patch_priority', 'config_explain', 'incident_story'));

ALTER TABLE settings DROP COLUMN IF EXISTS ai_security_ask_enabled;

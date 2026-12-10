DELETE FROM ai_runs WHERE feature IN ('config_explain', 'incident_story');
ALTER TABLE ai_runs DROP CONSTRAINT IF EXISTS ai_runs_feature_check;
ALTER TABLE ai_runs ADD CONSTRAINT ai_runs_feature_check
    CHECK (feature IN ('triage', 'brief', 'correlation', 'review', 'accept_hint', 'patch_priority'));

ALTER TABLE settings
    DROP COLUMN IF EXISTS security_config_diffs_enabled,
    DROP COLUMN IF EXISTS ai_incident_story_enabled,
    DROP COLUMN IF EXISTS ai_config_explain_enabled;

DROP TABLE IF EXISTS host_security_config_diffs;

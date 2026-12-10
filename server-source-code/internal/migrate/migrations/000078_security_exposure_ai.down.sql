DELETE FROM ai_runs WHERE feature IN ('accept_hint', 'patch_priority');
ALTER TABLE ai_runs DROP CONSTRAINT IF EXISTS ai_runs_feature_check;
ALTER TABLE ai_runs ADD CONSTRAINT ai_runs_feature_check
    CHECK (feature IN ('triage', 'brief', 'correlation', 'review'));
ALTER TABLE ai_runs DROP COLUMN IF EXISTS input_digest;
ALTER TABLE settings DROP COLUMN IF EXISTS ai_accept_hints_enabled, DROP COLUMN IF EXISTS ai_patch_priority_enabled;
ALTER TABLE host_security_state DROP COLUMN IF EXISTS listener_failures;
DROP TABLE IF EXISTS host_security_peers;
DROP TABLE IF EXISTS host_security_listeners;

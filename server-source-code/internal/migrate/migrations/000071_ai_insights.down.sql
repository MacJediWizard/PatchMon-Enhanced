DROP INDEX IF EXISTS idx_security_incidents_unnamed;
UPDATE security_incidents SET ai_title = NULL, ai_summary = NULL, ai_run_id = NULL WHERE ai_run_id IS NOT NULL;
DROP TABLE IF EXISTS security_ai_reviews;
DROP TABLE IF EXISTS ai_runs;
ALTER TABLE settings
    DROP COLUMN IF EXISTS ai_daily_token_budget,
    DROP COLUMN IF EXISTS ai_review_enabled,
    DROP COLUMN IF EXISTS ai_correlation_enabled,
    DROP COLUMN IF EXISTS ai_brief_enabled,
    DROP COLUMN IF EXISTS ai_triage_enabled,
    DROP COLUMN IF EXISTS ai_insights_enabled,
    DROP COLUMN IF EXISTS ai_base_url;

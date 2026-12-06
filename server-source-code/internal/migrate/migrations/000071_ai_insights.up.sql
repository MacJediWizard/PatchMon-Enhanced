-- AI Insights for the security watchdog (PR-12..16).
--
-- AI Insights reuse the provider, model and key of the AI assistant. They have
-- their own master switch (off until an admin turns it on), one switch per
-- feature and a daily token budget. ai_base_url is only used by the
-- openai_compatible provider (a self-hosted server such as Ollama or vLLM).
ALTER TABLE settings
    ADD COLUMN IF NOT EXISTS ai_base_url TEXT,
    ADD COLUMN IF NOT EXISTS ai_insights_enabled BOOLEAN NOT NULL DEFAULT false,
    ADD COLUMN IF NOT EXISTS ai_triage_enabled BOOLEAN NOT NULL DEFAULT true,
    ADD COLUMN IF NOT EXISTS ai_brief_enabled BOOLEAN NOT NULL DEFAULT true,
    ADD COLUMN IF NOT EXISTS ai_correlation_enabled BOOLEAN NOT NULL DEFAULT true,
    ADD COLUMN IF NOT EXISTS ai_review_enabled BOOLEAN NOT NULL DEFAULT true,
    ADD COLUMN IF NOT EXISTS ai_daily_token_budget INTEGER NOT NULL DEFAULT 200000;

-- ai_runs: one row per AI Insights call, kept 90 days. status says what
-- happened: ok (output used), dropped (the reply failed validation), failed
-- (provider error or timeout), budget (daily budget spent, not called) or
-- disabled. subject_type/subject_id say what the run was about (a host, an
-- incident, a report). output is the validated reply, already de-aliased.
CREATE TABLE IF NOT EXISTS ai_runs (
    id TEXT PRIMARY KEY,
    feature TEXT NOT NULL CHECK (feature IN ('triage', 'brief', 'correlation', 'review')),
    status TEXT NOT NULL CHECK (status IN ('ok', 'dropped', 'failed', 'budget', 'disabled')),
    provider TEXT NOT NULL DEFAULT '',
    model TEXT NOT NULL DEFAULT '',
    prompt_tokens INTEGER NOT NULL DEFAULT 0,
    completion_tokens INTEGER NOT NULL DEFAULT 0,
    subject_type TEXT,
    subject_id TEXT,
    output JSONB,
    error TEXT,
    duration_ms INTEGER NOT NULL DEFAULT 0,
    created_at TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_ai_runs_subject ON ai_runs (feature, subject_type, subject_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_ai_runs_created ON ai_runs (created_at);

-- security_ai_reviews: observations from the nightly anomaly review of learned
-- hosts. They never raise alerts; an admin reads and dismisses them.
CREATE TABLE IF NOT EXISTS security_ai_reviews (
    id TEXT PRIMARY KEY,
    host_id TEXT NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
    run_id TEXT NOT NULL REFERENCES ai_runs(id) ON DELETE CASCADE,
    observation TEXT NOT NULL,
    cited_ids TEXT[] NOT NULL DEFAULT '{}',
    created_at TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    dismissed_at TIMESTAMP(3),
    dismissed_by TEXT REFERENCES users(id) ON DELETE SET NULL
);
CREATE INDEX IF NOT EXISTS idx_security_ai_reviews_open ON security_ai_reviews (created_at DESC) WHERE dismissed_at IS NULL;
CREATE INDEX IF NOT EXISTS idx_security_ai_reviews_host ON security_ai_reviews (host_id, created_at DESC);

-- An incident's AI name points at the run that wrote it.
CREATE INDEX IF NOT EXISTS idx_security_incidents_unnamed ON security_incidents (last_seen DESC) WHERE ai_run_id IS NULL;

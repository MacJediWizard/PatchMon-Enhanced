-- name: UpdateAISettings :exec
-- Writes only the AI columns, so saving AI settings cannot touch any other
-- setting.
UPDATE settings SET
    ai_enabled = sqlc.arg(ai_enabled),
    ai_provider = sqlc.arg(ai_provider),
    ai_model = sqlc.narg(ai_model),
    ai_api_key = sqlc.narg(ai_api_key),
    ai_base_url = sqlc.narg(ai_base_url),
    ai_insights_enabled = sqlc.arg(ai_insights_enabled),
    ai_triage_enabled = sqlc.arg(ai_triage_enabled),
    ai_brief_enabled = sqlc.arg(ai_brief_enabled),
    ai_correlation_enabled = sqlc.arg(ai_correlation_enabled),
    ai_review_enabled = sqlc.arg(ai_review_enabled),
    ai_accept_hints_enabled = sqlc.arg(ai_accept_hints_enabled),
    ai_patch_priority_enabled = sqlc.arg(ai_patch_priority_enabled),
    ai_config_explain_enabled = sqlc.arg(ai_config_explain_enabled),
    ai_incident_story_enabled = sqlc.arg(ai_incident_story_enabled),
    ai_security_ask_enabled = sqlc.arg(ai_security_ask_enabled),
    ai_daily_token_budget = sqlc.arg(ai_daily_token_budget),
    updated_at = NOW()
WHERE id = sqlc.arg(id);

-- name: InsertAIRun :exec
INSERT INTO ai_runs (id, feature, status, provider, model, prompt_tokens, completion_tokens,
                     subject_type, subject_id, output, error, duration_ms, created_at, input_digest)
VALUES (sqlc.arg(id), sqlc.arg(feature), sqlc.arg(status), sqlc.arg(provider), sqlc.arg(model),
        sqlc.arg(prompt_tokens), sqlc.arg(completion_tokens), sqlc.narg(subject_type), sqlc.narg(subject_id),
        sqlc.narg(output), sqlc.narg(error), sqlc.arg(duration_ms), sqlc.arg(created_at), sqlc.arg(input_digest));

-- name: GetLatestAIRunForSubject :one
SELECT id, feature, status, provider, model, prompt_tokens, completion_tokens,
       subject_type, subject_id, output, error, duration_ms, created_at, input_digest
FROM ai_runs
WHERE feature = $1 AND subject_type = $2 AND subject_id = $3
ORDER BY created_at DESC, id DESC LIMIT 1;

-- name: ListAIRuns :many
-- Newest first. Each filter is skipped when NULL.
SELECT id, feature, status, provider, model, prompt_tokens, completion_tokens,
       subject_type, subject_id, output, error, duration_ms, created_at
FROM ai_runs
WHERE (sqlc.narg(feature)::TEXT IS NULL OR feature = sqlc.narg(feature)::TEXT)
  AND (sqlc.narg(subject_type)::TEXT IS NULL OR subject_type = sqlc.narg(subject_type)::TEXT)
  AND (sqlc.narg(subject_id)::TEXT IS NULL OR subject_id = sqlc.narg(subject_id)::TEXT)
  AND (sqlc.narg(status)::TEXT IS NULL OR status = sqlc.narg(status)::TEXT)
ORDER BY created_at DESC, id
LIMIT sqlc.arg(row_limit)::INT;

-- name: SummarizeAIRunsSince :many
-- Runs and tokens per feature and status since a time, for the usage card.
SELECT feature, status, COUNT(*)::INTEGER AS runs,
       COALESCE(SUM(prompt_tokens), 0)::BIGINT AS prompt_tokens,
       COALESCE(SUM(completion_tokens), 0)::BIGINT AS completion_tokens
FROM ai_runs
WHERE created_at >= sqlc.arg(since)::TIMESTAMP
GROUP BY feature, status
ORDER BY feature, status;

-- name: DeleteOldAIRuns :execrows
DELETE FROM ai_runs WHERE created_at < sqlc.arg(before)::TIMESTAMP;

-- name: InsertSecurityAIReview :exec
INSERT INTO security_ai_reviews (id, host_id, run_id, observation, cited_ids, created_at)
VALUES (sqlc.arg(id), sqlc.arg(host_id), sqlc.arg(run_id), sqlc.arg(observation), sqlc.arg(cited_ids)::TEXT[], sqlc.arg(created_at));

-- name: ListSecurityAIReviews :many
-- Open observations newest first; dismissed ones too when asked.
SELECT r.id, r.host_id, r.run_id, r.observation, r.cited_ids, r.created_at, r.dismissed_at, r.dismissed_by,
       h.friendly_name, h.hostname
FROM security_ai_reviews r
JOIN hosts h ON h.id = r.host_id
WHERE sqlc.arg(include_dismissed)::BOOLEAN OR r.dismissed_at IS NULL
ORDER BY (r.dismissed_at IS NULL) DESC, r.created_at DESC, r.id
LIMIT sqlc.arg(row_limit)::INT;

-- name: DismissSecurityAIReview :execrows
UPDATE security_ai_reviews
SET dismissed_at = sqlc.arg(now)::TIMESTAMP, dismissed_by = sqlc.narg(user_id)
WHERE id = sqlc.arg(id) AND dismissed_at IS NULL;

-- name: ListUnnamedSecurityIncidents :many
-- Open incidents the AI has not tried to name yet.
SELECT i.id, i.kind, i.indicator, i.host_ids, i.event_ids, i.first_seen, i.last_seen,
       ARRAY(
           SELECT COALESCE(NULLIF(h.friendly_name, ''), h.hostname, u.id)
           FROM unnest(i.host_ids) WITH ORDINALITY AS u(id, n)
           LEFT JOIN hosts h ON h.id = u.id
           ORDER BY u.n
       )::TEXT[] AS host_names
FROM security_incidents i
WHERE i.status = 'open' AND i.ai_run_id IS NULL
ORDER BY i.last_seen DESC, i.id
LIMIT sqlc.arg(row_limit)::INT;

-- name: SetSecurityIncidentAI :execrows
-- Records the naming run. Title and summary stay NULL when the run gave no
-- usable answer, so the incident is not sent again.
UPDATE security_incidents
SET ai_title = sqlc.narg(ai_title), ai_summary = sqlc.narg(ai_summary), ai_run_id = sqlc.arg(ai_run_id)
WHERE id = sqlc.arg(id) AND ai_run_id IS NULL;

-- name: ListLearnedSecurityHostsForReview :many
-- Learned hosts that reported since the given time, with their latest report.
SELECT s.host_id, h.friendly_name, h.hostname, s.risk_score, s.sample_count,
       r.id AS report_id, r.collected_at, r.factors, r.metrics
FROM host_security_state s
JOIN hosts h ON h.id = s.host_id
JOIN LATERAL (
    SELECT id, collected_at, factors, metrics FROM host_security_reports
    WHERE host_id = s.host_id ORDER BY collected_at DESC LIMIT 1
) r ON true
WHERE h.security_enabled AND s.phase = 'learned' AND r.collected_at >= sqlc.arg(since)::TIMESTAMP
ORDER BY s.host_id;

-- name: ListHostNamesForAliasing :many
-- Every host name and friendly name, so AI prompts can replace them.
SELECT id, friendly_name, hostname FROM hosts;

-- name: ListHostGroupsForAliasing :many
-- Every host group name, so the Ask question can replace them.
SELECT id, name FROM host_groups;

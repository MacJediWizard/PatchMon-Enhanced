-- Host security watchdog (000067).

-- name: GetHostSecuritySalt :one
SELECT host_id, salt_id, salt, created_at FROM host_security_salts WHERE host_id = $1;

-- name: UpsertHostSecuritySalt :one
INSERT INTO host_security_salts (host_id, salt_id, salt, created_at)
VALUES ($1, $2, $3, CURRENT_TIMESTAMP)
ON CONFLICT (host_id) DO UPDATE SET salt_id = EXCLUDED.salt_id, salt = EXCLUDED.salt, created_at = EXCLUDED.created_at
RETURNING host_id, salt_id, salt, created_at;

-- name: InsertHostSecuritySaltIfMissing :one
INSERT INTO host_security_salts (host_id, salt_id, salt, created_at)
VALUES ($1, $2, $3, CURRENT_TIMESTAMP)
ON CONFLICT (host_id) DO UPDATE SET host_id = host_security_salts.host_id
RETURNING host_id, salt_id, salt, created_at;

-- name: GetHostSecuritySettings :one
-- effective_interval_s is the host's own interval, else the global one, else 300.
SELECT h.security_enabled, h.security_collectors, h.os_type, h.security_interval_s,
       COALESCE(h.security_interval_s, (SELECT st.security_interval_s FROM settings st LIMIT 1), 300)::INTEGER AS effective_interval_s
FROM hosts h WHERE h.id = $1;

-- name: UpdateHostSecuritySettings :exec
UPDATE hosts SET security_enabled = $2, security_collectors = $3, updated_at = CURRENT_TIMESTAMP WHERE id = $1;

-- name: InsertHostSecurityReport :exec
INSERT INTO host_security_reports (
    id, host_id, collected_at, received_at, schema_version, salt_id,
    coverage_ok, coverage_total, risk_score, posture, factors, collector_status, metrics, collector_reasons
) VALUES ($1, $2, $3, CURRENT_TIMESTAMP, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13);

-- name: ListHostSecurityReports :many
SELECT id, host_id, collected_at, received_at, schema_version, salt_id,
       coverage_ok, coverage_total, risk_score, posture, factors, collector_status, metrics, collector_reasons
FROM host_security_reports
WHERE host_id = $1
ORDER BY collected_at DESC
LIMIT $2;

-- name: GetLatestHostSecurityReport :one
SELECT id, host_id, collected_at, received_at, schema_version, salt_id,
       coverage_ok, coverage_total, risk_score, posture, factors, collector_status, metrics, collector_reasons
FROM host_security_reports
WHERE host_id = $1
ORDER BY collected_at DESC
LIMIT 1;

-- name: GetHostSecurityState :one
SELECT * FROM host_security_state WHERE host_id = $1;

-- name: GetHostSecurityStateForUpdate :one
SELECT * FROM host_security_state WHERE host_id = $1 FOR UPDATE;

-- name: UpsertHostSecurityState :exec
INSERT INTO host_security_state (
    host_id, last_report_at, sample_count, phase, risk_score, posture, risk_high_since,
    below_clear_count, accepted_hashes, expected_salt_id, last_factors, updated_at
) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, CURRENT_TIMESTAMP)
ON CONFLICT (host_id) DO UPDATE SET
    last_report_at = EXCLUDED.last_report_at,
    sample_count = EXCLUDED.sample_count,
    phase = EXCLUDED.phase,
    risk_score = EXCLUDED.risk_score,
    posture = EXCLUDED.posture,
    risk_high_since = EXCLUDED.risk_high_since,
    below_clear_count = EXCLUDED.below_clear_count,
    accepted_hashes = EXCLUDED.accepted_hashes,
    expected_salt_id = EXCLUDED.expected_salt_id,
    last_factors = EXCLUDED.last_factors,
    updated_at = CURRENT_TIMESTAMP;

-- name: ListHostSecurityStates :many
SELECT s.*, h.friendly_name, h.hostname
FROM host_security_state s
JOIN hosts h ON h.id = s.host_id
WHERE h.security_enabled
ORDER BY s.risk_score DESC NULLS LAST, h.friendly_name;

-- name: ListHostSecurityBaselines :many
SELECT host_id, metric, n, mean, m2, ewma_mean, ewma_var, updated_at
FROM host_security_baselines WHERE host_id = $1;

-- name: UpsertHostSecurityBaseline :exec
INSERT INTO host_security_baselines (host_id, metric, n, mean, m2, ewma_mean, ewma_var, updated_at)
VALUES ($1, $2, $3, $4, $5, $6, $7, CURRENT_TIMESTAMP)
ON CONFLICT (host_id, metric) DO UPDATE SET
    n = EXCLUDED.n, mean = EXCLUDED.mean, m2 = EXCLUDED.m2,
    ewma_mean = EXCLUDED.ewma_mean, ewma_var = EXCLUDED.ewma_var, updated_at = CURRENT_TIMESTAMP;

-- name: ListHostSecurityBaselineKeys :many
SELECT host_id, kind, key, source, first_seen, last_seen, accepted_by_user_id
FROM host_security_baseline_keys
WHERE host_id = $1
ORDER BY kind, key;

-- name: TouchHostSecurityBaselineKey :exec
-- Learns a key (source=learned) or refreshes last_seen; never downgrades
-- an accepted or pinned key.
INSERT INTO host_security_baseline_keys (host_id, kind, key, source, first_seen, last_seen)
VALUES ($1, $2, $3, 'learned', CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)
ON CONFLICT (host_id, kind, key) DO UPDATE SET last_seen = CURRENT_TIMESTAMP;

-- name: RefreshHostSecurityBaselineKey :execrows
UPDATE host_security_baseline_keys SET last_seen = CURRENT_TIMESTAMP
WHERE host_id = $1 AND kind = $2 AND key = $3;

-- name: RefreshHostSecurityBaselineKeysByKind :execrows
-- Keeps a check's learned keys alive while it reports "unchanged" (hash
-- only): the accepted hash means every key is still there. Only rows not
-- refreshed since $3 are written.
UPDATE host_security_baseline_keys SET last_seen = CURRENT_TIMESTAMP
WHERE host_id = $1 AND kind = $2 AND last_seen < $3;

-- name: SetHostSecurityBaselineKeySource :exec
INSERT INTO host_security_baseline_keys (host_id, kind, key, source, first_seen, last_seen, accepted_by_user_id)
VALUES ($1, $2, $3, $4, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP, $5)
ON CONFLICT (host_id, kind, key) DO UPDATE SET source = EXCLUDED.source, accepted_by_user_id = EXCLUDED.accepted_by_user_id
-- Accepting never downgrades a pinned key.
WHERE host_security_baseline_keys.source <> 'pinned' OR EXCLUDED.source = 'pinned';

-- name: UpdateHostSecurityBaselineKeySource :execrows
-- Pin or unpin a key that is already known; never creates one.
UPDATE host_security_baseline_keys SET source = $4, accepted_by_user_id = $5
WHERE host_id = $1 AND kind = $2 AND key = $3;

-- name: ClearHostSecurityAcceptedHash :exec
-- Forgets a check's accepted hash, so the agent sends that check's full data
-- again and every member is checked against the baseline.
UPDATE host_security_state SET accepted_hashes = accepted_hashes - sqlc.arg(collector)::TEXT
WHERE host_id = $1;

-- name: DeleteHostSecurityBaselineKey :execrows
DELETE FROM host_security_baseline_keys WHERE host_id = $1 AND kind = $2 AND key = $3;

-- name: DeleteHostSecurityBaselineKeysByKind :exec
DELETE FROM host_security_baseline_keys WHERE host_id = $1 AND kind = $2 AND source <> 'pinned';

-- name: UpsertHostSecurityEvent :one
-- Opens an event, or bumps the open event with the same condition_key.
-- pkg_updated means "the package changed around when this was first seen",
-- so a bump keeps the stored flag and may only add it while first_seen is
-- still inside the package window (pkg_slack_secs before now).
INSERT INTO host_security_events (id, host_id, type, severity, condition_key, evidence, first_seen, last_seen, count)
VALUES ($1, $2, $3, $4, $5, $6, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP, 1)
ON CONFLICT (host_id, condition_key) WHERE resolved_at IS NULL DO UPDATE SET
    severity = EXCLUDED.severity,
    evidence = (EXCLUDED.evidence - 'pkg_updated') || CASE
        WHEN host_security_events.evidence->'pkg_updated' = 'true'::jsonb THEN '{"pkg_updated": true}'::jsonb
        WHEN EXCLUDED.evidence->'pkg_updated' = 'true'::jsonb
            AND host_security_events.first_seen >= CURRENT_TIMESTAMP - make_interval(secs => sqlc.arg(pkg_slack_secs)::DOUBLE PRECISION)
            THEN '{"pkg_updated": true}'::jsonb
        ELSE '{}'::jsonb
    END,
    last_seen = CURRENT_TIMESTAMP,
    count = host_security_events.count + 1
RETURNING id, (xmax = 0)::BOOLEAN AS inserted;

-- name: ListHostSecurityEvents :many
SELECT id, host_id, type, severity, condition_key, evidence, first_seen, last_seen, count, resolved_at
FROM host_security_events
WHERE host_id = $1 AND (sqlc.arg(include_resolved)::BOOLEAN OR resolved_at IS NULL)
ORDER BY last_seen DESC
LIMIT $2;

-- name: GetHostSecurityEvent :one
SELECT id, host_id, type, severity, condition_key, evidence, first_seen, last_seen, count, resolved_at
FROM host_security_events
WHERE id = $1 AND host_id = $2;

-- name: GetOpenHostSecurityEventByKey :one
SELECT id, host_id, type, severity, condition_key, evidence, first_seen, last_seen, count, resolved_at
FROM host_security_events
WHERE host_id = $1 AND condition_key = $2 AND resolved_at IS NULL;

-- name: GetHostSecurityEventsByIDs :many
SELECT id, host_id, type, severity, condition_key, evidence, first_seen, last_seen, count, resolved_at
FROM host_security_events
WHERE id = ANY(sqlc.arg(ids)::TEXT[]);

-- name: ListOpenHostSecurityEventKeys :many
SELECT id, condition_key FROM host_security_events WHERE host_id = $1 AND resolved_at IS NULL;

-- name: ResolveHostSecurityEvent :execrows
UPDATE host_security_events SET resolved_at = CURRENT_TIMESTAMP
WHERE host_id = $1 AND condition_key = $2 AND resolved_at IS NULL;

-- name: UpsertHostSecurityHourly :exec
INSERT INTO host_security_hourly (host_id, hour, max_risk, risk_sum, reports, auth_failures, events, coverage_ok, coverage_total)
VALUES ($1, $2, $3, $3, 1, $4, $5, $6, $7)
ON CONFLICT (host_id, hour) DO UPDATE SET
    max_risk = GREATEST(host_security_hourly.max_risk, EXCLUDED.max_risk),
    risk_sum = host_security_hourly.risk_sum + EXCLUDED.risk_sum,
    reports = host_security_hourly.reports + 1,
    auth_failures = host_security_hourly.auth_failures + EXCLUDED.auth_failures,
    events = host_security_hourly.events + EXCLUDED.events,
    coverage_ok = EXCLUDED.coverage_ok,
    coverage_total = EXCLUDED.coverage_total;

-- name: ListHostSecurityHourly :many
SELECT host_id, hour, max_risk, risk_sum, reports, auth_failures, events, coverage_ok, coverage_total
FROM host_security_hourly
WHERE host_id = $1 AND hour >= $2
ORDER BY hour;

-- name: ListFleetSecurityTrend :many
-- Risk and activity across every host, in hour or day buckets.
SELECT date_trunc(sqlc.arg(bucket)::TEXT, hour)::TIMESTAMP AS bucket_start,
       MAX(max_risk)::INTEGER AS max_risk,
       COALESCE(SUM(risk_sum)::DOUBLE PRECISION / NULLIF(SUM(reports), 0), 0)::DOUBLE PRECISION AS avg_risk,
       SUM(auth_failures)::INTEGER AS auth_failures,
       SUM(events)::INTEGER AS events,
       COUNT(DISTINCT host_id)::INTEGER AS hosts
FROM host_security_hourly
WHERE hour >= sqlc.arg(since)::TIMESTAMP
GROUP BY 1
ORDER BY 1;

-- name: ListFleetSecurityHosts :many
-- Every host with the watchdog on: its state (NULL until the first report),
-- the latest report's coverage and its open event counts.
SELECT h.id AS host_id, h.friendly_name, h.hostname, h.security_collectors, h.api_id, h.agent_version,
       s.last_report_at, s.sample_count, s.phase, s.risk_score, s.posture,
       COALESCE(h.security_interval_s, (SELECT st.security_interval_s FROM settings st LIMIT 1), 300)::INTEGER AS effective_interval_s,
       COALESCE(r.coverage_ok, 0)::INTEGER AS coverage_ok, COALESCE(r.coverage_total, 0)::INTEGER AS coverage_total,
       COALESCE(e.open_events, 0)::INTEGER AS open_events,
       COALESCE(e.critical_events, 0)::INTEGER AS critical_events
FROM hosts h
LEFT JOIN host_security_state s ON s.host_id = h.id
LEFT JOIN LATERAL (
    SELECT coverage_ok, coverage_total FROM host_security_reports
    WHERE host_id = h.id ORDER BY collected_at DESC LIMIT 1
) r ON true
LEFT JOIN LATERAL (
    SELECT COUNT(*) AS open_events, COUNT(*) FILTER (WHERE severity = 'critical') AS critical_events
    FROM host_security_events WHERE host_id = h.id AND resolved_at IS NULL
) e ON true
WHERE h.security_enabled
ORDER BY s.risk_score DESC NULLS LAST, h.friendly_name, h.id;

-- name: CountHostsBySecurityEnabled :one
SELECT COUNT(*)::INTEGER AS total,
       COUNT(*) FILTER (WHERE security_enabled)::INTEGER AS enabled
FROM hosts;

-- name: ListFleetOpenSecurityEvents :many
-- The newest open events across hosts whose watchdog is on, worst first.
SELECT e.id, e.host_id, e.type, e.severity, e.evidence, e.first_seen, e.last_seen, e.count,
       h.friendly_name, h.hostname
FROM host_security_events e
JOIN hosts h ON h.id = e.host_id
WHERE e.resolved_at IS NULL AND h.security_enabled
ORDER BY CASE e.severity WHEN 'critical' THEN 0 WHEN 'warning' THEN 1 ELSE 2 END, e.last_seen DESC, e.id
LIMIT $1;

-- name: CountFleetOpenSecurityEvents :many
-- Every open event on hosts whose watchdog is on, counted by type and severity.
SELECT e.type, e.severity, COUNT(*)::INTEGER AS events
FROM host_security_events e
JOIN hosts h ON h.id = e.host_id
WHERE e.resolved_at IS NULL AND h.security_enabled
GROUP BY e.type, e.severity
ORDER BY e.type, e.severity;

-- name: ListHostSecuritySettings :many
-- Every host's watchdog settings, watchdog on or off, for the bulk settings view.
SELECT h.id AS host_id, h.friendly_name, h.hostname, h.os_type, h.agent_version, h.api_id,
       h.security_enabled, h.security_collectors, h.security_interval_s,
       COALESCE(h.security_interval_s, (SELECT st.security_interval_s FROM settings st LIMIT 1), 300)::INTEGER AS effective_interval_s,
       s.last_report_at
FROM hosts h
LEFT JOIN host_security_state s ON s.host_id = h.id
ORDER BY lower(COALESCE(NULLIF(h.friendly_name, ''), h.hostname, h.id)), h.id;

-- name: LockHostSecuritySettings :many
-- The listed hosts' current settings, locked for a bulk change.
SELECT h.id AS host_id, h.friendly_name, h.hostname, h.security_enabled, h.security_collectors, h.security_interval_s
FROM hosts h
WHERE h.id = ANY(sqlc.arg(ids)::TEXT[])
ORDER BY h.id
FOR UPDATE;

-- name: DeleteOldHostSecurityReports :execrows
-- Batched: reports are the largest security table (one row per host every
-- five minutes).
DELETE FROM host_security_reports WHERE id IN (
    SELECT r.id FROM host_security_reports r WHERE r.received_at < sqlc.arg(before)::TIMESTAMP LIMIT sqlc.arg(batch_limit)::INT
);

-- name: DeleteOldResolvedHostSecurityEvents :execrows
DELETE FROM host_security_events WHERE resolved_at IS NOT NULL AND resolved_at < $1;

-- name: DeleteOldHostSecurityHourly :execrows
DELETE FROM host_security_hourly WHERE hour < $1;

-- name: DeleteStaleLearnedHostSecurityBaselineKeys :execrows
-- A listener key with an open listener_missing event stays: the event is
-- about that key, and "Stop expecting this port" removes it.
DELETE FROM host_security_baseline_keys k WHERE k.source = 'learned' AND k.last_seen < $1
  AND NOT (k.kind = 'listener' AND EXISTS (
    SELECT 1 FROM host_security_events e
    WHERE e.host_id = k.host_id AND e.resolved_at IS NULL AND e.type = 'listener_missing'
      AND e.condition_key = 'lmiss:' || k.host_id || ':' || k.key));

-- name: DeleteStaleHostSecurityFDBaselines :execrows
-- Per-program open-file baselines of programs no report has shown lately,
-- so retired or attacker-chosen names free their slot.
DELETE FROM host_security_baselines WHERE metric LIKE 'fd:%' AND updated_at < $1;

-- name: LockHostForSecurityIngest :one
-- Serialises reports from one host so baselines are updated one at a time.
SELECT id FROM hosts WHERE id = $1 FOR UPDATE;

-- name: ListHostContainerPorts :many
SELECT ports FROM docker_containers WHERE host_id = $1 AND ports IS NOT NULL;

-- name: ListHostSecurityUpdatePackageNames :many
SELECT p.name FROM host_packages hp
JOIN packages p ON p.id = hp.package_id
WHERE hp.host_id = $1 AND hp.needs_update AND hp.is_security_update;

-- name: ResolveQuietHostSecurityEvents :execrows
-- Closes open events of the given types that no report has repeated for
-- quiet_s seconds. Only called while a report proves the check still runs.
UPDATE host_security_events SET resolved_at = CURRENT_TIMESTAMP
WHERE host_id = sqlc.arg(host_id)
  AND resolved_at IS NULL
  AND type = ANY(sqlc.arg(types)::TEXT[])
  AND last_seen < CURRENT_TIMESTAMP - make_interval(secs => sqlc.arg(quiet_s)::DOUBLE PRECISION);

-- name: ListOpenHostSecurityEventsForAlerts :many
-- Open events on hosts whose watchdog is on, for the security monitor.
SELECT e.id, e.host_id, e.type, e.severity, e.condition_key, e.evidence, e.first_seen, e.last_seen, e.count,
       h.friendly_name, h.hostname
FROM host_security_events e
JOIN hosts h ON h.id = e.host_id
WHERE e.resolved_at IS NULL AND h.security_enabled AND e.type = ANY(sqlc.arg(types)::TEXT[])
ORDER BY e.first_seen;

-- name: ListHostSecurityMonitorRows :many
-- One row per host whose watchdog is on and that has reported at least once,
-- with the latest report's check statuses.
SELECT s.host_id, s.last_report_at, s.phase, s.risk_score, s.posture, s.risk_high_since,
       h.friendly_name, h.hostname, h.last_update, h.security_collectors,
       r.collector_status,
       COALESCE(h.security_interval_s, (SELECT st.security_interval_s FROM settings st LIMIT 1), 300)::INTEGER AS effective_interval_s
FROM host_security_state s
JOIN hosts h ON h.id = s.host_id
LEFT JOIN LATERAL (
    SELECT collector_status FROM host_security_reports
    WHERE host_id = s.host_id ORDER BY collected_at DESC LIMIT 1
) r ON true
WHERE h.security_enabled;

-- name: UpsertHostSecurityAttackIP :exec
-- Records failed logins from one address on one host. A row last seen before
-- restart_before starts counting again, so first_seen and failures describe
-- the current wave of attempts, not every attempt in the last 30 days.
INSERT INTO host_security_attack_ips (ip, host_id, first_seen, last_seen, failures)
VALUES ($1, $2, sqlc.arg(seen)::TIMESTAMP, sqlc.arg(seen)::TIMESTAMP, sqlc.arg(failures)::BIGINT)
ON CONFLICT (ip, host_id) DO UPDATE SET
    first_seen = CASE WHEN host_security_attack_ips.last_seen < sqlc.arg(restart_before)::TIMESTAMP
        THEN EXCLUDED.first_seen ELSE host_security_attack_ips.first_seen END,
    failures = CASE WHEN host_security_attack_ips.last_seen < sqlc.arg(restart_before)::TIMESTAMP
        THEN EXCLUDED.failures ELSE host_security_attack_ips.failures + EXCLUDED.failures END,
    last_seen = GREATEST(host_security_attack_ips.last_seen, EXCLUDED.last_seen);

-- name: ListFleetAttackerIPsAmong :many
-- Which of the given addresses failed logins on at least min_hosts watched
-- hosts since the given time. Counts hosts the same way as ListFleetAttackers.
SELECT a.ip FROM host_security_attack_ips a
JOIN hosts h ON h.id = a.host_id
WHERE a.ip = ANY(sqlc.arg(ips)::TEXT[]) AND a.last_seen >= sqlc.arg(since)::TIMESTAMP AND h.security_enabled
GROUP BY a.ip
HAVING count(*) >= sqlc.arg(min_hosts)::INT
ORDER BY a.ip;

-- name: ListFleetAttackers :many
-- Addresses that failed logins on at least min_hosts watched hosts since the
-- given time, most hosts first. host_names line up with host_ids.
SELECT a.ip,
       array_agg(a.host_id ORDER BY a.host_id)::TEXT[] AS host_ids,
       array_agg(COALESCE(NULLIF(h.friendly_name, ''), h.hostname, h.id) ORDER BY a.host_id)::TEXT[] AS host_names,
       sum(a.failures)::BIGINT AS failures,
       min(a.first_seen)::TIMESTAMP AS first_seen,
       max(a.last_seen)::TIMESTAMP AS last_seen
FROM host_security_attack_ips a
JOIN hosts h ON h.id = a.host_id
WHERE a.last_seen >= sqlc.arg(since)::TIMESTAMP AND h.security_enabled
GROUP BY a.ip
HAVING count(*) >= sqlc.arg(min_hosts)::INT
ORDER BY count(*) DESC, max(a.last_seen) DESC, a.ip
LIMIT sqlc.arg(row_limit)::INT;

-- name: ListOpenSecurityEventsSince :many
-- Open events seen since the given time on hosts whose watchdog is on, for
-- grouping into incidents.
SELECT e.id, e.host_id, e.type, e.condition_key, e.evidence, e.first_seen, e.last_seen
FROM host_security_events e
JOIN hosts h ON h.id = e.host_id
WHERE e.resolved_at IS NULL AND h.security_enabled
  AND e.last_seen >= sqlc.arg(since)::TIMESTAMP AND e.type = ANY(sqlc.arg(types)::TEXT[])
ORDER BY e.id;

-- name: UpsertSecurityIncident :one
-- Opens an incident, or adds hosts and events to the open one with the same
-- kind and indicator.
INSERT INTO security_incidents (id, kind, indicator, host_ids, event_ids, first_seen, last_seen)
VALUES ($1, $2, $3, sqlc.arg(host_ids)::TEXT[], sqlc.arg(event_ids)::TEXT[], sqlc.arg(first_seen)::TIMESTAMP, sqlc.arg(last_seen)::TIMESTAMP)
ON CONFLICT (kind, indicator) WHERE status = 'open' DO UPDATE SET
    host_ids = ARRAY(SELECT DISTINCT x FROM unnest(security_incidents.host_ids || EXCLUDED.host_ids) AS u(x) ORDER BY x),
    event_ids = ARRAY(SELECT DISTINCT x FROM unnest(security_incidents.event_ids || EXCLUDED.event_ids) AS u(x) ORDER BY x),
    first_seen = LEAST(security_incidents.first_seen, EXCLUDED.first_seen),
    last_seen = GREATEST(security_incidents.last_seen, EXCLUDED.last_seen)
RETURNING id, (xmax = 0)::BOOLEAN AS inserted;

-- name: TouchOpenSecurityIncident :execrows
-- Keeps an open incident alive while one of its hosts still shows the
-- indicator, without opening a new one.
UPDATE security_incidents SET
    host_ids = ARRAY(SELECT DISTINCT x FROM unnest(host_ids || sqlc.arg(host_ids)::TEXT[]) AS u(x) ORDER BY x),
    event_ids = ARRAY(SELECT DISTINCT x FROM unnest(event_ids || sqlc.arg(event_ids)::TEXT[]) AS u(x) ORDER BY x),
    last_seen = GREATEST(last_seen, sqlc.arg(last_seen)::TIMESTAMP)
WHERE status = 'open' AND kind = $1 AND indicator = $2;

-- name: ResolveQuietSecurityIncidents :execrows
UPDATE security_incidents SET status = 'resolved', resolved_at = sqlc.arg(now)::TIMESTAMP
WHERE status = 'open' AND last_seen < sqlc.arg(before)::TIMESTAMP;

-- name: ListSecurityIncidents :many
-- Open incidents, then those resolved since the given time, newest first.
-- host_names line up with host_ids; a deleted host shows its id.
SELECT i.id, i.kind, i.indicator, i.host_ids, i.event_ids, i.first_seen, i.last_seen, i.status, i.resolved_at,
       i.ai_title, i.ai_summary,
       ARRAY(
           SELECT COALESCE(NULLIF(h.friendly_name, ''), h.hostname, u.id)
           FROM unnest(i.host_ids) WITH ORDINALITY AS u(id, n)
           LEFT JOIN hosts h ON h.id = u.id
           ORDER BY u.n
       )::TEXT[] AS host_names
FROM security_incidents i
WHERE i.status = 'open' OR i.resolved_at >= sqlc.arg(resolved_since)::TIMESTAMP
ORDER BY (i.status = 'open') DESC, i.last_seen DESC, i.id
LIMIT sqlc.arg(row_limit)::INT;

-- name: DeleteOldHostSecurityAttackIPs :execrows
DELETE FROM host_security_attack_ips WHERE last_seen < $1;

-- name: DeleteOldResolvedSecurityIncidents :execrows
DELETE FROM security_incidents WHERE status = 'resolved' AND resolved_at < $1;

-- name: SetHostSecurityLatestDetail :exec
UPDATE host_security_state SET latest_detail = $2 WHERE host_id = $1;

-- name: FindHostsByAddress :many
-- Hosts that have this address as their primary IP or on any interface.
SELECT h.id, h.friendly_name, h.hostname, h.security_enabled FROM hosts h
WHERE h.ip = sqlc.arg(addr)::TEXT
   OR (jsonb_typeof(h.network_interfaces) = 'array' AND EXISTS (
        SELECT 1 FROM jsonb_array_elements(h.network_interfaces) i,
             jsonb_array_elements(CASE WHEN jsonb_typeof(i->'addresses') = 'array' THEN i->'addresses' ELSE '[]'::jsonb END) a
        WHERE a->>'address' = sqlc.arg(addr)::TEXT))
ORDER BY h.id LIMIT 4;

-- name: ListHostAddresses :one
SELECT h.ip, h.network_interfaces, h.security_enabled, h.os_type FROM hosts h WHERE h.id = $1;

-- name: ListHostRunningPublishedContainers :many
-- Running containers only. ports keeps the bind address: {"80/tcp":"0.0.0.0:8080"}.
SELECT name, image_name, image_tag, ports FROM docker_containers
WHERE host_id = $1 AND ports IS NOT NULL AND state = 'running'
ORDER BY name;

-- name: CountOtherHostsWithBaselineKey :one
-- Split by trust: accepted or pinned by a person, or learned before this event was first seen.
SELECT
  count(DISTINCT host_id) FILTER (WHERE source IN ('accepted','pinned'))::INT AS by_person,
  count(DISTINCT host_id) FILTER (WHERE source = 'learned' AND first_seen < sqlc.arg(before)::TIMESTAMP)::INT AS learned_before
FROM host_security_baseline_keys
WHERE kind = sqlc.arg(kind)::TEXT AND key = sqlc.arg(key)::TEXT AND host_id <> sqlc.arg(host_id)::TEXT;

-- name: CountHostBaselineKeysByKind :one
SELECT count(*)::INT FROM host_security_baseline_keys WHERE host_id = $1 AND kind = $2;

-- name: ListHostBaselineKeysWithPrefix :many
SELECT key FROM host_security_baseline_keys
WHERE host_id = sqlc.arg(host_id)::TEXT AND kind = sqlc.arg(kind)::TEXT AND starts_with(key, sqlc.arg(prefix)::TEXT);

-- name: GetHostPendingPackage :one
SELECT hp.is_security_update, hp.current_version, hp.available_version
FROM host_packages hp JOIN packages p ON p.id = hp.package_id
WHERE hp.host_id = $1 AND p.name = $2 AND hp.needs_update
LIMIT 1;

-- name: ListHostPendingPackagesForPriority :many
SELECT p.name, hp.is_security_update, hp.current_version, hp.available_version, ps.first_seen_pending
FROM host_packages hp
JOIN packages p ON p.id = hp.package_id
LEFT JOIN host_package_pending_since ps ON ps.host_id = hp.host_id AND ps.package_id = hp.package_id
WHERE hp.host_id = $1 AND hp.needs_update AND hp.wua_browse_only IS NOT TRUE
ORDER BY p.name;

-- name: ListFleetListeningPendingPackages :many
-- Pending updates for packages that own a listener or are mapped by one
-- (lib_pkgs), on hosts with the watchdog on.
SELECT l.host_id, h.friendly_name, h.hostname, p.name, hp.is_security_update,
       hp.current_version, hp.available_version, ps.first_seen_pending,
       l.proto, l.addr, l.port, l.proc, l.pkg, l.lib_pkgs
FROM host_security_listeners l
JOIN hosts h ON h.id = l.host_id AND h.security_enabled AND h.os_type NOT ILIKE 'windows%'
JOIN packages p ON p.name = l.pkg OR p.name = ANY(l.lib_pkgs)
JOIN host_packages hp ON hp.host_id = l.host_id AND hp.package_id = p.id AND hp.needs_update
    AND hp.wua_browse_only IS NOT TRUE
LEFT JOIN host_package_pending_since ps ON ps.host_id = hp.host_id AND ps.package_id = hp.package_id
ORDER BY l.host_id, p.name, l.port;

-- name: ListFleetKernelPending :many
-- Pending kernel and core library security updates on watchdog hosts. The
-- name lists between the kernel-names and core-library-names markers must
-- match security.IsKernelPackage and security.IsCoreLibrary (a test checks).
SELECT hp.host_id, h.friendly_name, h.hostname, p.name, hp.is_security_update,
       hp.current_version, hp.available_version, ps.first_seen_pending
FROM host_packages hp
JOIN hosts h ON h.id = hp.host_id AND h.security_enabled AND h.os_type NOT ILIKE 'windows%'
JOIN packages p ON p.id = hp.package_id
LEFT JOIN host_package_pending_since ps ON ps.host_id = hp.host_id AND ps.package_id = hp.package_id
WHERE hp.needs_update AND hp.is_security_update AND hp.wua_browse_only IS NOT TRUE
  AND (
    -- kernel-names:begin
    p.name LIKE 'linux-image-%' OR p.name LIKE 'linux-modules-%' OR p.name LIKE 'kernel-modules%'
    OR p.name IN ('kernel', 'kernel-core', 'linux')
    -- kernel-names:end
    -- core-library-names:begin
    OR p.name LIKE 'libssl%' OR p.name LIKE 'zlib%' OR p.name LIKE 'libcurl%' OR p.name LIKE 'libgnutls%'
    OR p.name IN ('openssl', 'glibc', 'libc6', 'libnss3', 'systemd-libs')
    -- core-library-names:end
  )
ORDER BY hp.host_id, p.name;

-- name: CountFleetPendingByExposure :one
-- Watchdog hosts with no listener rows, and pending updates on watchdog hosts.
SELECT
  (SELECT count(*) FROM hosts h WHERE h.security_enabled AND h.os_type NOT ILIKE 'windows%'
     AND NOT EXISTS (SELECT 1 FROM host_security_listeners l WHERE l.host_id = h.id))::INT AS hosts_without_listeners,
  (SELECT count(*) FROM host_packages hp JOIN hosts h ON h.id = hp.host_id AND h.security_enabled
     WHERE hp.needs_update AND hp.wua_browse_only IS NOT TRUE)::INT AS pending,
  (SELECT count(*) FROM host_packages hp JOIN hosts h ON h.id = hp.host_id AND h.security_enabled
     WHERE hp.needs_update AND hp.is_security_update AND hp.wua_browse_only IS NOT TRUE)::INT AS pending_security;

-- name: GetSecurityIncident :one
SELECT i.id, i.kind, i.indicator, i.host_ids, i.event_ids, i.first_seen, i.last_seen, i.status, i.resolved_at,
       i.ai_title, i.ai_summary,
       ARRAY(SELECT COALESCE(NULLIF(h.friendly_name, ''), h.hostname, u.id)
             FROM unnest(i.host_ids) WITH ORDINALITY AS u(id, n) LEFT JOIN hosts h ON h.id = u.id ORDER BY u.n)::TEXT[] AS host_names
FROM security_incidents i WHERE i.id = $1;

-- name: ListSecurityTimelineEvents :many
-- Events on the incident's hosts that overlap the window, members first.
-- Non-member brute_force rows are folded by ListSecurityTimelineBruteForce.
SELECT e.id, e.host_id, e.type, e.severity, e.evidence, e.first_seen, e.last_seen, e.count, e.resolved_at,
       (e.id = ANY(sqlc.arg(member_ids)::TEXT[]))::BOOLEAN AS member,
       COALESCE(NULLIF(h.friendly_name, ''), h.hostname, e.host_id)::TEXT AS host_name
FROM host_security_events e LEFT JOIN hosts h ON h.id = e.host_id
WHERE e.host_id = ANY(sqlc.arg(host_ids)::TEXT[])
  AND ((e.last_seen >= sqlc.arg(since)::TIMESTAMP(3) AND e.first_seen <= sqlc.arg(until)::TIMESTAMP(3)
        AND e.type <> 'brute_force')
       OR e.id = ANY(sqlc.arg(member_ids)::TEXT[]))
ORDER BY member DESC, e.first_seen, e.id
LIMIT sqlc.arg(row_limit)::INT;

-- name: ListSecurityTimelineBruteForce :many
-- One row per host: non-member brute_force events overlapping the window.
SELECT e.host_id, COUNT(*)::INT AS events, SUM(e.count)::BIGINT AS attempts,
       MIN(e.first_seen)::TIMESTAMP(3) AS first_seen, MAX(e.last_seen)::TIMESTAMP(3) AS last_seen,
       COALESCE(NULLIF(MAX(h.friendly_name), ''), MAX(h.hostname), e.host_id)::TEXT AS host_name
FROM host_security_events e LEFT JOIN hosts h ON h.id = e.host_id
WHERE e.host_id = ANY(sqlc.arg(host_ids)::TEXT[]) AND e.type = 'brute_force'
  AND NOT (e.id = ANY(sqlc.arg(member_ids)::TEXT[]))
  AND e.last_seen >= sqlc.arg(since)::TIMESTAMP(3) AND e.first_seen <= sqlc.arg(until)::TIMESTAMP(3)
GROUP BY e.host_id;

-- name: InsertHostSecurityConfigDiff :exec
INSERT INTO host_security_config_diffs (id, host_id, path, source, sha256_before, sha256_after, status, lines, added, removed, redacted, truncated)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)
ON CONFLICT (host_id, path, sha256_before, sha256_after) DO NOTHING;

-- name: ListHostSecurityConfigDiffs :many
SELECT id, path, source, sha256_before, sha256_after, status, lines, added, removed, redacted, truncated, created_at
FROM host_security_config_diffs
WHERE host_id = $1 AND path = $2
  AND created_at BETWEEN sqlc.arg(since)::TIMESTAMP(3) AND sqlc.arg(until)::TIMESTAMP(3)
ORDER BY created_at DESC, id LIMIT sqlc.arg(row_limit)::INT;

-- name: ListHostSecurityConfigDiffsInWindow :many
-- created_at of each diff in the window, used to anchor config_drift and unit_change entries.
SELECT id, host_id, path, sha256_after, created_at FROM host_security_config_diffs
WHERE host_id = ANY(sqlc.arg(host_ids)::TEXT[])
  AND created_at BETWEEN sqlc.arg(since)::TIMESTAMP(3) AND sqlc.arg(until)::TIMESTAMP(3);

-- name: GetHostSecurityConfigDiffByAfter :one
SELECT id, path, source, sha256_before, sha256_after, status, lines, added, removed, redacted, truncated, created_at
FROM host_security_config_diffs WHERE host_id = $1 AND path = $2 AND sha256_after = $3
  AND created_at <= sqlc.arg(until)
ORDER BY created_at DESC LIMIT 1;

-- name: DeleteOldHostSecurityConfigDiffs :execrows
DELETE FROM host_security_config_diffs d WHERE d.created_at < $1 AND NOT EXISTS (
  SELECT 1 FROM host_security_events e WHERE e.host_id = d.host_id AND e.resolved_at IS NULL
    AND e.type IN ('config_drift','unit_change') AND e.evidence->>'path' = d.path);

-- name: GetSecurityConfigDiffsEnabled :one
-- Whether agents may send redacted config content. No settings row means off.
SELECT COALESCE((SELECT security_config_diffs_enabled FROM settings LIMIT 1), false)::BOOLEAN AS enabled;

-- name: SetHostSecurityListenerMisses :exec
-- Expected listener key -> reports in a row it was missing.
UPDATE host_security_state SET listener_misses = sqlc.arg(misses)::JSONB WHERE host_id = sqlc.arg(host_id)::TEXT;

-- name: ListHostSecurityFileAttrs :many
SELECT kind, path, sha256, mode, owner, mtime, pkg, updated_at FROM host_security_file_attrs
WHERE host_id = $1 ORDER BY kind, path;

-- name: DeleteHostSecurityFileAttrsNotIn :exec
DELETE FROM host_security_file_attrs
WHERE host_id = sqlc.arg(host_id)::TEXT AND kind = sqlc.arg(kind)::TEXT AND NOT (path = ANY(sqlc.arg(paths)::TEXT[]));

-- name: UpsertHostSecurityFileAttrs :exec
-- attrs: [{path, sha256, mode, owner, mtime, pkg}].
INSERT INTO host_security_file_attrs (host_id, kind, path, sha256, mode, owner, mtime, pkg, updated_at)
SELECT sqlc.arg(host_id)::TEXT, sqlc.arg(kind)::TEXT, i.path, COALESCE(i.sha256, ''), COALESCE(i.mode, ''), COALESCE(i.owner, ''), i.mtime,
       COALESCE(i.pkg, ''), CURRENT_TIMESTAMP
FROM jsonb_to_recordset(sqlc.arg(attrs)::JSONB) AS i(path TEXT, sha256 TEXT, mode TEXT, owner TEXT, mtime TIMESTAMP(3), pkg TEXT)
ON CONFLICT (host_id, kind, path) DO UPDATE SET
    sha256 = EXCLUDED.sha256, mode = EXCLUDED.mode, owner = EXCLUDED.owner, mtime = EXCLUDED.mtime, pkg = EXCLUDED.pkg,
    updated_at = EXCLUDED.updated_at;

-- name: GetHostSecurityExtraPaths :one
SELECT security_extra_paths FROM hosts WHERE id = $1;

-- name: SetHostSecurityExtraPaths :execrows
UPDATE hosts SET security_extra_paths = sqlc.arg(paths)::JSONB, updated_at = CURRENT_TIMESTAMP WHERE id = sqlc.arg(id)::TEXT;

-- name: GetSecurityExtraConfigPaths :one
-- Fleet-wide extra watched paths. No settings row means none.
SELECT COALESCE((SELECT security_extra_config_paths FROM settings LIMIT 1), '[]'::JSONB)::JSONB AS paths;

-- name: SetSecurityExtraConfigPaths :execrows
UPDATE settings SET security_extra_config_paths = sqlc.arg(paths)::JSONB, updated_at = NOW();

-- name: SetHostSecurityInterval :execrows
-- NULL clears the host's own interval so it uses the global one.
UPDATE hosts SET security_interval_s = sqlc.narg(interval_s)::INTEGER, updated_at = CURRENT_TIMESTAMP WHERE id = sqlc.arg(id)::TEXT;

-- name: SetHostSecurityAnomalyState :exec
-- Per metric {"open": bool, "below": int} for surge and audit anomaly hysteresis.
UPDATE host_security_state SET anomaly_state = sqlc.arg(state)::JSONB WHERE host_id = sqlc.arg(host_id)::TEXT;

-- name: GetSecurityTuning :one
-- Scoring and baseline tuning. No settings row means the defaults (ErrNoRows).
SELECT security_ewma_alpha, security_anomaly_sigmas, security_band_elevated, security_band_high, security_band_critical,
       security_risk_fire, security_risk_clear, security_interval_s,
       security_history_days, security_history_max, security_peer_ip_storage
FROM settings LIMIT 1;

-- name: UpdateSecurityTuning :execrows
UPDATE settings SET
    security_ewma_alpha = sqlc.arg(ewma_alpha)::DOUBLE PRECISION,
    security_anomaly_sigmas = sqlc.arg(anomaly_sigmas)::DOUBLE PRECISION,
    security_band_elevated = sqlc.arg(band_elevated)::INTEGER,
    security_band_high = sqlc.arg(band_high)::INTEGER,
    security_band_critical = sqlc.arg(band_critical)::INTEGER,
    security_risk_fire = sqlc.arg(risk_fire)::INTEGER,
    security_risk_clear = sqlc.arg(risk_clear)::INTEGER,
    security_interval_s = sqlc.arg(interval_s)::INTEGER,
    security_history_days = sqlc.arg(history_days)::INTEGER,
    security_history_max = sqlc.arg(history_max)::INTEGER,
    security_peer_ip_storage = sqlc.arg(peer_ip_storage)::TEXT,
    updated_at = NOW();

-- name: DeleteHostSecurityBaselinesForReset :exec
-- Baseline reset: forgets every learned number. A pending SSH key relearn
-- after a salt rotation is a marker, not a baseline, so it stays.
DELETE FROM host_security_baselines WHERE host_id = sqlc.arg(host_id)::TEXT AND metric <> sqlc.arg(keep_metric)::TEXT;

-- name: DeleteHostSecurityBaselineKeysForReset :exec
-- Baseline reset: learned keys always go; accepted and pinned ones only when
-- keep_accepted is false.
DELETE FROM host_security_baseline_keys
WHERE host_id = sqlc.arg(host_id)::TEXT AND (source = 'learned' OR NOT sqlc.arg(keep_accepted)::BOOLEAN);

-- name: ResetHostSecurityStateLearning :execrows
-- Baseline reset: back to learning. Accepted hashes go so the agent resends
-- every check in full and the keys are learned again.
UPDATE host_security_state SET
    sample_count = 0,
    phase = 'learning',
    posture = CASE WHEN posture IN ('UNSUPPORTED', 'STALE') THEN posture ELSE 'LEARNING' END,
    accepted_hashes = '{}',
    listener_misses = '{}',
    anomaly_state = sqlc.arg(anomaly_state)::JSONB,
    updated_at = CURRENT_TIMESTAMP
WHERE host_id = sqlc.arg(host_id)::TEXT;

-- name: ListSecurityCheckTargets :many
-- Hosts a check-now request can reach: the watchdog is on, and the host is
-- one of host_ids, or any host when all_hosts.
SELECT id, api_id, friendly_name, agent_version FROM hosts
WHERE security_enabled AND (sqlc.arg(all_hosts)::BOOLEAN OR id = ANY(sqlc.arg(host_ids)::TEXT[]))
ORDER BY friendly_name, id;

-- name: ListWatchdogEvidenceEvents :many
-- Watchdog findings of the given types per watched host: events still open or
-- seen since the cut-off. host_id narrows it to one host.
SELECT e.type, e.host_id, h.friendly_name, h.hostname,
       COUNT(*) FILTER (WHERE e.resolved_at IS NULL)::INTEGER AS open,
       COUNT(*)::INTEGER AS total,
       MAX(e.last_seen)::TIMESTAMP(3) AS last_seen
FROM host_security_events e
JOIN hosts h ON h.id = e.host_id
WHERE h.security_enabled
  AND e.type = ANY(sqlc.arg(types)::TEXT[])
  AND (e.resolved_at IS NULL OR e.last_seen >= sqlc.arg(since)::TIMESTAMP(3))
  AND (sqlc.narg(host_id)::TEXT IS NULL OR e.host_id = sqlc.narg(host_id)::TEXT)
GROUP BY e.type, e.host_id, h.friendly_name, h.hostname;

-- name: ListWatchdogEvidenceFactors :many
-- Watched hosts whose latest score carries one of the given factor codes.
SELECT DISTINCT (f->>'code')::TEXT AS code, s.host_id, h.friendly_name, h.hostname, s.last_report_at
FROM host_security_state s
JOIN hosts h ON h.id = s.host_id
CROSS JOIN LATERAL jsonb_array_elements(s.last_factors) f
WHERE h.security_enabled
  AND jsonb_typeof(s.last_factors) = 'array'
  AND f->>'code' = ANY(sqlc.arg(codes)::TEXT[])
  AND (sqlc.narg(host_id)::TEXT IS NULL OR s.host_id = sqlc.narg(host_id)::TEXT);

-- name: CountWatchedHosts :one
-- Hosts whose watchdog is on; host_id narrows it to one host.
SELECT COUNT(*)::INTEGER FROM hosts
WHERE security_enabled AND (sqlc.narg(host_id)::TEXT IS NULL OR id = sqlc.narg(host_id)::TEXT);

-- name: InsertHostSecurityReportDetail :exec
-- The history snapshot of one report: the latest detail as just stored, and
-- the host's listeners, watched files and open events (newest 200) after the
-- report was read. Times are UTC RFC 3339.
INSERT INTO host_security_report_details (report_id, host_id, collected_at, detail)
SELECT sqlc.arg(report_id)::TEXT, sqlc.arg(host_id)::TEXT, sqlc.arg(collected_at)::TIMESTAMP, jsonb_build_object(
    'latest', sqlc.narg(latest)::JSONB,
    'listeners', COALESCE((
        SELECT jsonb_agg(jsonb_build_object('proto', l.proto, 'addr', l.addr, 'port', l.port, 'proc', l.proc, 'pkg', l.pkg)
                         ORDER BY l.proto, l.port, l.addr)
        FROM host_security_listeners l WHERE l.host_id = sqlc.arg(host_id)::TEXT), '[]'::JSONB),
    'files', COALESCE((
        SELECT jsonb_agg(jsonb_build_object('kind', f.kind, 'path', f.path, 'sha256', f.sha256, 'mode', f.mode, 'owner', f.owner, 'pkg', f.pkg)
                         ORDER BY f.kind, f.path)
        FROM host_security_file_attrs f WHERE f.host_id = sqlc.arg(host_id)::TEXT), '[]'::JSONB),
    'events', COALESCE((
        SELECT jsonb_agg(jsonb_build_object('id', e.id, 'type', e.type, 'severity', e.severity, 'evidence', e.evidence,
                         'first_seen', to_char(e.first_seen, 'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"'))
                         ORDER BY e.first_seen DESC, e.id)
        FROM (SELECT id, type, severity, evidence, first_seen FROM host_security_events
              WHERE host_id = sqlc.arg(host_id)::TEXT AND resolved_at IS NULL
              ORDER BY first_seen DESC, id LIMIT 200) e), '[]'::JSONB)
);

-- name: TrimHostSecurityReportDetails :execrows
-- Keeps the host's snapshots inside the history settings: newer than
-- security_history_days and at most security_history_max of them.
DELETE FROM host_security_report_details d
WHERE d.host_id = sqlc.arg(host_id)::TEXT AND (
    d.received_at < sqlc.arg(now)::TIMESTAMP - make_interval(days => COALESCE((SELECT st.security_history_days FROM settings st LIMIT 1), 7))
    OR d.report_id IN (
        SELECT k.report_id FROM host_security_report_details k
        WHERE k.host_id = sqlc.arg(host_id)::TEXT
        ORDER BY k.received_at DESC, k.report_id DESC
        OFFSET COALESCE((SELECT st.security_history_max FROM settings st LIMIT 1), 500)
    )
);

-- name: DeleteOldHostSecurityReportDetails :execrows
-- Batched: snapshots of hosts that stopped reporting, past the history days.
DELETE FROM host_security_report_details WHERE report_id IN (
    SELECT d.report_id FROM host_security_report_details d
    WHERE d.received_at < sqlc.arg(now)::TIMESTAMP - make_interval(days => COALESCE((SELECT st.security_history_days FROM settings st LIMIT 1), 7))
    LIMIT sqlc.arg(batch_limit)::INT
);

-- name: ListHostSecurityHistory :many
-- Newest first; before (exclusive) pages back. Reports older than the
-- history days have no snapshot but keep their summary.
SELECT r.id, r.collected_at, r.received_at, r.risk_score, r.posture, r.coverage_ok, r.coverage_total,
       jsonb_array_length(r.factors)::INT AS factor_count,
       (d.report_id IS NOT NULL)::BOOLEAN AS has_detail,
       COALESCE(jsonb_array_length(d.detail->'events'), 0)::INT AS open_events
FROM host_security_reports r
LEFT JOIN host_security_report_details d ON d.report_id = r.id
WHERE r.host_id = sqlc.arg(host_id)::TEXT
  AND (sqlc.narg(before)::TIMESTAMP IS NULL OR r.received_at < sqlc.narg(before)::TIMESTAMP)
ORDER BY r.received_at DESC, r.id DESC
LIMIT sqlc.arg(row_limit)::INT;

-- name: ListOpenHostSecurityEventsOfTypes :many
-- The host's open events of the given types, for the files and listeners
-- tables. Each condition holds at most one open event.
SELECT id, type, condition_key, evidence FROM host_security_events
WHERE host_id = sqlc.arg(host_id)::TEXT AND resolved_at IS NULL AND type = ANY(sqlc.arg(types)::TEXT[])
ORDER BY first_seen, id;

-- name: ListHostSecurityAuditCounts :many
-- The audit counts of each report collected since a time, newest first, for
-- the audit timeline: past row_limit the oldest are left out. Filtered and
-- ordered by collected_at so it uses idx_host_security_reports_host_collected.
SELECT id, collected_at, metrics FROM host_security_reports
WHERE host_id = sqlc.arg(host_id)::TEXT AND collected_at >= sqlc.arg(since)::TIMESTAMP
ORDER BY collected_at DESC, id DESC
LIMIT sqlc.arg(row_limit)::INT;

-- name: GetHostSecurityHistoryReport :one
SELECT r.id, r.collected_at, r.received_at, r.risk_score, r.posture, r.coverage_ok, r.coverage_total,
       r.factors, r.collector_status, r.metrics, r.collector_reasons, d.detail
FROM host_security_reports r
LEFT JOIN host_security_report_details d ON d.report_id = r.id
WHERE r.host_id = sqlc.arg(host_id)::TEXT AND r.id = sqlc.arg(id)::TEXT;

-- name: GetSecurityPeerIPStorage :one
-- No settings row means full.
SELECT COALESCE((SELECT security_peer_ip_storage FROM settings LIMIT 1), 'full')::TEXT AS mode;

-- name: GetSecurityPeerIPKey :one
SELECT key FROM security_peer_ip_key WHERE id = 1;

-- name: InsertSecurityPeerIPKey :exec
-- The first writer wins; every caller then reads the stored key.
INSERT INTO security_peer_ip_key (id, key) VALUES (1, sqlc.arg(key)::BYTEA) ON CONFLICT (id) DO NOTHING;

-- name: ListFullHostSecurityPeers :many
-- Peers whose address is still stored in full (redacted ones carry '#'),
-- in key order after the given row so a caller can page through them.
SELECT host_id, exe, raddr, rport FROM host_security_peers
WHERE position('#' IN raddr) = 0
  AND (host_id, exe, raddr, rport) > (sqlc.arg(after_host)::TEXT, sqlc.arg(after_exe)::TEXT, sqlc.arg(after_raddr)::TEXT, sqlc.arg(after_rport)::INT)
ORDER BY host_id, exe, raddr, rport
LIMIT sqlc.arg(row_limit)::INT;

-- name: RedactHostSecurityPeers :execrows
-- rows: [{host_id, exe, raddr, rport, new_raddr}]. Moves each full-address
-- row to its redacted address, merging with a row already there.
WITH input AS (
    SELECT e->>'host_id' AS host_id, e->>'exe' AS exe, e->>'raddr' AS raddr,
           (e->>'rport')::INTEGER AS rport, e->>'new_raddr' AS new_raddr
    FROM jsonb_array_elements(sqlc.arg(rows)::JSONB) AS e
), old AS (
    DELETE FROM host_security_peers p USING input i
    WHERE p.host_id = i.host_id AND p.exe = i.exe AND p.raddr = i.raddr AND p.rport = i.rport
    RETURNING p.host_id, p.exe, p.comm, p.raddr, p.rport, p.last_seen
)
INSERT INTO host_security_peers (host_id, exe, comm, raddr, rport, last_seen)
SELECT o.host_id, o.exe, (array_agg(o.comm ORDER BY o.last_seen DESC))[1], i.new_raddr, o.rport, max(o.last_seen)
FROM old o
JOIN input i ON i.host_id = o.host_id AND i.exe = o.exe AND i.raddr = o.raddr AND i.rport = o.rport
GROUP BY o.host_id, o.exe, i.new_raddr, o.rport
ON CONFLICT (host_id, exe, raddr, rport) DO UPDATE
SET last_seen = GREATEST(host_security_peers.last_seen, EXCLUDED.last_seen),
    comm = CASE WHEN EXCLUDED.last_seen >= host_security_peers.last_seen THEN EXCLUDED.comm ELSE host_security_peers.comm END;

-- name: ListMonitoredAddressesAmong :many
-- The addresses among addrs that a monitored host has as its primary IP or
-- on an interface. Redacted peer storage keeps these in full: they are on
-- the hosts rows already.
SELECT DISTINCT x.addr::TEXT AS addr
FROM unnest(sqlc.arg(addrs)::TEXT[]) AS x(addr)
WHERE EXISTS (SELECT 1 FROM hosts h WHERE h.ip = x.addr)
   OR EXISTS (
        SELECT 1 FROM hosts h,
             jsonb_array_elements(CASE WHEN jsonb_typeof(h.network_interfaces) = 'array' THEN h.network_interfaces ELSE '[]'::jsonb END) i,
             jsonb_array_elements(CASE WHEN jsonb_typeof(i->'addresses') = 'array' THEN i->'addresses' ELSE '[]'::jsonb END) a
        WHERE a->>'address' = x.addr)
ORDER BY 1;

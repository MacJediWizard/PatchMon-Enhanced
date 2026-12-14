-- Read-only inputs for the Ask catalogue (internal/security/askcat). Every
-- query is scoped by all_hosts/host_ids and limited by row_limit (filtered
-- in SQL, called with limit+1) or input_cap (filtered in Go).

-- name: AskListeners :many
SELECT l.host_id, COALESCE(NULLIF(h.friendly_name, ''), h.hostname, h.id)::TEXT AS host_name,
       l.proto, l.addr, l.port, l.proc, l.pkg
FROM host_security_listeners l
JOIN hosts h ON h.id = l.host_id
WHERE (sqlc.arg(all_hosts)::BOOLEAN OR l.host_id = ANY(sqlc.arg(host_ids)::TEXT[]))
  AND (sqlc.arg(port)::INT = 0 OR l.port = sqlc.arg(port)::INT)
  AND (sqlc.arg(program)::TEXT = '' OR l.proc = sqlc.arg(program)::TEXT OR l.pkg = sqlc.arg(program)::TEXT)
ORDER BY host_name, l.host_id, l.port, l.addr, l.proto
LIMIT sqlc.arg(input_cap)::INT;

-- name: AskPeers :many
-- program_like is the program with LIKE characters escaped.
SELECT p.host_id, COALESCE(NULLIF(h.friendly_name, ''), h.hostname, h.id)::TEXT AS host_name,
       p.exe, p.comm, p.raddr, p.rport, p.last_seen
FROM host_security_peers p
JOIN hosts h ON h.id = p.host_id
WHERE (sqlc.arg(all_hosts)::BOOLEAN OR p.host_id = ANY(sqlc.arg(host_ids)::TEXT[]))
  AND p.last_seen >= sqlc.arg(since)::TIMESTAMP
  AND (sqlc.arg(program)::TEXT = '' OR p.comm = sqlc.arg(program)::TEXT
       OR p.exe LIKE ('%/' || sqlc.arg(program_like)::TEXT) ESCAPE '\')
  AND (sqlc.arg(rport)::INT = 0 OR p.rport = sqlc.arg(rport)::INT)
ORDER BY p.last_seen DESC, p.host_id, p.exe, p.raddr, p.rport
LIMIT sqlc.arg(input_cap)::INT;

-- name: AskPendingPackage :many
-- listen_addrs are the addresses of listeners whose program package or
-- linked libraries include the package.
SELECT hp.host_id, COALESCE(NULLIF(h.friendly_name, ''), h.hostname, h.id)::TEXT AS host_name,
       p.name, hp.current_version, hp.available_version, hp.is_security_update, ps.first_seen_pending,
       ARRAY(
           SELECT l.addr FROM host_security_listeners l
           WHERE l.host_id = hp.host_id AND (l.pkg = p.name OR p.name = ANY(l.lib_pkgs))
           ORDER BY l.addr
       )::TEXT[] AS listen_addrs
FROM host_packages hp
JOIN packages p ON p.id = hp.package_id
JOIN hosts h ON h.id = hp.host_id
LEFT JOIN host_package_pending_since ps ON ps.host_id = hp.host_id AND ps.package_id = hp.package_id
WHERE hp.needs_update
  AND p.name LIKE sqlc.arg(pattern)::TEXT ESCAPE '\'
  AND (sqlc.arg(all_hosts)::BOOLEAN OR hp.host_id = ANY(sqlc.arg(host_ids)::TEXT[]))
ORDER BY host_name, hp.host_id, p.name
LIMIT sqlc.arg(input_cap)::INT;

-- name: AskPendingSecurityCounts :many
SELECT hp.host_id, COALESCE(NULLIF(h.friendly_name, ''), h.hostname, h.id)::TEXT AS host_name,
       (count(*) FILTER (WHERE hp.is_security_update))::INT AS security_updates,
       count(*)::INT AS total_updates
FROM host_packages hp
JOIN hosts h ON h.id = hp.host_id
WHERE hp.needs_update
  AND (sqlc.arg(all_hosts)::BOOLEAN OR hp.host_id = ANY(sqlc.arg(host_ids)::TEXT[]))
GROUP BY hp.host_id, h.friendly_name, h.hostname, h.id
HAVING count(*) FILTER (WHERE hp.is_security_update) >= sqlc.arg(min_count)::INT
ORDER BY security_updates DESC, host_name, hp.host_id
LIMIT sqlc.arg(row_limit)::INT;

-- name: AskEvents :many
-- Only the whitelisted evidence fields user (stored hashed), path and scope,
-- plus the port key of listener_missing and the profile/op/program of mac_denial.
SELECT e.id AS event_id, e.host_id, COALESCE(NULLIF(h.friendly_name, ''), h.hostname, h.id)::TEXT AS host_name,
       e.type, e.severity, e.first_seen, e.last_seen, e.count, e.resolved_at,
       COALESCE(e.evidence->>'user', '')::TEXT AS ev_user,
       COALESCE(e.evidence->>'path', '')::TEXT AS ev_path,
       COALESCE(e.evidence->>'scope', '')::TEXT AS ev_scope,
       (CASE e.type
          WHEN 'listener_missing' THEN COALESCE(e.evidence->>'key', '')
          WHEN 'mac_denial' THEN concat_ws(' ', e.evidence->>'lsm', e.evidence->>'profile', e.evidence->>'op', e.evidence->>'comm')
          ELSE '' END)::TEXT AS ev_detail
FROM host_security_events e
JOIN hosts h ON h.id = e.host_id
WHERE (sqlc.arg(all_hosts)::BOOLEAN OR e.host_id = ANY(sqlc.arg(host_ids)::TEXT[]))
  AND (sqlc.arg(event_type)::TEXT = '' OR e.type = sqlc.arg(event_type)::TEXT)
  AND (sqlc.arg(severity)::TEXT = '' OR e.severity = sqlc.arg(severity)::TEXT)
  AND (sqlc.arg(state)::TEXT = ''
       OR (sqlc.arg(state)::TEXT = 'open' AND e.resolved_at IS NULL)
       OR (sqlc.arg(state)::TEXT = 'resolved' AND e.resolved_at IS NOT NULL))
  AND e.last_seen >= sqlc.arg(since)::TIMESTAMP
ORDER BY e.last_seen DESC, e.id
LIMIT sqlc.arg(row_limit)::INT;

-- name: AskConfigDiffMeta :many
-- No lines. path_pattern is a LIKE pattern with \ escaping, or '' for any.
SELECT d.id AS diff_id, d.host_id, COALESCE(NULLIF(h.friendly_name, ''), h.hostname, h.id)::TEXT AS host_name,
       d.path, d.source, d.added, d.removed, d.created_at
FROM host_security_config_diffs d
JOIN hosts h ON h.id = d.host_id
WHERE (sqlc.arg(all_hosts)::BOOLEAN OR d.host_id = ANY(sqlc.arg(host_ids)::TEXT[]))
  AND d.created_at >= sqlc.arg(since)::TIMESTAMP
  AND (sqlc.arg(path_pattern)::TEXT = '' OR d.path LIKE sqlc.arg(path_pattern)::TEXT ESCAPE '\')
ORDER BY d.created_at DESC, d.id
LIMIT sqlc.arg(row_limit)::INT;

-- name: AskConfigDiffs :many
-- With lines, for the flag filter only. Lines never reach the client.
SELECT d.id AS diff_id, d.host_id, COALESCE(NULLIF(h.friendly_name, ''), h.hostname, h.id)::TEXT AS host_name,
       d.path, d.source, d.lines, d.created_at
FROM host_security_config_diffs d
JOIN hosts h ON h.id = d.host_id
WHERE (sqlc.arg(all_hosts)::BOOLEAN OR d.host_id = ANY(sqlc.arg(host_ids)::TEXT[]))
  AND d.created_at >= sqlc.arg(since)::TIMESTAMP
ORDER BY d.created_at DESC, d.id
LIMIT sqlc.arg(input_cap)::INT;

-- name: AskBaselineKeys :many
-- key_pattern is a LIKE pattern with \ escaping, or '' for any.
SELECT k.host_id, COALESCE(NULLIF(h.friendly_name, ''), h.hostname, h.id)::TEXT AS host_name,
       k.key, k.source, k.first_seen
FROM host_security_baseline_keys k
JOIN hosts h ON h.id = k.host_id
WHERE k.kind = sqlc.arg(kind)::TEXT
  AND (sqlc.arg(all_hosts)::BOOLEAN OR k.host_id = ANY(sqlc.arg(host_ids)::TEXT[]))
  AND (sqlc.arg(source)::TEXT = '' OR k.source = sqlc.arg(source)::TEXT)
  AND (sqlc.arg(key_pattern)::TEXT = '' OR k.key LIKE sqlc.arg(key_pattern)::TEXT ESCAPE '\')
ORDER BY host_name, k.host_id, k.key
LIMIT sqlc.arg(row_limit)::INT;

-- name: AskIncidents :many
-- host_names line up with host_ids; a deleted host shows its id.
SELECT i.id, i.kind, i.indicator, i.host_ids, i.first_seen, i.last_seen, i.status,
       ARRAY(
           SELECT COALESCE(NULLIF(h.friendly_name, ''), h.hostname, u.id)
           FROM unnest(i.host_ids) WITH ORDINALITY AS u(id, n)
           LEFT JOIN hosts h ON h.id = u.id
           ORDER BY u.n
       )::TEXT[] AS host_names
FROM security_incidents i
WHERE (sqlc.arg(all_hosts)::BOOLEAN OR i.host_ids && sqlc.arg(host_ids)::TEXT[])
  AND (sqlc.arg(status)::TEXT = '' OR i.status = sqlc.arg(status)::TEXT)
  AND (sqlc.arg(kind)::TEXT = '' OR i.kind = sqlc.arg(kind)::TEXT)
  AND i.last_seen >= sqlc.arg(since)::TIMESTAMP
ORDER BY i.last_seen DESC, i.id
LIMIT sqlc.arg(row_limit)::INT;

-- name: AskAttackers :many
-- As ListFleetAttackers, but scoped before GROUP BY so min_hosts counts only
-- hosts in scope.
SELECT a.ip,
       array_agg(a.host_id ORDER BY a.host_id)::TEXT[] AS host_ids,
       array_agg(COALESCE(NULLIF(h.friendly_name, ''), h.hostname, h.id) ORDER BY a.host_id)::TEXT[] AS host_names,
       sum(a.failures)::BIGINT AS failures,
       max(a.last_seen)::TIMESTAMP AS last_seen
FROM host_security_attack_ips a
JOIN hosts h ON h.id = a.host_id
WHERE a.last_seen >= sqlc.arg(since)::TIMESTAMP AND h.security_enabled
  AND (sqlc.arg(all_hosts)::BOOLEAN OR a.host_id = ANY(sqlc.arg(host_ids)::TEXT[]))
GROUP BY a.ip
HAVING count(*) >= sqlc.arg(min_hosts)::INT
ORDER BY count(*) DESC, max(a.last_seen) DESC, a.ip
LIMIT sqlc.arg(row_limit)::INT;

-- name: AskHostsNotReporting :many
SELECT h.id AS host_id, COALESCE(NULLIF(h.friendly_name, ''), h.hostname, h.id)::TEXT AS host_name,
       s.last_report_at, s.posture,
       COALESCE(h.security_interval_s, (SELECT st.security_interval_s FROM settings st LIMIT 1), 300)::INTEGER AS effective_interval_s
FROM hosts h
LEFT JOIN host_security_state s ON s.host_id = h.id
WHERE h.security_enabled
  AND (s.last_report_at IS NULL OR s.last_report_at < sqlc.arg(before)::TIMESTAMP)
  AND (sqlc.arg(all_hosts)::BOOLEAN OR h.id = ANY(sqlc.arg(host_ids)::TEXT[]))
ORDER BY s.last_report_at ASC NULLS FIRST, host_name, h.id
LIMIT sqlc.arg(row_limit)::INT;

-- name: AskCoverage :one
-- Hosts in the selection, and how many sent a security report or a package
-- report since the given time. check_checked narrows security_checked to
-- hosts whose newest report has the named check working ("ok"). For
-- listeners it also needs a stored listening set: an accepted hash (a clean
-- report, which covers a host with no listeners) or stored rows (a host
-- with unaccepted listeners keeps sending them in full). Right after
-- migration 78 a host has neither until it resends. An empty check equals
-- security_checked.
SELECT count(*)::INT AS hosts,
       (count(*) FILTER (WHERE h.security_enabled AND s.last_report_at >= sqlc.arg(since)::TIMESTAMP))::INT AS security_checked,
       (count(*) FILTER (WHERE h.security_enabled AND s.last_report_at >= sqlc.arg(since)::TIMESTAMP
            AND (sqlc.arg(check_name)::TEXT = ''
                 OR (r.collector_status ->> sqlc.arg(check_name)::TEXT = 'ok'
                     AND (sqlc.arg(check_name)::TEXT <> 'listeners' OR s.accepted_hashes ? 'listeners'
                          OR EXISTS (SELECT 1 FROM host_security_listeners l WHERE l.host_id = h.id))))))::INT AS check_checked,
       (count(*) FILTER (WHERE h.last_update >= sqlc.arg(since)::TIMESTAMP))::INT AS packages_checked
FROM hosts h
LEFT JOIN host_security_state s ON s.host_id = h.id
LEFT JOIN LATERAL (
    SELECT collector_status FROM host_security_reports
    WHERE host_id = h.id
    ORDER BY collected_at DESC
    LIMIT 1
) r ON TRUE
WHERE (sqlc.arg(all_hosts)::BOOLEAN OR h.id = ANY(sqlc.arg(host_ids)::TEXT[]));

-- name: AskGroupHosts :one
-- A group's member host ids; no row when the group does not exist.
SELECT COALESCE(array_agg(m.host_id ORDER BY m.host_id) FILTER (WHERE m.host_id IS NOT NULL), '{}')::TEXT[] AS host_ids
FROM host_groups g
LEFT JOIN host_group_memberships m ON m.host_group_id = g.id
WHERE g.id = sqlc.arg(id)::TEXT
GROUP BY g.id;

-- name: AskHostsExist :many
SELECT id, COALESCE(NULLIF(friendly_name, ''), hostname, id)::TEXT AS name
FROM hosts WHERE id = ANY(sqlc.arg(ids)::TEXT[]);

-- name: AskGroupsExist :many
SELECT id, name FROM host_groups WHERE id = ANY(sqlc.arg(ids)::TEXT[]);

-- name: AskMetricTotals :many
-- Per-host sum of one report metric (su_count, mac_denials_total) over
-- reports that carry it. Reports from agents that do not send it are skipped.
SELECT r.host_id, COALESCE(NULLIF(h.friendly_name, ''), h.hostname, h.id)::TEXT AS host_name,
       SUM((r.metrics->>sqlc.arg(metric)::TEXT)::DOUBLE PRECISION)::INT AS total,
       MAX(r.collected_at)::TIMESTAMP AS last_seen
FROM host_security_reports r
JOIN hosts h ON h.id = r.host_id
WHERE (sqlc.arg(all_hosts)::BOOLEAN OR r.host_id = ANY(sqlc.arg(host_ids)::TEXT[]))
  AND r.collected_at >= sqlc.arg(since)::TIMESTAMP
  AND jsonb_typeof(r.metrics->sqlc.arg(metric)::TEXT) = 'number'
  AND (r.metrics->>sqlc.arg(metric)::TEXT)::DOUBLE PRECISION > 0
GROUP BY r.host_id, h.friendly_name, h.hostname, h.id
ORDER BY total DESC, r.host_id
LIMIT sqlc.arg(row_limit)::INT;

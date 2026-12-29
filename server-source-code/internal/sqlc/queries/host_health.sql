-- Host health checks (migration 000072). Read by the host health monitor and
-- the host health report; the ingest queries keep the tracking tables current.

-- name: DeleteClearedPendingSince :exec
-- Forgets pending updates the host no longer reports as pending.
DELETE FROM host_package_pending_since ps
WHERE ps.host_id = $1
  AND NOT EXISTS (
      SELECT 1 FROM host_packages hp
      WHERE hp.host_id = ps.host_id AND hp.package_id = ps.package_id AND hp.needs_update
  );

-- name: UpsertPendingSince :exec
-- Records when each pending update was first seen. An update that was already
-- pending keeps its first-seen time; only its security flag follows the report.
INSERT INTO host_package_pending_since (host_id, package_id, is_security, first_seen_pending)
SELECT hp.host_id, hp.package_id, hp.is_security_update, NOW()
FROM host_packages hp
WHERE hp.host_id = $1 AND hp.needs_update
ON CONFLICT (host_id, package_id) DO UPDATE SET is_security = EXCLUDED.is_security;

-- name: ListHostsSecurityPendingSince :many
-- Hosts with security updates first seen pending before the cutoff.
SELECT h.id AS host_id, h.friendly_name, h.hostname,
       COUNT(*)::BIGINT AS overdue,
       MIN(ps.first_seen_pending)::TIMESTAMP AS oldest
FROM host_package_pending_since ps
JOIN hosts h ON h.id = ps.host_id
WHERE ps.is_security AND ps.first_seen_pending < sqlc.arg(cutoff)::TIMESTAMP
  AND h.status = 'active'
  AND (sqlc.narg(host_id)::TEXT IS NULL OR h.id = sqlc.narg(host_id)::TEXT)
GROUP BY h.id, h.friendly_name, h.hostname;

-- name: ListHostsRebootOverdue :many
-- Hosts that have needed a reboot since before the cutoff.
SELECT id AS host_id, friendly_name, hostname, reboot_reason,
       needs_reboot_since::TIMESTAMPTZ AS needs_reboot_since
FROM hosts
WHERE needs_reboot AND needs_reboot_since < sqlc.arg(cutoff)::TIMESTAMPTZ
  AND status = 'active'
  AND (sqlc.narg(host_id)::TEXT IS NULL OR id = sqlc.narg(host_id)::TEXT);

-- name: InsertHostDiskSamples :exec
-- Adds one disk sample per mount (samples: [{mountpoint, total_bytes,
-- used_bytes}]), skipping mounts sampled in the last 55
-- minutes so a host that checks in every minute keeps about one row an hour.
INSERT INTO host_disk_samples (host_id, mountpoint, sampled_at, total_bytes, used_bytes)
SELECT sqlc.arg(host_id)::TEXT, m.mountpoint, NOW(), m.total_bytes, m.used_bytes
FROM jsonb_to_recordset(sqlc.arg(samples)::JSONB) AS m(mountpoint TEXT, total_bytes BIGINT, used_bytes BIGINT)
WHERE NOT EXISTS (
    SELECT 1 FROM host_disk_samples s
    WHERE s.host_id = sqlc.arg(host_id)::TEXT AND s.mountpoint = m.mountpoint
      AND s.sampled_at > NOW() - INTERVAL '55 minutes'
)
ON CONFLICT DO NOTHING;

-- name: DeleteHostDiskSamplesBefore :exec
DELETE FROM host_disk_samples WHERE sampled_at < sqlc.arg(cutoff)::TIMESTAMPTZ;

-- name: ListDiskFillTrends :many
-- A straight line through each mount's disk use since the cutoff: growth in
-- bytes per second, how well the line fits (r2, 0 to 1), and the latest sample.
SELECT s.host_id, h.friendly_name, h.hostname, s.mountpoint,
       COUNT(*)::BIGINT AS samples,
       COALESCE(regr_slope(s.used_bytes::FLOAT8, EXTRACT(EPOCH FROM s.sampled_at)::FLOAT8), 0)::FLOAT8 AS slope,
       COALESCE(regr_r2(s.used_bytes::FLOAT8, EXTRACT(EPOCH FROM s.sampled_at)::FLOAT8), 0)::FLOAT8 AS r2,
       EXTRACT(EPOCH FROM MAX(s.sampled_at) - MIN(s.sampled_at))::FLOAT8 AS span_seconds,
       MAX(s.sampled_at)::TIMESTAMPTZ AS last_sampled,
       (array_agg(s.used_bytes ORDER BY s.sampled_at DESC))[1]::BIGINT AS last_used,
       (array_agg(s.total_bytes ORDER BY s.sampled_at DESC))[1]::BIGINT AS last_total
FROM host_disk_samples s
JOIN hosts h ON h.id = s.host_id
WHERE s.sampled_at >= sqlc.arg(since)::TIMESTAMPTZ
  AND h.status = 'active'
  AND (sqlc.narg(host_id)::TEXT IS NULL OR h.id = sqlc.narg(host_id)::TEXT)
GROUP BY s.host_id, h.friendly_name, h.hostname, s.mountpoint
HAVING COUNT(*) >= 2;

-- name: ListHostInventoryFreshness :many
-- When each active host last sent or confirmed its package list: a full
-- report, or a check-in that said the list had not changed. Hosts that never
-- did fall back to when they were added.
SELECT h.id AS host_id, h.friendly_name, h.hostname,
       COALESCE(GREATEST(h.last_full_report_at, u.ts), h.created_at)::TIMESTAMP AS packages_at
FROM hosts h
LEFT JOIN LATERAL (
    SELECT uh.timestamp AS ts FROM update_history uh
    WHERE uh.host_id = h.id AND uh.status = 'success'
      AND ('packages' = ANY(uh.sections_sent) OR 'packages' = ANY(uh.sections_unchanged))
    ORDER BY uh.timestamp DESC LIMIT 1
) u ON true
WHERE h.status = 'active'
  AND (sqlc.narg(host_id)::TEXT IS NULL OR h.id = sqlc.narg(host_id)::TEXT);

-- name: ListContainerRestartWindows :many
-- Containers that restarted at least min_restarts times in a recent
-- 30-minute window: the current one while the container was reported since
-- fresh_since, or the one before it while the current one began since
-- fresh_since. A loop that stops therefore clears within about 30 minutes,
-- even if the host sends nothing more.
SELECT * FROM (
    SELECT c.host_id, h.friendly_name, h.hostname, c.container_id, c.name, c.image_name, c.state,
           c.restart_count,
           GREATEST(
               CASE WHEN c.last_checked >= sqlc.arg(fresh_since)::TIMESTAMP
                   THEN c.restart_count - c.restart_baseline ELSE 0 END,
               CASE WHEN c.restart_window_start >= sqlc.arg(fresh_since)::TIMESTAMP
                   THEN c.restart_prev_window_restarts ELSE 0 END
           )::INTEGER AS recent_restarts
    FROM docker_containers c
    JOIN hosts h ON h.id = c.host_id
    WHERE h.status = 'active'
      AND (sqlc.narg(host_id)::TEXT IS NULL OR h.id = sqlc.narg(host_id)::TEXT)
) r
WHERE r.recent_restarts >= sqlc.arg(min_restarts)::INTEGER;

-- name: InsertComplianceScoreHistory :exec
INSERT INTO compliance_score_history (host_id, profile_id, scan_id, score, passed, failed, total_rules, completed_at)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8);

-- name: PruneComplianceScoreHistory :exec
-- Keeps the newest 50 scores per host and profile.
DELETE FROM compliance_score_history c
WHERE c.host_id = sqlc.arg(host_id)::TEXT AND c.profile_id = sqlc.arg(profile_id)::TEXT
  AND c.id NOT IN (
      SELECT k.id FROM compliance_score_history k
      WHERE k.host_id = sqlc.arg(host_id)::TEXT AND k.profile_id = sqlc.arg(profile_id)::TEXT
      ORDER BY k.completed_at DESC, k.id DESC
      LIMIT 50
  );

-- name: ListComplianceScorePairs :many
-- The latest two scores for each host and profile.
WITH ranked AS (
    SELECT c.host_id, c.profile_id, c.score, c.total_rules, c.completed_at,
           ROW_NUMBER() OVER (PARTITION BY c.host_id, c.profile_id ORDER BY c.completed_at DESC, c.id DESC) AS rn
    FROM compliance_score_history c
    WHERE sqlc.narg(host_id)::TEXT IS NULL OR c.host_id = sqlc.narg(host_id)::TEXT
)
SELECT l.host_id, l.profile_id, p.name AS profile_name, h.friendly_name, h.hostname,
       l.score, l.total_rules, l.completed_at,
       pr.score AS prev_score, pr.total_rules AS prev_total_rules, pr.completed_at AS prev_completed_at
FROM ranked l
JOIN ranked pr ON pr.host_id = l.host_id AND pr.profile_id = l.profile_id AND pr.rn = 2
JOIN hosts h ON h.id = l.host_id
JOIN compliance_profiles p ON p.id = l.profile_id
WHERE l.rn = 1 AND h.status = 'active';

-- name: DeleteHostSecurityConfigsNotIn :exec
-- Drops config files the host no longer reports.
DELETE FROM host_security_configs
WHERE host_id = sqlc.arg(host_id)::TEXT AND NOT (path = ANY(sqlc.arg(paths)::TEXT[]));

-- name: UpsertHostSecurityConfigs :exec
-- Records the current version of each reported config file (configs:
-- [{path, sha256}]). updated_at moves only when the content changed.
INSERT INTO host_security_configs (host_id, path, sha256, updated_at)
SELECT sqlc.arg(host_id)::TEXT, i.path, i.sha256, NOW()
FROM jsonb_to_recordset(sqlc.arg(configs)::JSONB) AS i(path TEXT, sha256 TEXT)
ON CONFLICT (host_id, path) DO UPDATE SET
    sha256 = EXCLUDED.sha256,
    updated_at = CASE WHEN host_security_configs.sha256 = EXCLUDED.sha256
        THEN host_security_configs.updated_at ELSE EXCLUDED.updated_at END;

-- name: ListGroupPackageDrift :many
-- For each group with at least 3 active hosts of one OS: per host, how many
-- packages that 75% or more of those hosts have are missing, and how many it
-- has at a version other than the one most of them run. Windows Update and
-- winget entries are left out.
WITH members AS (
    SELECT m.host_group_id AS group_id, h.id AS host_id, h.os_type
    FROM host_group_memberships m
    JOIN hosts h ON h.id = m.host_id
    WHERE h.status = 'active'
), peers AS (
    SELECT group_id, os_type, COUNT(*) AS n FROM members GROUP BY group_id, os_type HAVING COUNT(*) >= 3
), pkgs AS (
    SELECT mb.group_id, mb.os_type, mb.host_id, hp.package_id, hp.current_version
    FROM members mb
    JOIN peers p ON p.group_id = mb.group_id AND p.os_type = mb.os_type
    JOIN host_packages hp ON hp.host_id = mb.host_id
    WHERE hp.wua_guid IS NULL AND hp.winget_id IS NULL
), vers AS (
    SELECT group_id, os_type, package_id, current_version, COUNT(*) AS c
    FROM pkgs GROUP BY group_id, os_type, package_id, current_version
), common AS (
    SELECT v.group_id, v.os_type, v.package_id, p.n,
           SUM(v.c) AS have,
           (array_agg(v.current_version ORDER BY v.c DESC, v.current_version))[1] AS major_version,
           MAX(v.c) AS major_count
    FROM vers v
    JOIN peers p ON p.group_id = v.group_id AND p.os_type = v.os_type
    GROUP BY v.group_id, v.os_type, v.package_id, p.n
    HAVING SUM(v.c) * 4 >= p.n * 3
), per_host AS (
    SELECT mb.group_id, mb.host_id, pk.package_id IS NULL AS missing,
           (pk.package_id IS NOT NULL AND pk.current_version <> c.major_version AND c.major_count * 2 > c.n) AS differs,
           pkg.name AS package_name
    FROM members mb
    JOIN common c ON c.group_id = mb.group_id AND c.os_type = mb.os_type
    JOIN packages pkg ON pkg.id = c.package_id
    -- Join host_packages directly (unique on host_id, package_id) rather than
    -- the pkgs CTE: a CTE scan has no index, so the planner fell back to a
    -- nested loop over every pkgs row (about 8 s for 9 hosts).
    LEFT JOIN host_packages pk ON pk.host_id = mb.host_id AND pk.package_id = c.package_id
        AND pk.wua_guid IS NULL AND pk.winget_id IS NULL
)
SELECT ph.group_id, g.name AS group_name, ph.host_id, h.friendly_name, h.hostname,
       COUNT(*) FILTER (WHERE ph.missing)::BIGINT AS missing,
       COUNT(*) FILTER (WHERE ph.differs)::BIGINT AS different,
       COALESCE((array_agg(ph.package_name ORDER BY ph.package_name) FILTER (WHERE ph.missing OR ph.differs))[1:10], '{}')::TEXT[] AS examples
FROM per_host ph
JOIN host_groups g ON g.id = ph.group_id
JOIN hosts h ON h.id = ph.host_id
WHERE (sqlc.narg(host_id)::TEXT IS NULL OR ph.host_id = sqlc.narg(host_id)::TEXT)
GROUP BY ph.group_id, g.name, ph.host_id, h.friendly_name, h.hostname
HAVING COUNT(*) FILTER (WHERE ph.missing OR ph.differs) > 0;

-- name: ListGroupConfigDrift :many
-- For each group with at least 3 active hosts of one OS: per host, the
-- config files whose content differs from the version most of those hosts
-- have. A file counts only when at least 3 hosts report it and more than half
-- of them share one version.
WITH members AS (
    SELECT m.host_group_id AS group_id, h.id AS host_id, h.os_type
    FROM host_group_memberships m
    JOIN hosts h ON h.id = m.host_id
    WHERE h.status = 'active'
), peers AS (
    SELECT group_id, os_type FROM members GROUP BY group_id, os_type HAVING COUNT(*) >= 3
), cfgs AS (
    SELECT mb.group_id, mb.os_type, mb.host_id, c.path, c.sha256
    FROM members mb
    JOIN peers p ON p.group_id = mb.group_id AND p.os_type = mb.os_type
    JOIN host_security_configs c ON c.host_id = mb.host_id
), vers AS (
    SELECT group_id, os_type, path, sha256, COUNT(*) AS c
    FROM cfgs GROUP BY group_id, os_type, path, sha256
), major AS (
    SELECT group_id, os_type, path,
           SUM(c) AS have,
           (array_agg(sha256 ORDER BY c DESC, sha256))[1] AS major_sha,
           MAX(c) AS major_count
    FROM vers GROUP BY group_id, os_type, path
    HAVING SUM(c) >= 3
)
SELECT cf.group_id, g.name AS group_name, cf.host_id, h.friendly_name, h.hostname,
       COUNT(*)::BIGINT AS different,
       (array_agg(cf.path ORDER BY cf.path))[1:10]::TEXT[] AS paths
FROM cfgs cf
JOIN major mj ON mj.group_id = cf.group_id AND mj.os_type = cf.os_type AND mj.path = cf.path
JOIN host_groups g ON g.id = cf.group_id
JOIN hosts h ON h.id = cf.host_id
WHERE cf.sha256 <> mj.major_sha AND mj.major_count * 2 > mj.have
  AND (sqlc.narg(host_id)::TEXT IS NULL OR cf.host_id = sqlc.narg(host_id)::TEXT)
GROUP BY cf.group_id, g.name, cf.host_id, h.friendly_name, h.hostname;

-- name: DeleteHostSecurityListenersNotIn :exec
-- Drops listeners the host no longer reports. ids are proto|addr|port.
DELETE FROM host_security_listeners
WHERE host_id = sqlc.arg(host_id)::TEXT
  AND NOT ((proto || '|' || addr || '|' || port::TEXT) = ANY(sqlc.arg(ids)::TEXT[]));

-- name: UpsertHostSecurityListeners :exec
-- Records the host's current listening set (listeners: [{proto, addr, port,
-- proc, pkg, lib_pkgs}]). updated_at moves only when the owner changed.
INSERT INTO host_security_listeners (host_id, proto, addr, port, proc, pkg, lib_pkgs, updated_at)
SELECT sqlc.arg(host_id)::TEXT, i.proto, i.addr, i.port, i.proc, i.pkg, COALESCE(i.lib_pkgs, '{}'), NOW()
FROM jsonb_to_recordset(sqlc.arg(listeners)::JSONB) AS i(proto TEXT, addr TEXT, port INTEGER, proc TEXT, pkg TEXT, lib_pkgs TEXT[])
ON CONFLICT (host_id, proto, addr, port) DO UPDATE SET
    proc = EXCLUDED.proc, pkg = EXCLUDED.pkg, lib_pkgs = EXCLUDED.lib_pkgs,
    updated_at = CASE WHEN host_security_listeners.proc = EXCLUDED.proc AND host_security_listeners.pkg = EXCLUDED.pkg
                       AND host_security_listeners.lib_pkgs = EXCLUDED.lib_pkgs
        THEN host_security_listeners.updated_at ELSE EXCLUDED.updated_at END;

-- name: DeleteHostSecurityListeners :exec
DELETE FROM host_security_listeners WHERE host_id = $1;

-- name: ListHostSecurityListeners :many
SELECT proto, addr, port, proc, pkg, lib_pkgs, updated_at FROM host_security_listeners
WHERE host_id = $1 ORDER BY port, proto, addr;

-- name: ListHostSecurityListenersOnPort :many
SELECT proto, addr, port, proc, pkg FROM host_security_listeners
WHERE host_id = $1 AND port = $2 ORDER BY proto, addr;

-- name: SetHostSecurityListenerFailures :one
UPDATE host_security_state SET listener_failures = sqlc.arg(n)::INT WHERE host_id = sqlc.arg(host_id)::TEXT
RETURNING listener_failures;

-- name: UpsertHostSecurityPeers :exec
-- Records outbound destinations per program (peers: [{exe, comm, raddr, rport}]).
INSERT INTO host_security_peers (host_id, exe, comm, raddr, rport, last_seen)
SELECT sqlc.arg(host_id)::TEXT, i.exe, i.comm, i.raddr, i.rport, NOW()
FROM jsonb_to_recordset(sqlc.arg(peers)::JSONB) AS i(exe TEXT, comm TEXT, raddr TEXT, rport INTEGER)
ON CONFLICT (host_id, exe, raddr, rport) DO UPDATE SET last_seen = NOW(), comm = EXCLUDED.comm;

-- name: ListPeerPortsToAddresses :many
-- Distinct remote ports this exe reached on any of the given addresses in the window.
SELECT DISTINCT rport FROM host_security_peers
WHERE host_id = sqlc.arg(host_id)::TEXT AND exe = sqlc.arg(exe)::TEXT
  AND raddr = ANY(sqlc.arg(addrs)::TEXT[]) AND last_seen >= NOW() - INTERVAL '30 days'
ORDER BY rport;

-- name: DeleteHostSecurityPeers :exec
DELETE FROM host_security_peers WHERE host_id = $1;

-- name: DeleteOldHostSecurityPeers :execrows
DELETE FROM host_security_peers WHERE last_seen < NOW() - INTERVAL '30 days';

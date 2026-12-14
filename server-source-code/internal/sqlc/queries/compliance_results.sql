-- name: ListComplianceResultsByScan :many
SELECT cr.id, cr.scan_id, cr.rule_id, cr.status, cr.finding, cr.actual, cr.expected, cr.remediation, cr.created_at,
       crules.rule_ref, crules.title, crules.description, crules.rationale, crules.severity, crules.section, crules.remediation as rule_remediation
FROM compliance_results cr
JOIN compliance_rules crules ON crules.id = cr.rule_id
WHERE cr.scan_id = $1
  AND (sqlc.narg('status_filter')::text IS NULL OR cr.status = sqlc.narg('status_filter'))
  AND (sqlc.narg('severity_filter')::text IS NULL OR crules.severity = sqlc.narg('severity_filter'))
ORDER BY
  CASE cr.status
    WHEN 'fail' THEN 1 WHEN 'failed' THEN 1 WHEN 'failure' THEN 1
    WHEN 'warn' THEN 2 WHEN 'warning' THEN 2 WHEN 'warned' THEN 2
    WHEN 'pass' THEN 3 WHEN 'passed' THEN 3
    ELSE 4
  END,
  CASE COALESCE(crules.severity, 'unknown')
    WHEN 'critical' THEN 1 WHEN 'high' THEN 2 WHEN 'medium' THEN 3 WHEN 'low' THEN 4
    ELSE 5
  END,
  crules.rule_ref,
  cr.id
LIMIT $2 OFFSET $3;

-- name: CountComplianceResultsByScan :one
SELECT COUNT(*)
FROM compliance_results cr
JOIN compliance_rules crules ON crules.id = cr.rule_id
WHERE cr.scan_id = $1
  AND (sqlc.narg('status_filter')::text IS NULL OR cr.status = sqlc.narg('status_filter'))
  AND (sqlc.narg('severity_filter')::text IS NULL OR crules.severity = sqlc.narg('severity_filter'));

-- name: GetComplianceResultSeverityBreakdown :many
SELECT crules.severity, COUNT(*)::int as count
FROM compliance_results cr
JOIN compliance_rules crules ON crules.id = cr.rule_id
WHERE cr.scan_id = $1 AND cr.status IN ('fail', 'failed', 'failure')
GROUP BY crules.severity;

-- name: GetComplianceResultSeverityBreakdownForScans :many
SELECT COALESCE(crules.severity, 'unknown')::text as severity, COUNT(*)::int as count
FROM compliance_results cr
JOIN compliance_rules crules ON crules.id = cr.rule_id
WHERE cr.scan_id = ANY($1::text[]) AND cr.status IN ('fail', 'failed', 'failure')
GROUP BY crules.severity;

-- name: GetComplianceResultStatusBreakdown :many
SELECT cr.status, COUNT(*)::int as count
FROM compliance_results cr
WHERE cr.scan_id = $1
GROUP BY cr.status;

-- name: CreateComplianceResult :one
INSERT INTO compliance_results (id, scan_id, rule_id, status, finding, actual, expected, remediation, created_at)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, NOW())
RETURNING id, scan_id, rule_id, status, finding, actual, expected, remediation, created_at;

-- name: DeleteComplianceResultsByScan :exec
DELETE FROM compliance_results WHERE scan_id = $1;

-- name: GetTopFailingRulesFromScans :many
SELECT cr.rule_id, crules.title, crules.severity,
       cp.type as profile_type,
       COUNT(*)::int as fail_count
FROM compliance_results cr
JOIN compliance_rules crules ON crules.id = cr.rule_id
JOIN compliance_scans cs ON cs.id = cr.scan_id
JOIN compliance_profiles cp ON cp.id = cs.profile_id
WHERE cr.scan_id = ANY($1::text[])
  AND cr.status IN ('fail', 'failed', 'failure')
GROUP BY cr.rule_id, crules.title, crules.severity, cp.type
ORDER BY fail_count DESC
LIMIT 10;

-- name: GetTopWarningRulesFromScans :many
SELECT cr.rule_id, crules.title, crules.severity,
       cp.type as profile_type,
       COUNT(*)::int as warn_count
FROM compliance_results cr
JOIN compliance_rules crules ON crules.id = cr.rule_id
JOIN compliance_scans cs ON cs.id = cr.scan_id
JOIN compliance_profiles cp ON cp.id = cs.profile_id
WHERE cr.scan_id = ANY($1::text[])
  AND cr.status IN ('warn', 'warning', 'warned')
GROUP BY cr.rule_id, crules.title, crules.severity, cp.type
ORDER BY warn_count DESC
LIMIT 10;

-- name: GetRuleAggregationsFromScans :many
SELECT cr.rule_id, crules.rule_ref, crules.title, crules.severity, crules.section,
       cs.profile_id, cp.type as profile_type, cp.name as profile_name,
       cr.status
FROM compliance_results cr
JOIN compliance_rules crules ON crules.id = cr.rule_id
JOIN compliance_scans cs ON cs.id = cr.scan_id
JOIN compliance_profiles cp ON cp.id = cs.profile_id
WHERE cr.scan_id = ANY($1::text[])
  AND (sqlc.narg('severity_filter')::text IS NULL OR crules.severity = sqlc.narg('severity_filter'))
ORDER BY cr.rule_id;

-- name: GetFrameworkResultsFromScans :many
-- Latest results that carry a verdict, for the compliance framework rollup.
-- Skipped and not-applicable rows cannot change a control's status, so they
-- are filtered here to keep the row count near hosts x assessed rules.
SELECT cs.host_id, crules.id AS rule_id, crules.rule_ref, crules.title, crules.severity, crules.section,
       cp.type AS profile_type, cr.status
FROM compliance_results cr
JOIN compliance_rules crules ON crules.id = cr.rule_id
JOIN compliance_scans cs ON cs.id = cr.scan_id
JOIN compliance_profiles cp ON cp.id = cs.profile_id
WHERE cr.scan_id = ANY(sqlc.arg('scan_ids')::text[])
  AND cr.status IN ('pass', 'passed', 'fail', 'failed', 'failure', 'warn', 'warning', 'warned', 'error', 'informational');

-- name: GetComplianceResultsForRuleFromScans :many
SELECT cr.status, cr.finding, cr.actual, cr.expected, cr.remediation,
       cs.host_id, cs.completed_at,
       h.hostname, h.friendly_name, h.ip
FROM compliance_results cr
JOIN compliance_scans cs ON cs.id = cr.scan_id
JOIN hosts h ON h.id = cs.host_id
WHERE cr.rule_id = $1 AND cs.id = ANY($2::text[]);

-- name: ListLatestOpenSCAPScansForHosts :many
-- The newest completed OpenSCAP scan of each host, for the AI's context.
SELECT DISTINCT ON (cs.host_id)
       cs.id, cs.host_id, cs.completed_at, cs.passed, cs.failed, cs.score,
       cp.name AS profile_name
FROM compliance_scans cs
JOIN compliance_profiles cp ON cp.id = cs.profile_id
WHERE cs.host_id = ANY(sqlc.arg(host_ids)::TEXT[])
  AND cs.status = 'completed' AND cp.type = 'openscap'
ORDER BY cs.host_id, cs.completed_at DESC;

-- name: ListFailedRulesForScans :many
-- Up to per_scan failed critical, high and medium rules of each
-- scan, worst first.
SELECT scan_id, rule_ref, title, severity
FROM (
    SELECT cr.scan_id, crules.rule_ref, crules.title, crules.severity,
           ROW_NUMBER() OVER (
               PARTITION BY cr.scan_id
               ORDER BY CASE crules.severity WHEN 'critical' THEN 1 WHEN 'high' THEN 2 ELSE 3 END,
                        crules.rule_ref
           ) AS rn
    FROM compliance_results cr
    JOIN compliance_rules crules ON crules.id = cr.rule_id
    WHERE cr.scan_id = ANY(sqlc.arg(scan_ids)::TEXT[])
      AND cr.status IN ('fail', 'failed', 'failure')
      AND crules.severity IN ('critical', 'high', 'medium')
) ranked
WHERE rn <= sqlc.arg(per_scan)::INT
ORDER BY scan_id, rn;

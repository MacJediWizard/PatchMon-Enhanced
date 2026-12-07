-- Host health checks (Part 2 of the security watchdog work). The host health
-- monitor job raises seven alert types from the tables below and from data
-- PatchMon already keeps. Each type has a *_resolved counterpart.

-- Patch SLA: when each pending update was first seen on a host. Ages start
-- when this migration runs, since nothing older was recorded. The report
-- ingest keeps it in step with host_packages.needs_update.
CREATE TABLE IF NOT EXISTS host_package_pending_since (
    host_id TEXT NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
    package_id TEXT NOT NULL REFERENCES packages(id) ON DELETE CASCADE,
    is_security BOOLEAN NOT NULL DEFAULT false,
    first_seen_pending TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (host_id, package_id)
);
CREATE INDEX IF NOT EXISTS idx_host_package_pending_since_security
    ON host_package_pending_since (host_id, first_seen_pending) WHERE is_security;

INSERT INTO host_package_pending_since (host_id, package_id, is_security, first_seen_pending)
SELECT host_id, package_id, is_security_update, NOW()
FROM host_packages
WHERE needs_update
ON CONFLICT (host_id, package_id) DO NOTHING;

-- Reboot overdue: when a host started needing a reboot. needs_reboot is
-- written by several queries, so a trigger keeps the timestamp: set when the
-- flag turns on, cleared when it turns off, and restarted when the host
-- rebooted but still needs another reboot.
ALTER TABLE hosts ADD COLUMN IF NOT EXISTS needs_reboot_since TIMESTAMPTZ;

CREATE OR REPLACE FUNCTION hosts_track_needs_reboot_since() RETURNS trigger AS $$
BEGIN
    IF NOT COALESCE(NEW.needs_reboot, false) THEN
        NEW.needs_reboot_since := NULL;
    ELSIF NEW.needs_reboot_since IS NULL
        OR (NEW.boot_time IS NOT NULL AND NEW.boot_time > NEW.needs_reboot_since) THEN
        NEW.needs_reboot_since := NOW();
    END IF;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS trg_hosts_needs_reboot_since ON hosts;
CREATE TRIGGER trg_hosts_needs_reboot_since
    BEFORE INSERT OR UPDATE OF needs_reboot, boot_time, needs_reboot_since ON hosts
    FOR EACH ROW EXECUTE FUNCTION hosts_track_needs_reboot_since();

UPDATE hosts SET needs_reboot_since = NOW() WHERE needs_reboot AND needs_reboot_since IS NULL;

-- Disk fill forecast: disk use per mount, at most one row per hour. The
-- monitor fits a line through the last two weeks and deletes rows older
-- than 90 days.
CREATE TABLE IF NOT EXISTS host_disk_samples (
    host_id TEXT NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
    mountpoint TEXT NOT NULL,
    sampled_at TIMESTAMPTZ NOT NULL,
    total_bytes BIGINT NOT NULL,
    used_bytes BIGINT NOT NULL,
    PRIMARY KEY (host_id, mountpoint, sampled_at)
);
CREATE INDEX IF NOT EXISTS idx_host_disk_samples_sampled_at ON host_disk_samples (sampled_at);

-- Container restarting: the restart count at the start of the current
-- 30-minute window, and how many restarts the window before it saw, so an
-- alert does not clear just because a new window began. Existing containers
-- start a fresh window now, so restarts from before this migration never count.
ALTER TABLE docker_containers ADD COLUMN IF NOT EXISTS restart_baseline INTEGER NOT NULL DEFAULT 0;
ALTER TABLE docker_containers ADD COLUMN IF NOT EXISTS restart_window_start TIMESTAMP(3);
ALTER TABLE docker_containers ADD COLUMN IF NOT EXISTS restart_prev_window_restarts INTEGER NOT NULL DEFAULT 0;
UPDATE docker_containers SET restart_baseline = restart_count, restart_window_start = last_checked, restart_prev_window_restarts = 0;

-- Compliance regression: scores over time. compliance_scans keeps only the
-- latest scan per host and profile, so each finished scan with a score is
-- also added here; the newest 50 per host and profile are kept.
CREATE TABLE IF NOT EXISTS compliance_score_history (
    id TEXT PRIMARY KEY DEFAULT gen_random_uuid()::TEXT,
    host_id TEXT NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
    profile_id TEXT NOT NULL REFERENCES compliance_profiles(id) ON DELETE CASCADE,
    scan_id TEXT,
    score DOUBLE PRECISION NOT NULL,
    passed INTEGER NOT NULL DEFAULT 0,
    failed INTEGER NOT NULL DEFAULT 0,
    total_rules INTEGER NOT NULL DEFAULT 0,
    completed_at TIMESTAMP(3) NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_compliance_score_history_host_profile
    ON compliance_score_history (host_id, profile_id, completed_at DESC);

INSERT INTO compliance_score_history (host_id, profile_id, scan_id, score, passed, failed, total_rules, completed_at)
SELECT host_id, profile_id, id, score, passed, failed, total_rules, completed_at
FROM compliance_scans
WHERE status = 'completed' AND score IS NOT NULL AND completed_at IS NOT NULL;

-- Group drift: the current version (sha256) of each config file the security
-- watchdog reads, so hosts in one group can be compared.
CREATE TABLE IF NOT EXISTS host_security_configs (
    host_id TEXT NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
    path TEXT NOT NULL,
    sha256 TEXT NOT NULL,
    updated_at TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (host_id, path)
);

-- Alert types. All are off until an admin turns them on (Settings > Alerts
-- has an "Enable recommended" button). metadata.threshold is the limit each
-- check uses:
--   host_patch_sla_breached   days a security update may wait
--   host_reboot_overdue       days a host may wait for a needed reboot
--   host_disk_filling         days left before a disk is full
--   host_inventory_stale      days without a package list
--   container_restart_loop    restarts within 30 minutes
--   compliance_score_dropped  points a score may fall between two scans
--   host_group_drift          packages or config files that differ from
--                             most hosts in the same group
INSERT INTO alert_config (id, alert_type, is_enabled, default_severity, auto_assign_enabled, notification_enabled, category, check_interval_minutes, metadata, updated_at)
VALUES
    (gen_random_uuid()::TEXT, 'host_patch_sla_breached', false, 'warning', false, true, 'patching', 60, '{"threshold": 14}', NOW()),
    (gen_random_uuid()::TEXT, 'host_reboot_overdue', false, 'warning', false, true, 'patching', 60, '{"threshold": 7}', NOW()),
    (gen_random_uuid()::TEXT, 'host_disk_filling', false, 'warning', false, true, 'host', 60, '{"threshold": 14}', NOW()),
    (gen_random_uuid()::TEXT, 'host_inventory_stale', false, 'warning', false, true, 'host', 60, '{"threshold": 3}', NOW()),
    (gen_random_uuid()::TEXT, 'container_restart_loop', false, 'warning', false, true, 'docker', 5, '{"threshold": 3}', NOW()),
    (gen_random_uuid()::TEXT, 'compliance_score_dropped', false, 'warning', false, true, 'compliance', 15, '{"threshold": 5}', NOW()),
    (gen_random_uuid()::TEXT, 'host_group_drift', false, 'informational', false, true, 'host', 60, '{"threshold": 5}', NOW()),
    (gen_random_uuid()::TEXT, 'host_patch_sla_breached_resolved', true, 'informational', false, true, 'patching', NULL, NULL, NOW()),
    (gen_random_uuid()::TEXT, 'host_reboot_overdue_resolved', true, 'informational', false, true, 'patching', NULL, NULL, NOW()),
    (gen_random_uuid()::TEXT, 'host_disk_filling_resolved', true, 'informational', false, true, 'host', NULL, NULL, NOW()),
    (gen_random_uuid()::TEXT, 'host_inventory_stale_resolved', true, 'informational', false, true, 'host', NULL, NULL, NOW()),
    (gen_random_uuid()::TEXT, 'container_restart_loop_resolved', true, 'informational', false, true, 'docker', NULL, NULL, NOW()),
    (gen_random_uuid()::TEXT, 'compliance_score_dropped_resolved', true, 'informational', false, true, 'compliance', NULL, NULL, NOW()),
    (gen_random_uuid()::TEXT, 'host_group_drift_resolved', true, 'informational', false, true, 'host', NULL, NULL, NOW())
ON CONFLICT (alert_type) DO NOTHING;

-- Route them to Internal Alerts so they show on the Alerts page, as the
-- watchdog types do. The *_resolved types stay out for the same reason.
INSERT INTO notification_routes (id, destination_id, event_types, min_severity, host_group_ids, host_ids, match_rules, enabled, created_at, updated_at)
SELECT 'internal-alerts-host-health', 'internal-alerts',
    '["host_patch_sla_breached", "host_reboot_overdue", "host_disk_filling", "host_inventory_stale", "container_restart_loop", "compliance_score_dropped", "host_group_drift"]'::jsonb,
    'informational', '[]'::jsonb, '[]'::jsonb, NULL, true, NOW(), NOW()
WHERE EXISTS (SELECT 1 FROM notification_destinations WHERE id = 'internal-alerts')
ON CONFLICT (id) DO NOTHING;

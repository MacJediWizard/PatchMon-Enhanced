DELETE FROM notification_routes WHERE id = 'internal-alerts-host-health';

DELETE FROM alert_config WHERE alert_type IN (
    'host_patch_sla_breached', 'host_reboot_overdue', 'host_disk_filling', 'host_inventory_stale',
    'container_restart_loop', 'compliance_score_dropped', 'host_group_drift',
    'host_patch_sla_breached_resolved', 'host_reboot_overdue_resolved', 'host_disk_filling_resolved',
    'host_inventory_stale_resolved', 'container_restart_loop_resolved', 'compliance_score_dropped_resolved',
    'host_group_drift_resolved'
);

DROP TABLE IF EXISTS host_security_configs;
DROP TABLE IF EXISTS compliance_score_history;

ALTER TABLE docker_containers DROP COLUMN IF EXISTS restart_prev_window_restarts;
ALTER TABLE docker_containers DROP COLUMN IF EXISTS restart_window_start;
ALTER TABLE docker_containers DROP COLUMN IF EXISTS restart_baseline;

DROP TABLE IF EXISTS host_disk_samples;

DROP TRIGGER IF EXISTS trg_hosts_needs_reboot_since ON hosts;
DROP FUNCTION IF EXISTS hosts_track_needs_reboot_since();
ALTER TABLE hosts DROP COLUMN IF EXISTS needs_reboot_since;

DROP TABLE IF EXISTS host_package_pending_since;

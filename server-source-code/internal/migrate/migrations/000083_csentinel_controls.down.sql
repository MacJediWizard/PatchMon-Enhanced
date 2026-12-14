DROP TABLE IF EXISTS security_peer_ip_key;
ALTER TABLE settings DROP CONSTRAINT IF EXISTS settings_security_peer_ip_storage_check;
ALTER TABLE settings DROP CONSTRAINT IF EXISTS settings_security_history_max_check;
ALTER TABLE settings DROP CONSTRAINT IF EXISTS settings_security_history_days_check;
ALTER TABLE settings DROP COLUMN IF EXISTS security_peer_ip_storage;
ALTER TABLE settings DROP COLUMN IF EXISTS security_history_max;
ALTER TABLE settings DROP COLUMN IF EXISTS security_history_days;
DROP TABLE IF EXISTS host_security_report_details;

DROP TABLE IF EXISTS host_security_hourly;
DROP TABLE IF EXISTS host_security_events;
DROP TABLE IF EXISTS host_security_baseline_keys;
DROP TABLE IF EXISTS host_security_baselines;
DROP TABLE IF EXISTS host_security_state;
DROP TABLE IF EXISTS host_security_reports;
DROP TABLE IF EXISTS host_security_salts;
ALTER TABLE hosts DROP COLUMN IF EXISTS security_collectors;
ALTER TABLE hosts DROP COLUMN IF EXISTS security_enabled;

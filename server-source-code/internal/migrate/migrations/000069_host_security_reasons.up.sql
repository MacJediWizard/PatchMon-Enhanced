-- Why each check was not ok in a report, for example
-- {"privesc": "auditd is not running"}. Shown next to the check on the
-- host's Security tab.
ALTER TABLE host_security_reports ADD COLUMN IF NOT EXISTS collector_reasons JSONB NOT NULL DEFAULT '{}';

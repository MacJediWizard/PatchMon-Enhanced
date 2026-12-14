-- The package that owns each watched config file and unit, as the agent
-- reports it. Empty until the host's next full report, or when no package
-- owns the file.
ALTER TABLE host_security_file_attrs ADD COLUMN IF NOT EXISTS pkg TEXT NOT NULL DEFAULT '';

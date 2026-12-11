package models

import "time"

// SecurityConfig is the server's security_config: which watchdog checks to run
// and the per-host salt used to hide usernames. The server sends null when
// monitoring is off for the host.
type SecurityConfig struct {
	Collectors []string `json:"collectors"`
	Salt       string   `json:"salt"` // base64
	SaltID     string   `json:"salt_id"`
	IntervalS  int      `json:"interval_s"`
	// ConfigDiffs lets the agent send redacted diffs of changed config and
	// unit files. Older servers never send it, so they never get content.
	ConfigDiffs bool `json:"config_diffs"`
	// ExtraPaths are admin-chosen files for the configs check to hash, as
	// absolute paths or one-level globs. The server validates them and the
	// agent checks them again. Older servers never send it.
	ExtraPaths []string `json:"extra_paths,omitempty"`
}

// SecurityReport is the body of POST /api/v1/hosts/security/report (schema 1).
type SecurityReport struct {
	Schema      int                                `json:"schema"`
	CollectedAt time.Time                          `json:"collected_at"`
	IntervalS   int                                `json:"interval_s"`
	SaltID      string                             `json:"salt_id"`
	Snapshot    bool                               `json:"snapshot"`
	System      *SecuritySystem                    `json:"system,omitempty"`
	Collectors  map[string]SecurityCollectorResult `json:"collectors"`
}

// SecuritySystem is a small host context block stored with each report.
type SecuritySystem struct {
	Kernel     string  `json:"kernel,omitempty"`
	UptimeS    int64   `json:"uptime_s,omitempty"`
	Load1      float64 `json:"load1,omitempty"`
	MemUsedPct float64 `json:"mem_used_pct,omitempty"`
}

// SecurityCollectorResult is one check's output. Data is left out when Hash
// matches the hash the server last accepted for that check.
type SecurityCollectorResult struct {
	Status string `json:"status"`
	Reason string `json:"reason,omitempty"`
	Hash   string `json:"hash,omitempty"`
	Data   any    `json:"data,omitempty"`
}

// SecurityReportResponse is the server's reply to a security report.
type SecurityReportResponse struct {
	Accepted         bool              `json:"accepted"`
	AcceptedHashes   map[string]string `json:"accepted_hashes"`
	SnapshotRequired bool              `json:"snapshot_required"`
	NextIntervalS    int               `json:"next_interval_s"`
	ExpectedSaltID   string            `json:"expected_salt_id"`
	RiskScore        int               `json:"risk_score"`
	Posture          string            `json:"posture"`
}

package store

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/PatchMon/PatchMon/server-source-code/internal/ai"
	"github.com/PatchMon/PatchMon/server-source-code/internal/db"
	"github.com/PatchMon/PatchMon/server-source-code/internal/security"
	"github.com/jackc/pgx/v5"
)

// Check interval limits, in seconds, for the global and per-host settings.
const (
	MinSecurityIntervalS = 60
	MaxSecurityIntervalS = 3600
)

// SecurityTuning is the admin's scoring and baseline tuning from the settings
// row. The JSON names are the /settings/security/tuning API.
type SecurityTuning struct {
	EWMAAlpha     float64 `json:"ewma_alpha"`
	AnomalySigmas float64 `json:"anomaly_sigmas"`
	BandElevated  int     `json:"band_elevated"`
	BandHigh      int     `json:"band_high"`
	BandCritical  int     `json:"band_critical"`
	RiskFire      int     `json:"risk_fire"`
	RiskClear     int     `json:"risk_clear"`
	// IntervalS is the global check interval; a host's own value wins.
	IntervalS int `json:"interval_s"`
	// HistoryDays and HistoryMax bound the report snapshots kept per host
	// for history and compare.
	HistoryDays int `json:"history_days"`
	HistoryMax  int `json:"history_max"`
	// PeerIPStorage is PeerIPStorageFull or PeerIPStorageRedacted.
	PeerIPStorage string `json:"peer_ip_storage"`
}

// History limits, matching the settings CHECKs in migration 000083.
const (
	DefaultSecurityHistoryDays = 7
	MaxSecurityHistoryDays     = 30
	DefaultSecurityHistoryMax  = 500
	MinSecurityHistoryMax      = 10
	MaxSecurityHistoryMax      = 2000
)

// DefaultSecurityTuning is the behaviour before tuning existed. It matches the
// settings column defaults in migrations 000082 and 000083.
func DefaultSecurityTuning() SecurityTuning {
	return SecurityTuning{
		EWMAAlpha: security.EWMAAlpha, AnomalySigmas: security.AnomalySigmas,
		BandElevated: 16, BandHigh: 40, BandCritical: 70,
		RiskFire: security.RiskHighFire, RiskClear: security.RiskHighClear,
		IntervalS:   DefaultSecurityIntervalS,
		HistoryDays: DefaultSecurityHistoryDays, HistoryMax: DefaultSecurityHistoryMax,
		PeerIPStorage: PeerIPStorageFull,
	}
}

// ValidateSecurityTuning checks the same ranges as the settings CHECKs, so a
// bad value is a 400 naming the field rather than a database error.
func ValidateSecurityTuning(t SecurityTuning) error {
	switch {
	case !(t.EWMAAlpha >= 0.005 && t.EWMAAlpha <= 0.5): // also catches NaN
		return invalidf("ewma_alpha must be between 0.005 and 0.5")
	case !(t.AnomalySigmas >= 2 && t.AnomalySigmas <= 6):
		return invalidf("anomaly_sigmas must be between 2 and 6")
	case t.BandElevated < 1 || t.BandElevated > 100:
		return invalidf("band_elevated must be between 1 and 100")
	case t.BandHigh <= t.BandElevated:
		return invalidf("band_high must be above band_elevated")
	case t.BandCritical <= t.BandHigh:
		return invalidf("band_critical must be above band_high")
	case t.BandCritical > 100:
		return invalidf("band_critical must be 100 or less")
	case t.RiskFire < 1 || t.RiskFire > 100:
		return invalidf("risk_fire must be between 1 and 100")
	case t.RiskClear < 1:
		return invalidf("risk_clear must be at least 1")
	case t.RiskClear >= t.RiskFire:
		return invalidf("risk_clear must be below risk_fire")
	case t.HistoryDays < 1 || t.HistoryDays > MaxSecurityHistoryDays:
		return invalidf("history_days must be between 1 and %d", MaxSecurityHistoryDays)
	case t.HistoryMax < MinSecurityHistoryMax || t.HistoryMax > MaxSecurityHistoryMax:
		return invalidf("history_max must be between %d and %d", MinSecurityHistoryMax, MaxSecurityHistoryMax)
	case t.PeerIPStorage != PeerIPStorageFull && t.PeerIPStorage != PeerIPStorageRedacted:
		return invalidf("peer_ip_storage must be %q or %q", PeerIPStorageFull, PeerIPStorageRedacted)
	}
	return ValidateSecurityInterval("interval_s", t.IntervalS)
}

// SecurityInterval turns an effective_interval_s value into a duration. Zero
// (a row built by hand, not read from the database) means the default.
func SecurityInterval(seconds int32) time.Duration {
	if seconds <= 0 {
		seconds = DefaultSecurityIntervalS
	}
	return time.Duration(seconds) * time.Second
}

// ValidateSecurityInterval checks a check interval in seconds.
func ValidateSecurityInterval(field string, s int) error {
	if s < MinSecurityIntervalS || s > MaxSecurityIntervalS {
		return invalidf("%s must be between %d and %d seconds", field, MinSecurityIntervalS, MaxSecurityIntervalS)
	}
	return nil
}

// Scoring is the part of the tuning the security package scores with.
func (t SecurityTuning) Scoring() security.Tuning {
	return security.Tuning{
		Alpha: t.EWMAAlpha, Sigmas: t.AnomalySigmas,
		Bands:    security.Bands{Elevated: t.BandElevated, High: t.BandHigh, Critical: t.BandCritical},
		RiskFire: t.RiskFire, RiskClear: t.RiskClear,
	}
}

// LoadSecurityScoring reads the scoring tuning with q, for readers outside
// the store such as the alert monitor.
func LoadSecurityScoring(ctx context.Context, q *db.Queries) (security.Tuning, error) {
	t, err := loadSecurityTuning(ctx, q)
	if err != nil {
		return security.Tuning{}, err
	}
	return t.Scoring(), nil
}

// loadSecurityTuning reads the tuning with q, so ingest can read it inside its
// transaction. No settings row means the defaults.
func loadSecurityTuning(ctx context.Context, q *db.Queries) (SecurityTuning, error) {
	row, err := q.GetSecurityTuning(ctx)
	if errors.Is(err, pgx.ErrNoRows) {
		return DefaultSecurityTuning(), nil
	}
	if err != nil {
		return SecurityTuning{}, err
	}
	return SecurityTuning{
		EWMAAlpha: row.SecurityEwmaAlpha, AnomalySigmas: row.SecurityAnomalySigmas,
		BandElevated: int(row.SecurityBandElevated), BandHigh: int(row.SecurityBandHigh), BandCritical: int(row.SecurityBandCritical),
		RiskFire: int(row.SecurityRiskFire), RiskClear: int(row.SecurityRiskClear),
		IntervalS:   int(row.SecurityIntervalS),
		HistoryDays: int(row.SecurityHistoryDays), HistoryMax: int(row.SecurityHistoryMax),
		PeerIPStorage: row.SecurityPeerIpStorage,
	}, nil
}

// Tuning returns the scoring and baseline tuning (the defaults when there is
// no settings row).
func (s *SecurityStore) Tuning(ctx context.Context) (SecurityTuning, error) {
	return loadSecurityTuning(ctx, s.db.DB(ctx).Queries)
}

// SetTuning validates and saves the tuning. Scoring changes apply to later
// reports only. Switching peer storage to redacted also rewrites the stored
// peers that hold a full address, in the same transaction; snapshots and
// alert evidence from before keep theirs until they age out. It returns
// ErrNoSettingsRow when there is no settings row.
func (s *SecurityStore) SetTuning(ctx context.Context, t SecurityTuning) error {
	if err := ValidateSecurityTuning(t); err != nil {
		return err
	}
	d := s.db.DB(ctx)
	tx, err := d.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(context.WithoutCancel(ctx)) }()
	q := d.Queries.WithTx(tx)
	n, err := q.UpdateSecurityTuning(ctx, db.UpdateSecurityTuningParams{
		EwmaAlpha: t.EWMAAlpha, AnomalySigmas: t.AnomalySigmas,
		BandElevated: int32(t.BandElevated), BandHigh: int32(t.BandHigh), BandCritical: int32(t.BandCritical),
		RiskFire: int32(t.RiskFire), RiskClear: int32(t.RiskClear), IntervalS: int32(t.IntervalS),
		HistoryDays: int32(t.HistoryDays), HistoryMax: int32(t.HistoryMax), PeerIpStorage: t.PeerIPStorage,
	})
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrNoSettingsRow
	}
	if t.PeerIPStorage == PeerIPStorageRedacted {
		// Idempotent: only rows still holding a full address are read.
		if _, err := redactStoredPeers(ctx, q, time.Now().UTC()); err != nil {
			return err
		}
	}
	return tx.Commit(ctx)
}

// SetHostInterval sets a host's own check interval in seconds; nil clears it
// so the host uses the global one. It returns ErrSecurityNotFound for an
// unknown host.
func (s *SecurityStore) SetHostInterval(ctx context.Context, hostID string, intervalS *int) error {
	var v *int32
	if intervalS != nil {
		if err := ValidateSecurityInterval("interval_s", *intervalS); err != nil {
			return err
		}
		n := int32(*intervalS)
		v = &n
	}
	n, err := s.db.DB(ctx).Queries.SetHostSecurityInterval(ctx, db.SetHostSecurityIntervalParams{IntervalS: v, ID: hostID})
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrSecurityNotFound
	}
	return nil
}

// SecurityAnomalyMark is one metric's surge or audit anomaly alert state:
// whether its event is open, and how many reports in a row it has been
// normal while open.
type SecurityAnomalyMark struct {
	Open  bool `json:"open"`
	Below int  `json:"below"`
}

// SecurityAnomalyState is host_security_state.anomaly_state, keyed by
// metric or event key (for example "process_surge" or
// "audit_anomaly:file_access_total").
type SecurityAnomalyState map[string]SecurityAnomalyMark

// ParseSecurityAnomalyState reads host_security_state.anomaly_state. A
// missing or broken value is an empty state.
func ParseSecurityAnomalyState(raw []byte) SecurityAnomalyState {
	out := SecurityAnomalyState{}
	if len(raw) > 0 && json.Unmarshal(raw, &out) != nil {
		return SecurityAnomalyState{}
	}
	return out
}

// SaveSecurityAnomalyState writes anomaly_state with q (pass the ingest
// transaction's queries). The state row must exist already: ingest upserts
// it first.
func SaveSecurityAnomalyState(ctx context.Context, q *db.Queries, hostID string, st SecurityAnomalyState) error {
	if st == nil {
		st = SecurityAnomalyState{}
	}
	b, err := json.Marshal(st)
	if err != nil {
		return err
	}
	return q.SetHostSecurityAnomalyState(ctx, db.SetHostSecurityAnomalyStateParams{State: b, HostID: hostID})
}

// AICommandPolicy returns the admin's command policy, or the default
// (normal, no allow list) when there is no settings row. A stored allow
// list that no longer passes the checks is dropped rather than half used.
func (s *SettingsStore) AICommandPolicy(ctx context.Context) (ai.PolicyConfig, error) {
	row, err := s.db.DB(ctx).Queries.GetAICommandPolicy(ctx)
	if errors.Is(err, pgx.ErrNoRows) {
		return ai.DefaultPolicyConfig(), nil
	}
	if err != nil {
		return ai.PolicyConfig{}, err
	}
	cfg := ai.PolicyConfig{Level: row.AiPolicyLevel}
	if len(row.AiCommandAllowlist) > 0 {
		_ = json.Unmarshal(row.AiCommandAllowlist, &cfg.Allowlist)
	}
	clean, err := ai.ValidatePolicyConfig(cfg)
	if err != nil {
		clean, err = ai.ValidatePolicyConfig(ai.PolicyConfig{Level: cfg.Level})
		if err != nil {
			return ai.DefaultPolicyConfig(), nil
		}
	}
	return clean, nil
}

// SetAICommandPolicy validates and saves the command policy and returns what
// was stored. A bad value is an *ai.PolicyConfigError; no settings row is
// ErrNoSettingsRow.
func (s *SettingsStore) SetAICommandPolicy(ctx context.Context, cfg ai.PolicyConfig) (ai.PolicyConfig, error) {
	clean, err := ai.ValidatePolicyConfig(cfg)
	if err != nil {
		return ai.PolicyConfig{}, err
	}
	b, err := json.Marshal(clean.Allowlist)
	if err != nil {
		return ai.PolicyConfig{}, err
	}
	n, err := s.db.DB(ctx).Queries.UpdateAICommandPolicy(ctx, db.UpdateAICommandPolicyParams{Level: clean.Level, Allowlist: b})
	if err != nil {
		return ai.PolicyConfig{}, err
	}
	if n == 0 {
		return ai.PolicyConfig{}, ErrNoSettingsRow
	}
	return clean, nil
}

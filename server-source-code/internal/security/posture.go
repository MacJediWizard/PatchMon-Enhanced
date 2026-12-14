package security

import "time"

// Posture values shown to operators.
const (
	PostureHealthy     = "HEALTHY"
	PostureLow         = "LOW"
	PostureElevated    = "ELEVATED"
	PostureHigh        = "HIGH"
	PostureCritical    = "CRITICAL"
	PostureLearning    = "LEARNING"
	PostureCalibrating = "CALIBRATING"
	PostureStale       = "STALE"
	PostureUnsupported = "UNSUPPORTED"

	// RiskHighFire and RiskHighClear give the risk_high alert hysteresis:
	// fire at ELEVATED or worse, clear only after RiskHighClearReports
	// consecutive reports below RiskHighClear.
	RiskHighFire         = 16
	RiskHighClear        = 12
	RiskHighClearReports = 2

	// StaleIntervals is how many missed report intervals make a host STALE.
	StaleIntervals = 3
)

// Band maps a risk score to its posture band with the default tuning.
func Band(risk int) string { return DefaultTuning().Band(risk) }

// PostureInput is what decides the posture shown for a host.
type PostureInput struct {
	Risk        int
	SampleCount int
	Supported   bool // at least one enabled collector can run on this host
	LastReport  time.Time
	Interval    time.Duration
	Now         time.Time
}

// Posture returns the displayed posture with the default tuning (see
// Tuning.Posture).
func Posture(in PostureInput) string { return DefaultTuning().Posture(in) }

// IsStale reports whether a host has missed StaleIntervals report intervals.
// A host that has never reported is stale.
func IsStale(last time.Time, interval time.Duration, now time.Time) bool {
	if last.IsZero() {
		return true
	}
	if interval <= 0 {
		interval = 5 * time.Minute
	}
	return now.Sub(last) > StaleIntervals*interval
}

// NextRiskHigh advances the risk_high alert state by one report with the
// default tuning. belowCount counts consecutive reports under RiskHighClear
// while the alert is active.
func NextRiskHigh(active bool, belowCount, risk int) (bool, int) {
	return DefaultTuning().NextRiskHigh(active, belowCount, risk)
}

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

// Band maps a risk score to its posture band.
func Band(risk int) string {
	switch {
	case risk <= 0:
		return PostureHealthy
	case risk < 16:
		return PostureLow
	case risk < 40:
		return PostureElevated
	case risk < 70:
		return PostureHigh
	default:
		return PostureCritical
	}
}

// PostureInput is what decides the posture shown for a host.
type PostureInput struct {
	Risk        int
	SampleCount int
	Supported   bool // at least one enabled collector can run on this host
	LastReport  time.Time
	Interval    time.Duration
	Now         time.Time
}

// Posture returns the displayed posture. Overrides win over the score band in
// this order: unsupported, stale, then learning/calibrating (the score is
// still shown beside those, it just is not trusted yet).
func Posture(in PostureInput) string {
	if !in.Supported {
		return PostureUnsupported
	}
	if IsStale(in.LastReport, in.Interval, in.Now) {
		return PostureStale
	}
	switch PhaseFor(in.SampleCount) {
	case PhaseLearning:
		return PostureLearning
	case PhaseCalibrating:
		return PostureCalibrating
	}
	return Band(in.Risk)
}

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

// NextRiskHigh advances the risk_high alert state by one report and returns
// the new state. belowCount counts consecutive reports under RiskHighClear
// while the alert is active.
func NextRiskHigh(active bool, belowCount, risk int) (bool, int) {
	if !active {
		if risk >= RiskHighFire {
			return true, 0
		}
		return false, 0
	}
	if risk >= RiskHighClear {
		return true, 0
	}
	belowCount++
	if belowCount >= RiskHighClearReports {
		return false, 0
	}
	return true, belowCount
}

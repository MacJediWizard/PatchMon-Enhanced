// Package security scores host security reports the way c-sentinel does:
// learned per-host baselines plus an explainable, deterministic risk score.
// It is pure (no I/O) so ingest, the monitor job and tests share one model.
package security

import "math"

// Baseline phases, by number of reports seen.
const (
	PhaseLearning    = "learning"    // fewer than LearningSamples
	PhaseCalibrating = "calibrating" // LearningSamples..WelfordSamples
	PhaseLearned     = "learned"     // more than WelfordSamples

	LearningSamples = 10
	WelfordSamples  = 50

	// EWMAAlpha gives a half-life of about 35 samples (~2.9h at 5 minutes).
	EWMAAlpha = 0.02
	// AnomalySigmas is how far above the mean a value must be to count.
	AnomalySigmas = 3.0
)

// PhaseFor returns the baseline phase for a host that has sent n reports.
func PhaseFor(n int) string {
	switch {
	case n < LearningSamples:
		return PhaseLearning
	case n <= WelfordSamples:
		return PhaseCalibrating
	default:
		return PhaseLearned
	}
}

// AutoLearnKeys reports whether new set members (listeners, configs, IPs...)
// are absorbed into the baseline automatically. After calibration only an
// operator Accept or Pin adds a key.
func AutoLearnKeys(n int) bool { return n <= WelfordSamples }

// Stats is the running statistic for one numeric metric. It matches the
// host_security_baselines row.
type Stats struct {
	N        int
	Mean     float64
	M2       float64
	EWMAMean float64
	EWMAVar  float64
}

// Update folds x into the statistic with the default tuning (see
// Tuning.Update).
func (s Stats) Update(x float64) Stats { return DefaultTuning().Update(s, x) }

func (s Stats) welfordVar() float64 {
	if s.N < 2 {
		return 0
	}
	return s.M2 / float64(s.N-1)
}

// Mu is the current baseline mean.
func (s Stats) Mu() float64 {
	if s.N > WelfordSamples {
		return s.EWMAMean
	}
	return s.Mean
}

// Sigma is the current baseline standard deviation.
func (s Stats) Sigma() float64 {
	v := s.welfordVar()
	if s.N > WelfordSamples {
		v = s.EWMAVar
	}
	if v <= 0 {
		return 0
	}
	return math.Sqrt(v)
}

// EffectiveSigma floors sigma so a perfectly flat history (sigma 0) does not
// turn one extra event into an anomaly: max(sigma, 1, 0.25*mu).
func (s Stats) EffectiveSigma() float64 {
	return max(s.Sigma(), 1, 0.25*s.Mu())
}

// Threshold is the value above which x is anomalous, with the default
// tuning.
func (s Stats) Threshold() float64 { return DefaultTuning().Threshold(s) }

// Excess returns how many whole units x is above the anomaly threshold, or 0,
// with the default tuning. It is always 0 until the baseline is learned.
func (s Stats) Excess(x float64) int { return DefaultTuning().Excess(s, x) }

// SuExcess returns how many su runs are above the usual for the host, or 0
// while su_count is still learning. Unlike Excess it has no sigma floor: a
// host that never runs su counts its first one, while a host whose jobs run
// su every interval counts only runs beyond one learned deviation.
func (s Stats) SuExcess(x int) int {
	if x <= 0 || PhaseFor(s.N) != PhaseLearned {
		return 0
	}
	return max(x-int(math.Ceil(s.Mu()+s.Sigma())), 0)
}

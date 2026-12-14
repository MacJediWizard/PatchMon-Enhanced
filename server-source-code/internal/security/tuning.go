package security

import "math"

// Bands are the lowest risk scores of the ELEVATED, HIGH and CRITICAL
// posture bands.
type Bands struct {
	Elevated, High, Critical int
}

// Tuning is the admin's scoring and baseline tuning. The zero value means
// DefaultTuning, so callers that never set it score exactly as before.
type Tuning struct {
	Alpha     float64 // EWMA weight of a new sample once a baseline is learned
	Sigmas    float64 // how many deviations above the mean count as unusual
	Bands     Bands
	RiskFire  int // risk_high alert fires at this score or above
	RiskClear int // and clears after RiskHighClearReports reports below this
}

// DefaultTuning is the tuning before it could be changed.
func DefaultTuning() Tuning {
	return Tuning{
		Alpha: EWMAAlpha, Sigmas: AnomalySigmas,
		Bands:    Bands{Elevated: 16, High: 40, Critical: 70},
		RiskFire: RiskHighFire, RiskClear: RiskHighClear,
	}
}

// resolved returns t, or DefaultTuning for the zero value.
func (t Tuning) resolved() Tuning {
	if t == (Tuning{}) {
		return DefaultTuning()
	}
	return t
}

// Update folds x into s: Welford's exact mean and variance for the first
// WelfordSamples values, then an EWMA with weight Alpha seeded from them so
// the baseline keeps following slow change.
func (t Tuning) Update(s Stats, x float64) Stats {
	if math.IsNaN(x) || math.IsInf(x, 0) {
		return s
	}
	alpha := t.resolved().Alpha
	s.N++
	if s.N <= WelfordSamples {
		d := x - s.Mean
		s.Mean += d / float64(s.N)
		s.M2 += d * (x - s.Mean)
		if s.N == WelfordSamples {
			s.EWMAMean, s.EWMAVar = s.Mean, s.welfordVar()
		}
		return s
	}
	d := x - s.EWMAMean
	inc := alpha * d
	s.EWMAMean += inc
	s.EWMAVar = (1 - alpha) * (s.EWMAVar + d*inc)
	return s
}

// Threshold is the value above which x is unusual for s.
func (t Tuning) Threshold(s Stats) float64 {
	return s.Mu() + t.resolved().Sigmas*s.EffectiveSigma()
}

// Excess returns how many whole units x is above the threshold, or 0. It is
// always 0 until the baseline is learned.
func (t Tuning) Excess(s Stats, x float64) int {
	if PhaseFor(s.N) != PhaseLearned {
		return 0
	}
	th := t.Threshold(s)
	if x <= th {
		return 0
	}
	return int(math.Ceil(x - th))
}

// SuExcess is Stats.SuExcess. It has no tunable part (one deviation, no
// sigma floor) and is here so every baseline test reads from one place.
func (t Tuning) SuExcess(s Stats, x int) int { return s.SuExcess(x) }

// ShellSurge reports whether shells running is unusual against the learned
// shell count: above the threshold and at least shellSurgeMin.
func (t Tuning) ShellSurge(shells int, st Stats) bool {
	return shells >= shellSurgeMin && t.Excess(st, float64(shells)) > 0
}

// Band maps a risk score to its posture band.
func (t Tuning) Band(risk int) string {
	b := t.resolved().Bands
	switch {
	case risk <= 0:
		return PostureHealthy
	case risk < b.Elevated:
		return PostureLow
	case risk < b.High:
		return PostureElevated
	case risk < b.Critical:
		return PostureHigh
	default:
		return PostureCritical
	}
}

// NextRiskHigh advances the risk_high alert state by one report: it fires at
// RiskFire or above, and clears after RiskHighClearReports reports in a row
// below RiskClear.
func (t Tuning) NextRiskHigh(active bool, belowCount, risk int) (bool, int) {
	t = t.resolved()
	if !active {
		return risk >= t.RiskFire, 0
	}
	if risk >= t.RiskClear {
		return true, 0
	}
	belowCount++
	if belowCount >= RiskHighClearReports {
		return false, 0
	}
	return true, belowCount
}

// Posture returns the displayed posture. Overrides win over the score band in
// this order: unsupported, stale, then learning/calibrating (the score is
// still shown beside those, it just is not trusted yet).
func (t Tuning) Posture(in PostureInput) string {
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
	return t.Band(in.Risk)
}

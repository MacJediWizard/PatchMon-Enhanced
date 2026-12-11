package security

import (
	"fmt"
	"slices"
	"testing"
)

func TestScoreDetectionFactors(t *testing.T) {
	many := func(n int) []string {
		out := make([]string, n)
		for i := range out {
			out[i] = fmt.Sprintf("item-%02d", i)
		}
		return out
	}
	cases := []struct {
		name   string
		in     Input
		code   string
		points int
		label  string
	}{
		{"listener one", Input{MissingListeners: []string{"tcp/22 sshd"}}, CodeListenerMissing, 3, "1 expected port not listening"},
		{"listener dedup", Input{MissingListeners: []string{"tcp/22 sshd", "tcp/22 sshd", "tcp/80 nginx"}}, CodeListenerMissing, 6, "2 expected ports not listening"},
		{"listener cap", Input{MissingListeners: many(5)}, CodeListenerMissing, 9, "5 expected ports not listening"},
		{"mac one", Input{MacDenials: []string{"apparmor nginx open nginx"}}, CodeMacDenials, 1, "1 new security module denial"},
		{"mac cap", Input{MacDenials: many(14)}, CodeMacDenials, 10, "14 new security module denials"},
		{"perm one", Input{PermChanges: []string{"/etc/ssh/sshd_config"}}, CodePermChange, 3, "1 watched file changed permissions or owner"},
		{"perm cap", Input{PermChanges: many(7)}, CodePermChange, 15, "7 watched files changed permissions or owner"},
		{"su one", Input{SuUses: 1, SuStats: quietSu}, CodeSuUse, 2, "su used 1 time"},
		{"su cap", Input{SuUses: 9, SuStats: quietSu}, CodeSuUse, 10, "su used 9 times"},
		{"su above routine", Input{SuUses: 14, SuStats: routineSu}, CodeSuUse, 4, "su used 14 times (normal is about 12)"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, fs := Score(c.in)
			f, ok := factor(fs, c.code)
			if !ok || f.Points != c.points || f.Label != c.label {
				t.Fatalf("factor = %+v, want %d points %q", f, c.points, c.label)
			}
		})
	}
	if _, fs := Score(Input{MissingListeners: []string{"b", "a"}}); !slices.Equal(fs[0].Evidence, []string{"a", "b"}) {
		t.Fatalf("evidence not sorted: %+v", fs[0])
	}
	if _, fs := Score(Input{}); len(fs) != 0 {
		t.Fatalf("empty input scored: %+v", fs)
	}
	for _, in := range []Input{
		{SuUses: 5},                                     // su_count still learning
		{SuUses: 12, SuStats: routineSu},                // a job's usual su runs
		{SuUses: 3, SuStats: learnedSu(1, 2)},           // within one deviation
		{SuUses: 0, SuStats: quietSu},                   // no su
		{SuUses: 9, SuStats: Stats{N: LearningSamples}}, // calibrating
	} {
		if _, fs := Score(in); slices.ContainsFunc(fs, func(f Factor) bool { return f.Code == CodeSuUse }) {
			t.Errorf("%+v scored SU_USE: %+v", in, fs)
		}
	}
}

// learnedSu is a learned su_count baseline with the given mean and variance.
func learnedSu(mean, variance float64) Stats {
	return Stats{N: WelfordSamples + 1, EWMAMean: mean, EWMAVar: variance}
}

var (
	quietSu   = learnedSu(0, 0)
	routineSu = learnedSu(12, 0)
)

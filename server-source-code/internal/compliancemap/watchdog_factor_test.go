package compliancemap_test

import (
	"testing"

	"github.com/PatchMon/PatchMon/server-source-code/internal/compliancemap"
	"github.com/PatchMon/PatchMon/server-source-code/internal/security"
)

// TestWatchdogFactorsAreScoreCodes pins the mapped factors to the codes the
// risk score emits, so a renamed code cannot leave a control without evidence.
func TestWatchdogFactorsAreScoreCodes(t *testing.T) {
	known := map[string]bool{security.CodeCoverageGap: true, security.CodeVulnExposed: true}
	n := 0
	for _, s := range compliancemap.WatchdogSignals() {
		if s.Kind != compliancemap.SignalFactor {
			continue
		}
		n++
		if !known[s.Code] {
			t.Errorf("mapped factor %q is not a risk score code", s.Code)
		}
	}
	if n != len(known) {
		t.Errorf("%d mapped factors, want %d", n, len(known))
	}
}

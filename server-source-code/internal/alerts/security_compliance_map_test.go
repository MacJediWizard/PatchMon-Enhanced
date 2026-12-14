package alerts

import (
	"testing"

	"github.com/PatchMon/PatchMon/server-source-code/internal/compliancemap"
)

// TestWatchdogSignalsMatchEventTypes keeps the compliance mapping and the
// watchdog's event types in step: every mapped event is one the watchdog
// raises, and every event type the watchdog raises is mapped to controls.
func TestWatchdogSignalsMatchEventTypes(t *testing.T) {
	raised := map[string]bool{}
	for _, chk := range securityChecks {
		if chk.eventType != "" {
			raised[chk.eventType] = true
		}
	}
	mapped := map[string]bool{}
	for _, s := range compliancemap.WatchdogSignals() {
		if s.Kind != compliancemap.SignalEvent {
			continue
		}
		mapped[s.Code] = true
		if !raised[s.Code] {
			t.Errorf("mapped signal %q is not a watchdog event type", s.Code)
		}
	}
	for typ := range raised {
		if !mapped[typ] {
			t.Errorf("watchdog event type %q maps to no compliance control", typ)
		}
	}
}

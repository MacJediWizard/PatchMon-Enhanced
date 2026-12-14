package compliancemap

import "testing"

func TestWatchdogSignalRefsExist(t *testing.T) {
	c := loadCatalog()
	n171, _ := FrameworkByID(FrameworkNIST800171R2)
	reqs := map[string]bool{}
	for _, ctl := range n171.Controls {
		reqs[ctl.ID] = true
	}
	seen := map[string]bool{}
	for _, s := range WatchdogSignals() {
		key := s.Kind + "/" + s.Code
		if seen[key] {
			t.Errorf("%s listed twice", key)
		}
		seen[key] = true
		if s.Kind != SignalEvent && s.Kind != SignalFactor || s.Label == "" {
			t.Errorf("%s: bad kind or label", key)
		}
		if len(s.Refs[SourceNIST80053]) == 0 || len(s.Refs[SourceNIST800171]) == 0 {
			t.Errorf("%s must map to both 800-53 and 800-171", key)
		}
		for _, id := range s.Refs[SourceNIST80053] {
			if e, ok := c.nist53[id]; !ok || e.Withdrawn {
				t.Errorf("%s: %s is not a current 800-53 control", key, id)
			}
		}
		for _, id := range s.Refs[SourceNIST800171] {
			if !reqs[id] {
				t.Errorf("%s: %s is not an 800-171 requirement", key, id)
			}
		}
	}
}

func TestWatchdogSignalsFor(t *testing.T) {
	codes := func(fwID, ctlID string) []string {
		t.Helper()
		fw, _ := FrameworkByID(fwID)
		c, ok := FindControl(fw, ctlID)
		if !ok {
			t.Fatalf("%s has no %s", fwID, ctlID)
		}
		var out []string
		for _, s := range WatchdogSignalsFor(fw, c) {
			out = append(out, s.Code)
		}
		return out
	}
	if got := codes(FrameworkNIST80053R5, "AC-7"); len(got) != 1 || got[0] != "brute_force" {
		t.Errorf("AC-7: %v", got)
	}
	if got := codes(FrameworkFedRAMPLow, "AU-2"); len(got) != 1 || got[0] != "COVERAGE_GAP" {
		t.Errorf("FedRAMP Low AU-2: %v", got)
	}
	if got := codes(FrameworkCMMCL2, "AC.L2-3.1.8"); len(got) != 1 || got[0] != "brute_force" {
		t.Errorf("CMMC 3.1.8: %v", got)
	}
	if got := codes(FrameworkNIST80053R5, "AC-2(1)"); len(got) != 0 {
		t.Errorf("an enhancement must not inherit its parent's evidence: %v", got)
	}
	if got := codes(FrameworkNIST800171R2, "3.14.6"); len(got) < 5 {
		t.Errorf("3.14.6 is the main monitoring requirement: %v", got)
	}
	if got := WatchdogSignalsFor(Framework{}, Control{RefIDs: []string{"AC-7"}}); got != nil {
		t.Errorf("no basis, no evidence: %v", got)
	}
}

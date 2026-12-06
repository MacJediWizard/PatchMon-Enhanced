package security

import (
	"context"
	"slices"
	"testing"
)

// TestCheckStatusMatrix runs every check through this OS's real collector.
// A check listed in unsupportedChecks must say so with that reason; every
// other check must not claim to be unsupported (it may be ok, unavailable or
// an error on a test machine).
func TestCheckStatusMatrix(t *testing.T) {
	h := NewHost(t.TempDir())
	for _, check := range allChecks {
		r := h.Collect(context.Background(), check, Env{Salt: []byte("matrix-salt")})
		reason, unsupportedHere := unsupportedChecks[check]
		switch {
		case unsupportedHere && (r.Status != StatusUnsupported || r.Reason != reason):
			t.Errorf("%s: got %s %q, want unsupported %q", check, r.Status, r.Reason, reason)
		case !unsupportedHere && r.Status == StatusUnsupported:
			t.Errorf("%s: unsupported (%q) but not listed in unsupportedChecks", check, r.Reason)
		case r.Status != StatusOK && r.Reason == "":
			t.Errorf("%s: %s without a reason", check, r.Status)
		}
	}
	for check := range unsupportedChecks {
		if !slices.Contains(allChecks, check) {
			t.Errorf("unsupportedChecks names unknown check %q", check)
		}
	}
}

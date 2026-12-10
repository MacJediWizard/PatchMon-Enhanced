package store

import (
	"testing"
	"time"

	"github.com/PatchMon/PatchMon/server-source-code/internal/security"
)

func TestExposureKnownWindowsVariants(t *testing.T) {
	ls := []security.Listener{{Proto: "tcp", Port: 443, Addr: "0.0.0.0", Proc: "nginx", Pkg: "nginx"}}
	for _, os := range []string{"Windows", "windows", "Windows Server 2022 Datacenter"} {
		if known, note := exposureKnown(true, os, ls); known || note != ExposureWindows {
			t.Errorf("%q: known=%v note=%q", os, known, note)
		}
	}
	if known, _ := exposureKnown(true, "linux", ls); !known {
		t.Error("linux with owned listeners should be known")
	}
}

func TestPatchDigestCoversWhatTheModelSees(t *testing.T) {
	since := time.Date(2026, 12, 1, 8, 0, 0, 0, time.UTC)
	base := security.PatchItem{Package: "nginx", Tier: security.TierExposedSecurity, Security: true, Current: "1.0", Available: "1.1",
		Ports: []string{"tcp network:443 (nginx)"}, PendingSince: &since}
	d := patchDigest([]security.PatchItem{base})
	if d != patchDigest([]security.PatchItem{base}) {
		t.Fatal("digest not stable")
	}
	moved := base
	moved.Ports = []string{"tcp network:8443 (nginx)"}
	if d == patchDigest([]security.PatchItem{moved}) {
		t.Fatal("digest did not change with the ports")
	}
	via := base
	via.Via = "library"
	if d == patchDigest([]security.PatchItem{via}) {
		t.Fatal("digest did not change with via")
	}
	later := since.Add(time.Hour)
	sameDay := base
	sameDay.PendingSince = &later
	if d != patchDigest([]security.PatchItem{sameDay}) {
		t.Fatal("digest changed within the same pending day")
	}
}

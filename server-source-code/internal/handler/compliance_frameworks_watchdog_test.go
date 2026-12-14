package handler

import (
	"errors"
	"net/http"
	"testing"
	"time"

	"github.com/PatchMon/PatchMon/server-source-code/internal/compliancemap"
	"github.com/PatchMon/PatchMon/server-source-code/internal/store"
)

func watchdogFixture() *store.WatchdogEvidence {
	seen := time.Date(2026, 12, 10, 8, 0, 0, 0, time.UTC)
	older := seen.Add(-48 * time.Hour)
	return &store.WatchdogEvidence{
		WatchedHosts: 2, Since: time.Date(2026, 11, 14, 0, 0, 0, 0, time.UTC),
		Signals: map[string]store.WatchdogSignalEvidence{
			store.WatchdogKey(compliancemap.SignalEvent, "brute_force"): {
				Open: 1, Total: 3, LastSeen: &seen,
				Hosts: []store.WatchdogHostEvidence{
					{HostID: fwHostA, FriendlyName: "Alpha", Hostname: strp("a.example.com"), Open: 1, Total: 2, LastSeen: &seen},
					{HostID: fwHostB, FriendlyName: "Bravo", Total: 1, LastSeen: &older},
				},
			},
			store.WatchdogKey(compliancemap.SignalFactor, "COVERAGE_GAP"): {
				Total: 1, LastSeen: &seen,
				Hosts: []store.WatchdogHostEvidence{{HostID: fwHostB, FriendlyName: "Bravo", Total: 1, LastSeen: &seen}},
			},
		},
	}
}

func wdControl(t *testing.T, body map[string]any, id string) map[string]any {
	t.Helper()
	for _, c := range body["controls"].([]any) {
		if m := c.(map[string]any); m["id"] == id {
			return m
		}
	}
	t.Fatalf("no control %s", id)
	return nil
}

func TestFrameworkDetailWatchdogSummary(t *testing.T) {
	h, inputs := newFrameworksTest(compliancemap.IndexReady)
	inputs.watchdog = watchdogFixture()
	before := time.Now()
	code, body := doFrameworks(t, h, "/compliance/frameworks/nist_800_53_r5")
	if code != http.StatusOK {
		t.Fatalf("status %d: %v", code, body)
	}
	if d := before.Sub(inputs.wdSince); d < 29*24*time.Hour || d > 31*24*time.Hour {
		t.Errorf("the window must be 30 days, got %v", d)
	}
	wd := body["watchdog"].(map[string]any)
	if wd["window_days"] != float64(30) || wd["watched_hosts"] != float64(2) {
		t.Errorf("window %v", wd)
	}
	ac7 := wdControl(t, body, "AC-7")["watchdog"].(map[string]any)
	if ac7["signals"] != float64(1) || ac7["open"] != float64(1) || ac7["total"] != float64(3) {
		t.Errorf("AC-7 watchdog %v", ac7)
	}
	if si4 := wdControl(t, body, "SI-4")["watchdog"].(map[string]any); si4["total"] != float64(3) || si4["signals"].(float64) < 10 {
		t.Errorf("SI-4 sums every monitoring signal: %v", si4)
	}
	if _, ok := wdControl(t, body, "AC-1")["watchdog"]; ok {
		t.Error("a control the watchdog maps nothing to has no watchdog block")
	}
	// Watchdog evidence never changes the OpenSCAP verdict.
	if wdControl(t, body, "AC-7")["status"] != string(compliancemap.StatusNoAutomatedCheck) {
		t.Errorf("AC-7 status %v", wdControl(t, body, "AC-7")["status"])
	}
}

func TestFrameworkControlWatchdogDetail(t *testing.T) {
	h, inputs := newFrameworksTest(compliancemap.IndexReady)
	inputs.watchdog = watchdogFixture()
	code, body := doFrameworks(t, h, "/compliance/frameworks/fedramp_low/controls/AU-2?host_id="+fwHostB)
	if code != http.StatusOK {
		t.Fatalf("status %d: %v", code, body)
	}
	if inputs.wdHost == nil || *inputs.wdHost != fwHostB {
		t.Errorf("the host scope must reach the store: %v", inputs.wdHost)
	}
	wd := body["watchdog"].(map[string]any)
	sigs := wd["signals"].([]any)
	if len(sigs) != 1 {
		t.Fatalf("AU-2 signals %v", sigs)
	}
	s := sigs[0].(map[string]any)
	if s["code"] != "COVERAGE_GAP" || s["kind"] != "factor" || s["total"] != float64(1) || len(s["hosts"].([]any)) != 1 {
		t.Errorf("signal %v", s)
	}
	if refs := s["refs"].([]any); len(refs) != 1 || refs[0] != "AU-2" {
		t.Errorf("refs %v", refs)
	}

	_, body = doFrameworks(t, h, "/compliance/frameworks/cmmc_l2/controls/AC.L2-3.1.8")
	s = body["watchdog"].(map[string]any)["signals"].([]any)[0].(map[string]any)
	hosts := s["hosts"].([]any)
	if s["code"] != "brute_force" || len(hosts) != 2 || hosts[0].(map[string]any)["friendly_name"] != "Alpha" {
		t.Errorf("brute force evidence %v", s)
	}
	if body["control"].(map[string]any)["watchdog"].(map[string]any)["open"] != float64(1) {
		t.Errorf("control summary %v", body["control"])
	}

	// A mapped control with no findings still lists what is watched.
	inputs.watchdog = nil
	_, body = doFrameworks(t, h, "/compliance/frameworks/nist_800_53_r5/controls/AC-7")
	s = body["watchdog"].(map[string]any)["signals"].([]any)[0].(map[string]any)
	if s["total"] != float64(0) || len(s["hosts"].([]any)) != 0 || s["last_seen"] != nil {
		t.Errorf("quiet signal %v", s)
	}

	_, body = doFrameworks(t, h, "/compliance/frameworks/nist_800_53_r5/controls/AC-1")
	if body["watchdog"] != nil {
		t.Errorf("unmapped control: %v", body["watchdog"])
	}
}

func TestFrameworkWatchdogSkippedForDocker(t *testing.T) {
	h, inputs := newFrameworksTest(compliancemap.IndexReady)
	code, body := doFrameworks(t, h, "/compliance/frameworks/cis_docker")
	if code != http.StatusOK || body["watchdog"] != nil {
		t.Fatalf("status %d watchdog %v", code, body["watchdog"])
	}
	for _, c := range inputs.calls {
		if c == "watchdog" {
			t.Error("cis_docker must not load watchdog evidence")
		}
	}
}

func TestFrameworkWatchdogError(t *testing.T) {
	h, inputs := newFrameworksTest(compliancemap.IndexReady)
	inputs.wdErr = errors.New("db down")
	for _, p := range []string{"/compliance/frameworks/cmmc_l1", "/compliance/frameworks/cmmc_l1/controls/AC.L1-3.1.1"} {
		if code, _ := doFrameworks(t, h, p); code != http.StatusInternalServerError {
			t.Errorf("%s: status %d", p, code)
		}
	}
	if code, _ := doFrameworks(t, h, "/compliance/frameworks"); code != http.StatusOK {
		t.Errorf("the list does not load watchdog evidence: %d", code)
	}
}

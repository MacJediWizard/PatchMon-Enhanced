package notifications

import (
	"strconv"
	"sync"
	"testing"
)

func TestCancelPairsBuiltIn(t *testing.T) {
	for resolved, target := range map[string]string{
		"host_recovered":                 "host_down",
		"container_started":              "container_stopped",
		"host_security_updates_resolved": "host_security_updates_exceeded",
		"host_pending_updates_resolved":  "host_pending_updates_exceeded",
	} {
		if got, ok := cancelTarget(resolved); !ok || got != target {
			t.Fatalf("cancelTarget(%q) = %q, %v; want %q", resolved, got, ok, target)
		}
	}
	if _, ok := cancelTarget("host_down"); ok {
		t.Fatal("host_down must not cancel anything")
	}
}

func TestRegisterCancelPair(t *testing.T) {
	const resolved, target = "test_check_resolved", "test_check"
	t.Cleanup(func() {
		cancelPairsMu.Lock()
		delete(cancelPairs, resolved)
		cancelPairsMu.Unlock()
	})
	if _, ok := cancelTarget(resolved); ok {
		t.Fatal("pair registered before RegisterCancelPair")
	}
	RegisterCancelPair(resolved, target)
	if got, ok := cancelTarget(resolved); !ok || got != target {
		t.Fatalf("cancelTarget = %q, %v; want %q", got, ok, target)
	}
}

func TestRegisterCancelPairConcurrent(t *testing.T) {
	var wg sync.WaitGroup
	t.Cleanup(func() {
		cancelPairsMu.Lock()
		for i := range 50 {
			delete(cancelPairs, "race_resolved_"+strconv.Itoa(i))
		}
		cancelPairsMu.Unlock()
	})
	for i := range 50 {
		wg.Add(2)
		go func() { defer wg.Done(); RegisterCancelPair("race_resolved_"+strconv.Itoa(i), "race") }()
		go func() { defer wg.Done(); _, _ = cancelTarget("host_recovered") }()
	}
	wg.Wait()
}

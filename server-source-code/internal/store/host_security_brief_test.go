package store

import (
	"testing"
	"time"

	"github.com/PatchMon/PatchMon/server-source-code/internal/security"
)

func TestClampBriefHours(t *testing.T) {
	for in, want := range map[int]int{-5: 24, 0: 24, 1: 1, 30: 30, 168: 168, 500: 168} {
		if got := ClampBriefHours(in); got != want {
			t.Errorf("ClampBriefHours(%d) = %d, want %d", in, got, want)
		}
	}
}

func TestNeedsALook(t *testing.T) {
	for p, want := range map[string]bool{
		security.PostureHealthy: false, security.PostureLow: false, security.PostureLearning: false,
		security.PostureCalibrating: false, security.PostureUnsupported: false, PostureWaiting: false,
		security.PostureElevated: true, security.PostureHigh: true, security.PostureCritical: true, security.PostureStale: true,
	} {
		if got := needsALook(p); got != want {
			t.Errorf("needsALook(%s) = %v", p, got)
		}
	}
}

func TestSecurityBrief(t *testing.T) {
	ctx, d, s, quiet := newIngestHost(t)
	_, _, _, noisy := newIngestHost(t)
	ingestOne(t, ctx, d, s, quiet)
	ingestOne(t, ctx, d, s, noisy)
	learned(t, d, noisy)
	ingestOne(t, ctx, d, s, noisy, tmpRun, with(CollectorListeners, []map[string]any{
		{"proto": "tcp", "addr": "0.0.0.0", "port": 4444, "proc": "nc"},
	}, "h-lst-b"))
	both := map[string]struct{}{quiet: {}, noisy: {}}
	now := time.Now().UTC()

	b, err := s.Brief(ctx, 0, both, now)
	if err != nil {
		t.Fatal(err)
	}
	if b.Hours != BriefDefaultHours || !b.Since.Equal(now.Add(-24*time.Hour)) {
		t.Fatalf("period: %d hours since %v", b.Hours, b.Since)
	}
	if b.Summary.TotalHosts != 2 || b.Summary.EnabledHosts != 2 || b.Input.WatchedHosts != 2 {
		t.Fatalf("hosts: %+v", b.Input)
	}
	if len(b.Summary.Events) < 2 || len(b.Input.Events) != len(b.Summary.Events) || b.Input.OpenEvents < 2 {
		t.Fatalf("events: %d shown, %d for AI, %d open", len(b.Summary.Events), len(b.Input.Events), b.Input.OpenEvents)
	}
	for _, e := range b.Input.Events {
		if e.HostID != noisy || e.Count < 1 || e.Resolved {
			t.Fatalf("event: %+v", e)
		}
		if e.Type == "tmp_exec" && e.Evidence == nil {
			t.Fatalf("evidence not parsed: %+v", e)
		}
	}
	found := 0
	for _, n := range b.Names {
		if n.ID == quiet || n.ID == noisy {
			found++
		}
	}
	if found != 2 {
		t.Fatalf("names for aliasing miss these hosts: %d", found)
	}

	// Only the quiet host: none of the noisy host's events.
	q, err := s.Brief(ctx, 24, map[string]struct{}{quiet: {}}, now)
	if err != nil {
		t.Fatal(err)
	}
	if q.Input.WatchedHosts != 1 || len(q.Summary.Events) != 0 || q.Input.OpenEvents != 0 {
		t.Fatalf("quiet scope: %+v, %d events", q.Input, len(q.Summary.Events))
	}

	// Events last seen before the period are left out, but still counted open.
	if _, err := d.Exec(ctx, `UPDATE host_security_events SET last_seen = now() - interval '3 hours' WHERE host_id = $1`, noisy); err != nil {
		t.Fatal(err)
	}
	h1, err := s.Brief(ctx, 1, both, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	if len(h1.Summary.Events) != 0 || h1.Input.OpenEvents < 2 {
		t.Fatalf("one hour: %d events, %d open", len(h1.Summary.Events), h1.Input.OpenEvents)
	}

	// No hosts in scope.
	none, err := s.Brief(ctx, 24, map[string]struct{}{}, now)
	if err != nil {
		t.Fatal(err)
	}
	if none.Input.WatchedHosts != 0 || len(none.Summary.Events) != 0 || none.Summary.TotalHosts != 0 {
		t.Fatalf("empty scope: %+v", none.Input)
	}
}

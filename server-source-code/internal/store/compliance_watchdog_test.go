package store

import (
	"context"
	"testing"
	"time"

	"github.com/PatchMon/PatchMon/server-source-code/internal/compliancemap"
	"github.com/PatchMon/PatchMon/server-source-code/internal/pgtest"
)

func TestLoadWatchdogEvidence(t *testing.T) {
	d := pgtest.OpenEmpty(t)
	ctx := context.Background()
	run := func(sql string, args ...any) {
		t.Helper()
		if _, err := d.Exec(ctx, sql, args...); err != nil {
			t.Fatalf("%s: %v", sql, err)
		}
	}
	s := NewComplianceStore(d)

	// Nothing watched: the empty answer, no event queries needed.
	ev, err := s.LoadWatchdogEvidence(ctx, nil, time.Now().Add(-30*24*time.Hour))
	if err != nil || ev.WatchedHosts != 0 || len(ev.Signals) != 0 {
		t.Fatalf("empty: %+v %v", ev, err)
	}

	for _, h := range []struct {
		id string
		on bool
	}{{"w1", true}, {"w2", true}, {"off", false}} {
		run(`INSERT INTO hosts (id, friendly_name, hostname, os_type, os_version, updated_at, api_id, api_key, security_enabled)
			VALUES ($1, $1 || '-name', $1 || '.example.com', 'linux', '1', now(), $1, 'key-' || $1, $2)`, h.id, h.on)
	}
	now := time.Now().UTC().Truncate(time.Millisecond)
	ev1 := func(id, host, typ string, lastSeen time.Time, resolved bool) {
		t.Helper()
		var res any
		if resolved {
			res = lastSeen
		}
		run(`INSERT INTO host_security_events (id, host_id, type, severity, condition_key, evidence, first_seen, last_seen, resolved_at)
			VALUES ($1, $2, $3, 'high', $1, '{}', $4, $4, $5)`, id, host, typ, lastSeen, res)
	}
	ev1("bf-open", "w1", "brute_force", now.Add(-time.Hour), false)
	ev1("bf-recent", "w1", "brute_force", now.Add(-48*time.Hour), true)
	ev1("bf-old-open", "w2", "brute_force", now.Add(-90*24*time.Hour), false) // open always counts
	ev1("bf-old", "w2", "brute_force", now.Add(-60*24*time.Hour), true)       // resolved before the window
	ev1("bf-off", "off", "brute_force", now, false)                           // watchdog off
	ev1("unmapped", "w1", "not_a_signal", now, false)
	ev1("drift", "w2", "config_drift", now.Add(-2*time.Hour), true)

	run(`INSERT INTO host_security_state (host_id, last_report_at, last_factors) VALUES
		('w1', $1, '[{"code":"COVERAGE_GAP","points":10},{"code":"VULN_EXPOSED","points":10}]'),
		('w2', $1, '[{"code":"COVERAGE_GAP","points":5},{"code":"PRIVESC","points":5}]'),
		('off', $1, '[{"code":"COVERAGE_GAP","points":5}]')`, now)

	since := now.Add(-30 * 24 * time.Hour)
	ev, err = s.LoadWatchdogEvidence(ctx, nil, since)
	if err != nil {
		t.Fatal(err)
	}
	if ev.WatchedHosts != 2 || !ev.Since.Equal(since) {
		t.Errorf("watched %d since %v", ev.WatchedHosts, ev.Since)
	}
	bf := ev.Signals[WatchdogKey(compliancemap.SignalEvent, "brute_force")]
	if bf.Open != 2 || bf.Total != 3 || len(bf.Hosts) != 2 {
		t.Fatalf("brute force %+v", bf)
	}
	if bf.LastSeen == nil || !bf.LastSeen.Equal(now.Add(-time.Hour)) {
		t.Errorf("last seen %v", bf.LastSeen)
	}
	if h := bf.Hosts[0]; h.HostID != "w1" || h.Open != 1 || h.Total != 2 || h.FriendlyName != "w1-name" ||
		h.Hostname == nil || *h.Hostname != "w1.example.com" {
		t.Errorf("newest host first: %+v", h)
	}
	if h := bf.Hosts[1]; h.HostID != "w2" || h.Open != 1 || h.Total != 1 {
		t.Errorf("w2 %+v", h)
	}
	if d := ev.Signals[WatchdogKey(compliancemap.SignalEvent, "config_drift")]; d.Open != 0 || d.Total != 1 {
		t.Errorf("resolved recent drift %+v", d)
	}
	if _, ok := ev.Signals[WatchdogKey(compliancemap.SignalEvent, "not_a_signal")]; ok {
		t.Error("unmapped types are not loaded")
	}
	gap := ev.Signals[WatchdogKey(compliancemap.SignalFactor, "COVERAGE_GAP")]
	if gap.Open != 0 || gap.Total != 2 || len(gap.Hosts) != 2 {
		t.Errorf("coverage gap %+v", gap)
	}
	if v := ev.Signals[WatchdogKey(compliancemap.SignalFactor, "VULN_EXPOSED")]; v.Total != 1 || v.Hosts[0].HostID != "w1" {
		t.Errorf("vuln exposed %+v", v)
	}
	if _, ok := ev.Signals[WatchdogKey(compliancemap.SignalFactor, "PRIVESC")]; ok {
		t.Error("unmapped factors are not loaded")
	}

	// Host scope.
	w2 := "w2"
	ev, err = s.LoadWatchdogEvidence(ctx, &w2, since)
	if err != nil {
		t.Fatal(err)
	}
	bf = ev.Signals[WatchdogKey(compliancemap.SignalEvent, "brute_force")]
	if ev.WatchedHosts != 1 || bf.Total != 1 || len(bf.Hosts) != 1 || bf.Hosts[0].HostID != "w2" {
		t.Errorf("scoped %+v %+v", ev, bf)
	}
	if _, ok := ev.Signals[WatchdogKey(compliancemap.SignalFactor, "VULN_EXPOSED")]; ok {
		t.Error("w1's factor leaked into w2's scope")
	}

	off := "off"
	if ev, err = s.LoadWatchdogEvidence(ctx, &off, since); err != nil || ev.WatchedHosts != 0 || len(ev.Signals) != 0 {
		t.Errorf("watchdog-off host: %+v %v", ev, err)
	}
}

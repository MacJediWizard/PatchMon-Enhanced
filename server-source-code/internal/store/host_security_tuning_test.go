package store

import (
	"errors"
	"math"
	"strings"
	"testing"
	"time"

	"github.com/PatchMon/PatchMon/server-source-code/internal/ai"
)

func TestDefaultSecurityTuningMatchesConstants(t *testing.T) {
	want := SecurityTuning{EWMAAlpha: 0.02, AnomalySigmas: 3, BandElevated: 16, BandHigh: 40, BandCritical: 70,
		RiskFire: 16, RiskClear: 12, IntervalS: 300, HistoryDays: 7, HistoryMax: 500, PeerIPStorage: PeerIPStorageFull}
	if got := DefaultSecurityTuning(); got != want {
		t.Fatalf("defaults %+v", got)
	}
	if err := ValidateSecurityTuning(want); err != nil {
		t.Fatalf("defaults refused: %v", err)
	}
}

func TestValidateSecurityTuning(t *testing.T) {
	cases := []struct {
		field string
		edit  func(*SecurityTuning)
	}{
		{"ewma_alpha", func(t *SecurityTuning) { t.EWMAAlpha = 0.001 }},
		{"ewma_alpha", func(t *SecurityTuning) { t.EWMAAlpha = math.NaN() }},
		{"anomaly_sigmas", func(t *SecurityTuning) { t.AnomalySigmas = 7 }},
		{"band_elevated", func(t *SecurityTuning) { t.BandElevated = 0 }},
		{"band_high", func(t *SecurityTuning) { t.BandHigh = 16 }},
		{"band_critical", func(t *SecurityTuning) { t.BandCritical = 40 }},
		{"band_critical", func(t *SecurityTuning) { t.BandCritical = 101 }},
		{"risk_fire", func(t *SecurityTuning) { t.RiskFire = 101 }},
		{"risk_clear", func(t *SecurityTuning) { t.RiskClear = 0 }},
		{"risk_clear", func(t *SecurityTuning) { t.RiskClear = 16 }},
		{"interval_s", func(t *SecurityTuning) { t.IntervalS = 59 }},
		{"interval_s", func(t *SecurityTuning) { t.IntervalS = 3601 }},
		{"history_days", func(t *SecurityTuning) { t.HistoryDays = 0 }},
		{"history_days", func(t *SecurityTuning) { t.HistoryDays = 31 }},
		{"history_max", func(t *SecurityTuning) { t.HistoryMax = 9 }},
		{"history_max", func(t *SecurityTuning) { t.HistoryMax = 2001 }},
		{"peer_ip_storage", func(t *SecurityTuning) { t.PeerIPStorage = "hashed" }},
	}
	for _, c := range cases {
		tu := DefaultSecurityTuning()
		c.edit(&tu)
		err := ValidateSecurityTuning(tu)
		var invalid *SecurityValidationError
		if !errors.As(err, &invalid) || !strings.HasPrefix(invalid.Msg, c.field+" ") {
			t.Errorf("%+v: got %v, want a message naming %s", tu, err, c.field)
		}
	}
}

func TestSecurityTuningAndIntervals(t *testing.T) {
	ctx, d, s, host := newIngestHost(t)
	old, err := s.Tuning(ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.SetTuning(ctx, old) })
	next := SecurityTuning{EWMAAlpha: 0.05, AnomalySigmas: 4, BandElevated: 20, BandHigh: 45, BandCritical: 80, RiskFire: 20, RiskClear: 10, IntervalS: 600,
		HistoryDays: 14, HistoryMax: 50, PeerIPStorage: PeerIPStorageFull}
	if err := s.SetTuning(ctx, next); errors.Is(err, ErrNoSettingsRow) {
		t.Skip("no settings row in this database")
	} else if err != nil {
		t.Fatal(err)
	}
	if got, err := s.Tuning(ctx); err != nil || got != next {
		t.Fatalf("read back %+v %v", got, err)
	}
	if err := s.SetTuning(ctx, SecurityTuning{}); err == nil {
		t.Fatal("zero tuning saved")
	}

	// The global interval reaches the agent config, the report response and
	// the overview until the host sets its own.
	check := func(want int, own *int) {
		t.Helper()
		cfg, err := s.AgentConfig(ctx, host)
		if err != nil || cfg.IntervalS != want {
			t.Fatalf("agent config interval %+v %v, want %d", cfg, err, want)
		}
		set, err := s.GetSettings(ctx, host)
		if err != nil || set.EffectiveIntervalS != want || (own == nil) != (set.IntervalS == nil) || (own != nil && *set.IntervalS != *own) {
			t.Fatalf("settings %+v %v, want %d own %v", set, err, want, own)
		}
		res, err := s.Ingest(ctx, host, report(saltID(t, ctx, d, host)))
		if err != nil || res.NextIntervalS != want {
			t.Fatalf("next_interval_s %+v %v, want %d", res, err, want)
		}
	}
	check(600, nil)
	own := 120
	if err := s.SetHostInterval(ctx, host, &own); err != nil {
		t.Fatal(err)
	}
	check(120, &own)
	if err := s.SetHostInterval(ctx, host, nil); err != nil {
		t.Fatal(err)
	}
	check(600, nil)
	bad := 30
	if err := s.SetHostInterval(ctx, host, &bad); err == nil {
		t.Fatal("30s interval saved")
	}
	if err := s.SetHostInterval(ctx, "no-such-host", &own); !errors.Is(err, ErrSecurityNotFound) {
		t.Fatalf("unknown host: %v", err)
	}

	// Staleness follows the effective interval: 20 minutes on is stale on 5
	// minutes, not on 10.
	later := time.Now().Add(20 * time.Minute)
	ov, err := s.Overview(ctx, host, later)
	if err != nil || ov.State == nil || ov.State.Stale {
		t.Fatalf("10 minute interval, 20 minutes on: %+v %v", ov, err)
	}
	five := 300
	if err := s.SetHostInterval(ctx, host, &five); err != nil {
		t.Fatal(err)
	}
	if ov, err := s.Overview(ctx, host, later); err != nil || ov.State == nil || !ov.State.Stale {
		t.Fatalf("5 minute interval, 20 minutes on: not stale %v", err)
	}
}

func TestSecurityAnomalyState(t *testing.T) {
	ctx, d, s, host := newIngestHost(t)
	if _, err := s.Ingest(ctx, host, report(saltID(t, ctx, d, host))); err != nil {
		t.Fatal(err)
	}
	st, err := d.Queries.GetHostSecurityState(ctx, host)
	if err != nil {
		t.Fatal(err)
	}
	if got := ParseSecurityAnomalyState(st.AnomalyState); len(got) != 0 {
		t.Fatalf("new host state %v", got)
	}
	want := SecurityAnomalyState{"process_surge": {Open: true, Below: 1}}
	if err := SaveSecurityAnomalyState(ctx, d.Queries, host, want); err != nil {
		t.Fatal(err)
	}
	st, _ = d.Queries.GetHostSecurityState(ctx, host)
	if got := ParseSecurityAnomalyState(st.AnomalyState); got["process_surge"] != want["process_surge"] || len(got) != 1 {
		t.Fatalf("read back %v", got)
	}
	if got := ParseSecurityAnomalyState([]byte("not json")); got == nil || len(got) != 0 {
		t.Fatalf("broken state %v", got)
	}
}

func TestAICommandPolicyStore(t *testing.T) {
	ctx, d, _, _ := newIngestHost(t)
	s := NewSettingsStore(d)
	old, err := s.AICommandPolicy(ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = s.SetAICommandPolicy(ctx, old) })
	saved, err := s.SetAICommandPolicy(ctx, ai.PolicyConfig{Level: "strict", Allowlist: []ai.AllowEntry{{Pattern: "  systemctl restart nginx "}, {Pattern: "journalctl -u", Match: "prefix"}}})
	if errors.Is(err, ErrNoSettingsRow) {
		t.Skip("no settings row in this database")
	} else if err != nil {
		t.Fatal(err)
	}
	if saved.Level != "strict" || len(saved.Allowlist) != 2 || saved.Allowlist[0] != (ai.AllowEntry{Pattern: "systemctl restart nginx", Match: "exact"}) {
		t.Fatalf("saved %+v", saved)
	}
	got, err := s.AICommandPolicy(ctx)
	if err != nil || got.Level != "strict" || len(got.Allowlist) != 2 || got.Allowlist[1] != (ai.AllowEntry{Pattern: "journalctl -u", Match: "prefix"}) {
		t.Fatalf("read back %+v %v", got, err)
	}
	var invalid *ai.PolicyConfigError
	if _, err := s.SetAICommandPolicy(ctx, ai.PolicyConfig{Level: "loose"}); !errors.As(err, &invalid) {
		t.Fatalf("bad level: %v", err)
	}
	if _, err := s.SetAICommandPolicy(ctx, ai.PolicyConfig{Level: "normal"}); err != nil {
		t.Fatal(err)
	}
	if got, _ := s.AICommandPolicy(ctx); got.Allowlist == nil || len(got.Allowlist) != 0 {
		t.Fatalf("empty list read back as %#v", got.Allowlist)
	}
}

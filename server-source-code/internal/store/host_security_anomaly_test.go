package store

import (
	"context"
	"errors"
	"testing"

	"github.com/PatchMon/PatchMon/server-source-code/internal/database"
	"github.com/PatchMon/PatchMon/server-source-code/internal/db"
	"github.com/PatchMon/PatchMon/server-source-code/internal/security"
)

// seedLearned stores a learned baseline that has always seen v.
func seedLearned(t *testing.T, ctx context.Context, d *database.DB, host, metric string, v float64) {
	t.Helper()
	st := security.Stats{}
	for range security.WelfordSamples + 10 {
		st = st.Update(v)
	}
	if err := d.Queries.UpsertHostSecurityBaseline(ctx, db.UpsertHostSecurityBaselineParams{
		HostID: host, Metric: metric, N: int32(st.N), Mean: st.Mean, M2: st.M2, EwmaMean: st.EWMAMean, EwmaVar: st.EWMAVar,
	}); err != nil {
		t.Fatal(err)
	}
}

// allOfType counts every event of one type, open or resolved.
func allOfType(t *testing.T, ctx context.Context, d *database.DB, host, typ string) int {
	t.Helper()
	evs, err := d.Queries.ListHostSecurityEvents(ctx, db.ListHostSecurityEventsParams{HostID: host, Limit: 500})
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, e := range evs {
		if e.Type == typ {
			n++
		}
	}
	return n
}

func procs(total int) reportOpt {
	return with(CollectorProcesses, map[string]any{"total": total, "zombies": 0, "high_fd": []any{}}, "")
}

func connTotal(total int) reportOpt {
	return with(CollectorConnections, map[string]any{"total": total, "truncated": true, "peers": []any{}}, "")
}

func macTotal(total int) reportOpt {
	return with(CollectorMacDenials, map[string]any{"lsm": "apparmor", "mode": "enforcing", "total": total, "denials": []any{}, "truncated": true}, "")
}

// Each anomaly opens once while it holds, does not duplicate, and closes
// after two normal reports in a row.
func TestSecurityIngestAnomalyEventsOpenAndResolve(t *testing.T) {
	cases := []struct {
		name, eventType, metric, key string
		normal                       float64
		quiet, loud                  reportOpt
		code                         string
	}{
		{"processes", "process_surge", "process_total", security.AnomalyProcessSurge, 120, procs(120), procs(400), security.CodeProcessSurge},
		{"connections", "connection_surge", "connection_count", security.AnomalyConnectionSurge, 10, connTotal(10), connTotal(200), security.CodeConnectionSurge},
		{"mac denials", "audit_anomaly", "mac_denials_total", security.AnomalyAuditPrefix + security.AuditMacDenials, 0, macTotal(0), macTotal(25), security.CodeAuditAnomaly},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			ctx, d, s, host := newIngestHost(t)
			salt := saltID(t, ctx, d, host)
			mustIngest(t, ctx, s, host, report(salt, c.quiet))
			learned(t, d, host)
			seedLearned(t, ctx, d, host, c.metric, c.normal)
			key := anomalyConditionKey(host, c.key)

			mustIngest(t, ctx, s, host, report(salt, c.quiet))
			if evs := openOfType(t, ctx, d, host, c.eventType); len(evs) != 0 {
				t.Fatalf("a normal report opened %+v", evs)
			}
			mustIngest(t, ctx, s, host, report(salt, c.loud))
			evs := openOfType(t, ctx, d, host, c.eventType)
			if len(evs) != 1 || evs[0].ConditionKey != key || evs[0].Severity != "warning" {
				t.Fatalf("open events %+v", evs)
			}
			if ev := evidenceOf(t, evs[0]); ev["count"] == nil || ev["baseline"] == nil {
				t.Fatalf("evidence %v", ev)
			} else if c.eventType == "audit_anomaly" && ev["metric"] != security.AuditMacDenials {
				t.Fatalf("audit evidence %v", ev)
			}
			if !hasCode(t, ctx, d, host, c.code) {
				t.Fatalf("factors %v", factorCodes(t, ctx, d, host))
			}
			mustIngest(t, ctx, s, host, report(salt, c.loud))
			if n := allOfType(t, ctx, d, host, c.eventType); n != 1 {
				t.Fatalf("a held anomaly made %d events", n)
			}
			mustIngest(t, ctx, s, host, report(salt, c.quiet))
			if evs := openOfType(t, ctx, d, host, c.eventType); len(evs) != 1 {
				t.Fatal("one normal report must not close the event")
			}
			mustIngest(t, ctx, s, host, report(salt, c.quiet))
			if evs := openOfType(t, ctx, d, host, c.eventType); len(evs) != 0 {
				t.Fatalf("two normal reports left %+v open", evs)
			}
			st, err := d.Queries.GetHostSecurityState(ctx, host)
			if err != nil {
				t.Fatal(err)
			}
			if m := ParseSecurityAnomalyState(st.AnomalyState); len(m) != 0 {
				t.Fatalf("anomaly state not cleared: %v", m)
			}
		})
	}
}

// Turning a collector off closes its anomaly at once.
func TestSecurityIngestAnomalyClosesWhenCollectorOff(t *testing.T) {
	ctx, d, s, host := newIngestHost(t)
	salt := saltID(t, ctx, d, host)
	mustIngest(t, ctx, s, host, report(salt))
	learned(t, d, host)
	seedLearned(t, ctx, d, host, "process_total", 120)
	mustIngest(t, ctx, s, host, report(salt, procs(400)))
	if len(openOfType(t, ctx, d, host, "process_surge")) != 1 {
		t.Fatal("surge did not open")
	}
	all := map[string]bool{}
	for _, c := range SecurityCollectors {
		all[c] = c != CollectorProcesses
	}
	if err := s.UpdateSettings(ctx, host, SecuritySettings{Enabled: true, Collectors: all}); err != nil {
		t.Fatal(err)
	}
	rep := report(salt)
	delete(rep.Collectors, CollectorProcesses)
	mustIngest(t, ctx, s, host, rep)
	if evs := openOfType(t, ctx, d, host, "process_surge"); len(evs) != 0 {
		t.Fatalf("surge still open with the collector off: %+v", evs)
	}
}

// A host on the default tuning loads exactly the built-in constants, and a
// stricter tuning reaches ingest.
func TestSecurityIngestUsesTuning(t *testing.T) {
	ctx, d, s, host := newIngestHost(t)
	got, err := LoadSecurityScoring(ctx, d.Queries)
	if err != nil {
		t.Fatal(err)
	}
	old, err := s.Tuning(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if old == DefaultSecurityTuning() && got != security.DefaultTuning() {
		t.Fatalf("default settings scored with %+v", got)
	}
	t.Cleanup(func() { _ = s.SetTuning(ctx, old) })
	wide := DefaultSecurityTuning()
	wide.AnomalySigmas = 6
	if err := s.SetTuning(ctx, wide); errors.Is(err, ErrNoSettingsRow) {
		t.Skip("no settings row in this database")
	} else if err != nil {
		t.Fatal(err)
	}
	salt := saltID(t, ctx, d, host)
	mustIngest(t, ctx, s, host, report(salt))
	learned(t, d, host)
	seedLearned(t, ctx, d, host, "process_total", 120)
	// 250 is past 3 sigmas of 120 (210) but inside 6 (300).
	mustIngest(t, ctx, s, host, report(salt, procs(250)))
	if evs := openOfType(t, ctx, d, host, "process_surge"); len(evs) != 0 || hasCode(t, ctx, d, host, security.CodeProcessSurge) {
		t.Fatalf("a 6-sigma tuning still flagged 250 processes: %+v", evs)
	}
}

func TestResetHostSecurityBaseline(t *testing.T) {
	for _, keep := range []bool{true, false} {
		ctx, d, s, host := newIngestHost(t)
		salt := saltID(t, ctx, d, host)
		mustIngest(t, ctx, s, host, report(salt))
		learned(t, d, host)
		seedLearned(t, ctx, d, host, "process_total", 120)
		seedLearned(t, ctx, d, host, sshRelearnMetric, 1)
		mustIngest(t, ctx, s, host, report(salt, procs(400)))
		if _, err := d.Exec(ctx, `INSERT INTO host_security_baseline_keys (host_id, kind, key, source) VALUES
			($1, 'listener', 'tcp:4444', 'accepted'), ($1, 'listener', 'tcp:8080', 'pinned')`, host); err != nil {
			t.Fatal(err)
		}
		if err := s.ResetHostSecurityBaseline(ctx, host, keep); err != nil {
			t.Fatal(err)
		}
		var baselines, learnedKeys, kept int
		if err := d.RawQueryRow(ctx, `SELECT
			(SELECT count(*) FROM host_security_baselines WHERE host_id = $1 AND metric <> $2),
			(SELECT count(*) FROM host_security_baseline_keys WHERE host_id = $1 AND source = 'learned'),
			(SELECT count(*) FROM host_security_baseline_keys WHERE host_id = $1 AND source <> 'learned')`,
			host, sshRelearnMetric).Scan(&baselines, &learnedKeys, &kept); err != nil {
			t.Fatal(err)
		}
		wantKept := 0
		if keep {
			wantKept = 2
		}
		if baselines != 0 || learnedKeys != 0 || kept != wantKept {
			t.Fatalf("keep=%v: baselines %d learned %d kept %d", keep, baselines, learnedKeys, kept)
		}
		var relearn int
		if err := d.RawQueryRow(ctx, `SELECT count(*) FROM host_security_baselines WHERE host_id = $1 AND metric = $2`, host, sshRelearnMetric).Scan(&relearn); err != nil || relearn != 1 {
			t.Fatalf("the SSH relearn marker must survive a reset: %d %v", relearn, err)
		}
		st, err := d.Queries.GetHostSecurityState(ctx, host)
		if err != nil {
			t.Fatal(err)
		}
		if st.SampleCount != 0 || st.Phase != security.PhaseLearning || string(st.AcceptedHashes) != "{}" {
			t.Fatalf("state after reset: samples %d phase %s hashes %s", st.SampleCount, st.Phase, st.AcceptedHashes)
		}
		marks := ParseSecurityAnomalyState(st.AnomalyState)
		if m, ok := marks[security.AnomalyProcessSurge]; len(marks) != 1 || !ok || !m.Open || m.Below != 0 {
			t.Fatalf("open anomaly marks must survive so the event can close: %v", marks)
		}
		// Open events are left alone, then close as the host relearns.
		if evs := openOfType(t, ctx, d, host, "process_surge"); len(evs) != 1 {
			t.Fatalf("reset touched open events: %+v", evs)
		}
		mustIngest(t, ctx, s, host, report(salt))
		mustIngest(t, ctx, s, host, report(salt))
		if evs := openOfType(t, ctx, d, host, "process_surge"); len(evs) != 0 {
			t.Fatalf("surge still open after relearning: %+v", evs)
		}
	}
	ctx, _, s, _ := newIngestHost(t)
	if err := s.ResetHostSecurityBaseline(ctx, "missing-host", true); !errors.Is(err, ErrSecurityNotFound) {
		t.Fatalf("unknown host: %v", err)
	}
}

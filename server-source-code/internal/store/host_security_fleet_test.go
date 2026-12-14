package store

import (
	"context"
	"testing"
	"time"

	"github.com/PatchMon/PatchMon/server-source-code/internal/database"
	"github.com/PatchMon/PatchMon/server-source-code/internal/security"
)

func TestFleetPosture(t *testing.T) {
	now := time.Now().UTC()
	fresh, old := now.Add(-time.Minute), now.Add(-24*time.Hour)
	cases := []struct {
		name     string
		posture  *string
		last     time.Time
		interval int32
		want     string
	}{
		{"never reported", nil, time.Time{}, 300, PostureWaiting},
		{"unsupported stays unsupported even when old", strp(security.PostureUnsupported), old, 300, security.PostureUnsupported},
		{"healthy but old is stale", strp(security.PostureHealthy), old, 300, security.PostureStale},
		{"fresh keeps its posture", strp(security.PostureHigh), fresh, 300, security.PostureHigh},
		// Stale is three missed intervals of the host's own interval.
		{"20 minutes late on a 5 minute interval is stale", strp(security.PostureHigh), now.Add(-20 * time.Minute), 300, security.PostureStale},
		{"20 minutes late on a 10 minute interval is not", strp(security.PostureHigh), now.Add(-20 * time.Minute), 600, security.PostureHigh},
		{"40 minutes late on a 10 minute interval is stale", strp(security.PostureHigh), now.Add(-40 * time.Minute), 600, security.PostureStale},
	}
	for _, c := range cases {
		if got := FleetPosture(c.posture, c.last, c.interval, now); got != c.want {
			t.Errorf("%s: got %s, want %s", c.name, got, c.want)
		}
	}
}

func TestFleetCoverage(t *testing.T) {
	cases := []struct {
		posture                  string
		enabled, repOK, repTotal int
		wantOK, wantTotal        int
	}{
		{security.PostureHealthy, 4, 3, 4, 3, 4},
		{security.PostureHealthy, 2, 5, 7, 2, 2}, // never more working than turned on
		{security.PostureStale, 4, 4, 4, 0, 4},   // old report counts for nothing
		{PostureWaiting, 4, 0, 0, 0, 4},
		{security.PostureHealthy, 0, 3, 5, 3, 5}, // no settings: fall back to the report
	}
	for _, c := range cases {
		ok, total := fleetCoverage(c.posture, c.enabled, c.repOK, c.repTotal)
		if ok != c.wantOK || total != c.wantTotal {
			t.Errorf("%+v: got %d/%d", c, ok, total)
		}
	}
}

func fleetHost(t *testing.T, sum *FleetSecuritySummary, id string) *FleetSecurityHost {
	t.Helper()
	for i := range sum.Hosts {
		if sum.Hosts[i].HostID == id {
			return &sum.Hosts[i]
		}
	}
	return nil
}

func ingestOne(t *testing.T, ctx context.Context, d *database.DB, s *SecurityStore, host string, opts ...reportOpt) {
	t.Helper()
	if _, err := s.Ingest(ctx, host, report(saltID(t, ctx, d, host), opts...)); err != nil {
		t.Fatal(err)
	}
}

func TestFleetSummaryNeverRoundsUp(t *testing.T) {
	ctx, d, s, reporting := newIngestHost(t)
	_, _, _, waiting := newIngestHost(t)
	_, _, _, stale := newIngestHost(t)
	_, _, _, unsupported := newIngestHost(t)
	_, _, _, off := newIngestHost(t)

	// reporting: 5 of 7 checks work.
	ingestOne(t, ctx, d, s, reporting, func(r *SecurityReport) {
		delete(r.Collectors, CollectorPrivesc)
		r.Collectors[CollectorFileAccess] = SecurityCollectorResult{Status: "unavailable", Reason: "auditd is not running"}
	})
	// stale: a full healthy report, then nothing for a day.
	ingestOne(t, ctx, d, s, stale)
	if _, err := d.Exec(ctx, `UPDATE host_security_state SET last_report_at = now() - interval '1 day' WHERE host_id = $1`, stale); err != nil {
		t.Fatal(err)
	}
	ingestOne(t, ctx, d, s, unsupported)
	if _, err := d.Exec(ctx, `UPDATE host_security_state SET posture = 'UNSUPPORTED', last_report_at = now() - interval '1 day' WHERE host_id = $1`, unsupported); err != nil {
		t.Fatal(err)
	}
	if err := s.UpdateSettings(ctx, off, SecuritySettings{Enabled: false}); err != nil {
		t.Fatal(err)
	}

	sum, err := s.FleetSummary(ctx, 7, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	if sum.Days != 7 || sum.Bucket != "hour" {
		t.Fatalf("range: %d %s", sum.Days, sum.Bucket)
	}
	if fleetHost(t, sum, off) != nil {
		t.Fatal("a host with the watchdog off is listed")
	}

	r := fleetHost(t, sum, reporting)
	if r == nil || r.Posture != security.PostureLearning || r.CoverageOK != 9 || r.CoverageTotal != 14 || r.SampleCount != 1 || r.LastReportAt == nil {
		t.Fatalf("reporting host: %+v", r)
	}
	w := fleetHost(t, sum, waiting)
	if w == nil || w.Posture != PostureWaiting || w.CoverageOK != 0 || w.CoverageTotal != 14 || w.RiskScore != nil || w.LastReportAt != nil {
		t.Fatalf("waiting host: %+v", w)
	}
	st := fleetHost(t, sum, stale)
	if st == nil || st.Posture != security.PostureStale || st.CoverageOK != 0 || st.CoverageTotal != 14 {
		t.Fatalf("stale host: %+v", st)
	}
	u := fleetHost(t, sum, unsupported)
	if u == nil || u.Posture != security.PostureUnsupported {
		t.Fatalf("unsupported host: %+v", u)
	}

	// Totals add up from the hosts, whatever other tests left behind.
	ok, total, posts := 0, 0, map[string]int{}
	for _, h := range sum.Hosts {
		ok += h.CoverageOK
		total += h.CoverageTotal
		posts[h.Posture]++
	}
	if ok != sum.CoverageOK || total != sum.CoverageTotal || len(sum.Hosts) != sum.EnabledHosts {
		t.Fatalf("totals: %d/%d vs %d/%d, %d hosts vs %d enabled", ok, total, sum.CoverageOK, sum.CoverageTotal, len(sum.Hosts), sum.EnabledHosts)
	}
	for p, n := range posts {
		if sum.Postures[p] != n {
			t.Fatalf("posture %s: %d vs %d", p, sum.Postures[p], n)
		}
	}
	if sum.TotalHosts < sum.EnabledHosts+1 {
		t.Fatalf("total %d should include the disabled host beyond %d enabled", sum.TotalHosts, sum.EnabledHosts)
	}
	if len(sum.Trend) == 0 {
		t.Fatal("no trend after reports this hour")
	}
}

func TestFleetSummaryEventsAndRanking(t *testing.T) {
	ctx, d, s, quiet := newIngestHost(t)
	_, _, _, noisy := newIngestHost(t)
	ingestOne(t, ctx, d, s, quiet)
	ingestOne(t, ctx, d, s, noisy)
	learned(t, d, noisy)
	ingestOne(t, ctx, d, s, noisy, tmpRun, with(CollectorListeners, []map[string]any{
		{"proto": "tcp", "addr": "0.0.0.0", "port": 22, "proc": "sshd", "pkg": "openssh-server"},
		{"proto": "tcp", "addr": "0.0.0.0", "port": 4444, "proc": "nc"},
	}, "h-lst-2"))

	sum, err := s.FleetSummary(ctx, 30, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	if sum.Bucket != "day" {
		t.Fatalf("30 days should be by day, got %s", sum.Bucket)
	}
	n := fleetHost(t, sum, noisy)
	if n == nil || n.OpenEvents < 2 || n.CriticalEvents < 1 || n.RiskScore == nil || *n.RiskScore == 0 {
		t.Fatalf("noisy host: %+v", n)
	}
	if q := fleetHost(t, sum, quiet); q == nil || q.OpenEvents != 0 {
		t.Fatalf("quiet host: %+v", q)
	}
	// Riskier hosts come first.
	for i := 1; i < len(sum.Hosts); i++ {
		a, b := sum.Hosts[i-1].RiskScore, sum.Hosts[i].RiskScore
		if a == nil && b != nil || a != nil && b != nil && *a < *b {
			t.Fatalf("hosts not by risk at %d: %v then %v", i, a, b)
		}
	}
	// Critical events first, each with its host.
	seen := map[string]bool{}
	for i, e := range sum.Events {
		if i > 0 && sum.Events[i-1].Severity != "critical" && e.Severity == "critical" {
			t.Fatalf("critical event after a lesser one at %d", i)
		}
		if e.HostID == noisy {
			seen[e.Type] = true
			if e.HostName != noisy {
				t.Fatalf("host name: %q", e.HostName)
			}
		}
	}
	if !seen["tmp_exec"] || !seen["new_listener"] {
		t.Fatalf("noisy host events missing: %v", seen)
	}
}

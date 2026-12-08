package store

import (
	"testing"
	"time"
)

// The Security tab shows the latest processes and connections detail. It is
// kept while a check reports "unchanged" and dropped when the check stops.
func TestSecurityOverviewLatestDetail(t *testing.T) {
	ctx, d, s, host := newIngestHost(t)
	salt := saltID(t, ctx, d, host)
	procs := with(CollectorProcesses, map[string]any{"total": 50, "zombies": 1, "high_fd": []any{},
		"stuck": 2, "long_running": 3, "high_mem": []map[string]any{
			{"comm": "java", "exe": "/usr/lib/jvm/bin/java", "rss_mb": 2048, "user": "user_0a1b2c3d"},
		}}, "h-proc-1")
	if _, err := s.Ingest(ctx, host, report(salt, procs, conns(peer("curl", "203.0.113.9", 443, 50000)))); err != nil {
		t.Fatal(err)
	}
	ov, err := s.Overview(ctx, host, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	p, c := ov.Latest.Processes, ov.Latest.Connections
	if p == nil || p.Zombies != 1 || p.Stuck != 2 || p.LongRunning != 3 || len(p.HighMem) != 1 ||
		p.HighMem[0].Exe != "/usr/lib/jvm/bin/java" || p.HighMem[0].RssMB != 2048 || p.HighMem[0].User != "user_0a1b2c3d" {
		t.Fatalf("processes %+v", p)
	}
	if c == nil || c.Total != 1 || len(c.Peers) != 1 || c.Peers[0].Raddr != "203.0.113.9" || c.Peers[0].Rport != 443 || c.Peers[0].Comm != "curl" {
		t.Fatalf("connections %+v", c)
	}

	// Processes unchanged (hash only, accepted above); connections not sent.
	unchanged := func(r *SecurityReport) {
		r.Collectors[CollectorProcesses] = SecurityCollectorResult{Status: "ok", Hash: "h-proc-1"}
	}
	res, err := s.Ingest(ctx, host, report(salt, unchanged))
	if err != nil {
		t.Fatal(err)
	}
	if res.SnapshotRequired {
		t.Fatal("processes hash was not accepted")
	}
	ov, err = s.Overview(ctx, host, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if ov.Latest.Processes == nil || ov.Latest.Processes.Stuck != 2 {
		t.Fatalf("unchanged processes lost: %+v", ov.Latest.Processes)
	}
	if ov.Latest.Connections != nil {
		t.Fatalf("connections kept after the check stopped: %+v", ov.Latest.Connections)
	}

	// The processes check fails: nothing left to show.
	failed := func(r *SecurityReport) {
		r.Collectors[CollectorProcesses] = SecurityCollectorResult{Status: "error", Reason: "boom"}
	}
	if _, err := s.Ingest(ctx, host, report(salt, failed)); err != nil {
		t.Fatal(err)
	}
	st, err := d.Queries.GetHostSecurityState(ctx, host)
	if err != nil {
		t.Fatal(err)
	}
	if st.LatestDetail != nil {
		t.Fatalf("detail %s", st.LatestDetail)
	}
}

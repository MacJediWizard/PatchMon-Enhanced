package store

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/PatchMon/PatchMon/server-source-code/internal/database"
	"github.com/PatchMon/PatchMon/server-source-code/internal/db"
	"github.com/PatchMon/PatchMon/server-source-code/internal/pgtime"
	"github.com/PatchMon/PatchMon/server-source-code/internal/security"
	"github.com/PatchMon/PatchMon/server-source-code/internal/security/askcat"
)

func TestRedactPeerAddr(t *testing.T) {
	key, other := []byte("0123456789abcdef0123456789abcdef"), []byte("another key, another key, 32 by")
	for in, prefix := range map[string]string{
		"203.0.113.66":        "203.0.113.0/24#",
		"::ffff:203.0.113.66": "203.0.113.0/24#",
		"2001:db8:1:2::5":     "2001:db8:1::/48#",
		"fe80::1%eth0":        "fe80::/48#",
		"not an address":      "unknown#",
	} {
		got := RedactPeerAddr(key, in)
		if !strings.HasPrefix(got, prefix) || len(got) != len(prefix)+redactedHashLen {
			t.Errorf("RedactPeerAddr(%q) = %q, want %s<%d hex>", in, got, prefix, redactedHashLen)
		}
		if !IsRedactedPeer(got) || IsRedactedPeer(in) {
			t.Errorf("IsRedactedPeer on %q / %q", got, in)
		}
	}
	a, b := RedactPeerAddr(key, "203.0.113.66"), RedactPeerAddr(key, "203.0.113.67")
	if a == b || a != RedactPeerAddr(key, "203.0.113.66") || a == RedactPeerAddr(other, "203.0.113.66") {
		t.Fatal("hash must be stable per key and differ per address and key")
	}
	if RedactPeerAddr(key, "::ffff:203.0.113.66") != a {
		t.Fatal("a mapped address must redact like the plain one")
	}
	if p, ok := ParseRedactedPeer(a); !ok || p.String() != "203.0.113.0/24" {
		t.Fatalf("ParseRedactedPeer %v %v", p, ok)
	}
	if _, ok := ParseRedactedPeer("unknown#abc"); ok {
		t.Fatal("unknown has no network")
	}
	var nilRed *peerRedactor
	if nilRed.addr("203.0.113.66") != "203.0.113.66" {
		t.Fatal("a nil redactor keeps addresses")
	}
}

func TestCompareSecurityReports(t *testing.T) {
	ip := func(n int) *int { return &n }
	f := func(v float64) *float64 { return &v }
	from := &historyReport{
		Entry:      SecurityHistoryEntry{ID: "a", RiskScore: ip(10), Posture: "ok"},
		Factors:    []security.Factor{{Code: "x", Origin: "o", Points: 5}, {Code: "gone", Points: 3}},
		Collectors: map[string]string{"auth": "ok", "ports": "ok"},
		Metrics:    map[string]float64{"procs": 100, "same": 1, "dropped": 2},
		Snapshot: &securitySnapshot{
			Latest: &SecurityLatestDetail{
				Processes:         &SecurityProcessesView{Zombies: 0, HighMem: []SecurityHighMemView{{Comm: "java", Exe: "/usr/bin/java"}}},
				Connections:       &SecurityConnectionsView{Peers: []SecurityPeerView{{Proto: "tcp", Raddr: "1.1.1.1", Rport: 443, Comm: "curl", Count: 2}}},
				AuditRulesVersion: ip(1),
			},
			Listeners: []snapListener{{Proto: "tcp", Addr: "0.0.0.0", Port: 22, Proc: "sshd"}, {Proto: "tcp", Addr: "0.0.0.0", Port: 80, Proc: "nginx"}},
			Files: []snapFile{
				{Kind: "config", Path: "/etc/a", SHA256: "1", Mode: "0644", Owner: "root"},
				{Kind: "config", Path: "/etc/gone", SHA256: "2"},
				// Moved to another package.
				{Kind: "config", Path: "/etc/moved", SHA256: "3", Pkg: "old-pkg"},
				// An older snapshot without the package is not a package change.
				{Kind: "config", Path: "/etc/older", SHA256: "4"},
			},
			Events: []snapEvent{{ID: "e1", Type: "new_listener"}, {ID: "e2", Type: "config_changed"}},
		},
	}
	to := &historyReport{
		Entry:      SecurityHistoryEntry{ID: "b", RiskScore: ip(35), Posture: "elevated"},
		Factors:    []security.Factor{{Code: "x", Origin: "o", Points: 9}, {Code: "new", Points: 4}},
		Collectors: map[string]string{"auth": "failed", "ports": "ok", "cron": "ok"},
		Metrics:    map[string]float64{"procs": 120, "same": 1, "added": 3},
		Snapshot: &securitySnapshot{
			Latest: &SecurityLatestDetail{
				Processes: &SecurityProcessesView{Zombies: 2, HighThreads: []SecurityHighThreadsView{{Comm: "node", Exe: "/usr/bin/node"}}},
				// The same peer with a new count is not a change.
				Connections:       &SecurityConnectionsView{Peers: []SecurityPeerView{{Proto: "tcp", Raddr: "1.1.1.1", Rport: 443, Comm: "curl", Count: 9}, {Proto: "tcp", Raddr: "9.9.9.9", Rport: 53, Comm: "dig"}}},
				AuditRulesVersion: ip(2),
			},
			Listeners: []snapListener{{Proto: "tcp", Addr: "0.0.0.0", Port: 22, Proc: "dropbear"}, {Proto: "tcp", Addr: "0.0.0.0", Port: 8080, Proc: "java"}},
			Files: []snapFile{
				{Kind: "config", Path: "/etc/a", SHA256: "9", Mode: "0666", Owner: "root"},
				{Kind: "unit", Path: "/etc/new.service"},
				{Kind: "config", Path: "/etc/moved", SHA256: "3", Pkg: "new-pkg"},
				{Kind: "config", Path: "/etc/older", SHA256: "4", Pkg: "base-files"},
			},
			Events: []snapEvent{{ID: "e2", Type: "config_changed"}, {ID: "e3", Type: "attacker_contact"}},
		},
	}
	c := compareSecurityReports(from, to)
	if !c.DetailCompared || c.RiskDelta == nil || *c.RiskDelta != 25 || !c.PostureChanged {
		t.Fatalf("summary %+v", c)
	}
	if len(c.Collectors) != 2 || c.Collectors[0] != (SecurityValueChange{Name: "auth", From: "ok", To: "failed"}) || c.Collectors[1].Name != "cron" {
		t.Fatalf("collectors %+v", c.Collectors)
	}
	if len(c.FactorsAdded) != 1 || c.FactorsAdded[0].Code != "new" || len(c.FactorsRemoved) != 1 || c.FactorsRemoved[0].Code != "gone" ||
		len(c.FactorsChanged) != 1 || c.FactorsChanged[0].FromPoints != 5 || c.FactorsChanged[0].ToPoints != 9 {
		t.Fatalf("factors +%v -%v ~%v", c.FactorsAdded, c.FactorsRemoved, c.FactorsChanged)
	}
	wantM := []SecurityMetricChange{{Name: "added", To: f(3)}, {Name: "dropped", From: f(2)}, {Name: "procs", From: f(100), To: f(120)}}
	if len(c.Metrics) != len(wantM) {
		t.Fatalf("metrics %+v", c.Metrics)
	}
	for i, m := range c.Metrics {
		w := wantM[i]
		if m.Name != w.Name || (m.From == nil) != (w.From == nil) || (m.To == nil) != (w.To == nil) ||
			(m.From != nil && *m.From != *w.From) || (m.To != nil && *m.To != *w.To) {
			t.Fatalf("metric %d %+v", i, m)
		}
	}
	if len(c.Listeners.Added) != 1 || c.Listeners.Added[0].Port != 8080 || len(c.Listeners.Removed) != 1 || c.Listeners.Removed[0].Port != 80 ||
		len(c.ListenersChanged) != 1 || c.ListenersChanged[0].FromProc != "sshd" || c.ListenersChanged[0].ToProc != "dropbear" {
		t.Fatalf("listeners %+v %+v", c.Listeners, c.ListenersChanged)
	}
	if len(c.Files.Added) != 1 || len(c.Files.Removed) != 1 || len(c.FilesChanged) != 2 ||
		!slices.Equal(c.FilesChanged[0].Changed, []string{"content", "mode"}) ||
		c.FilesChanged[1].Path != "/etc/moved" || !slices.Equal(c.FilesChanged[1].Changed, []string{"package"}) ||
		c.FilesChanged[1].From.Pkg != "old-pkg" || c.FilesChanged[1].To.Pkg != "new-pkg" {
		t.Fatalf("files %+v %+v", c.Files, c.FilesChanged)
	}
	if len(c.EventsOpened) != 1 || c.EventsOpened[0].ID != "e3" || len(c.EventsClosed) != 1 || c.EventsClosed[0].ID != "e1" {
		t.Fatalf("events +%v -%v", c.EventsOpened, c.EventsClosed)
	}
	if len(c.Processes) != 1 || c.Processes[0] != (SecurityValueChange{Name: "zombies", From: "0", To: "2"}) {
		t.Fatalf("processes %+v", c.Processes)
	}
	if len(c.HighMem.Removed) != 1 || len(c.HighMem.Added) != 0 || len(c.HighThreads.Added) != 1 {
		t.Fatalf("programs %+v %+v", c.HighMem, c.HighThreads)
	}
	if len(c.Peers.Added) != 1 || c.Peers.Added[0].Raddr != "9.9.9.9" || len(c.Peers.Removed) != 0 {
		t.Fatalf("peers %+v", c.Peers)
	}
	if c.AuditRules == nil || c.AuditRules.From != "1" || c.AuditRules.To != "2" {
		t.Fatalf("audit rules %+v", c.AuditRules)
	}

	// Without a snapshot only the summary compares, and lists stay empty.
	to.Snapshot = nil
	c = compareSecurityReports(from, to)
	if c.DetailCompared || c.Listeners.Added == nil || len(c.Listeners.Added) != 0 || len(c.EventsOpened) != 0 || c.RiskDelta == nil {
		t.Fatalf("summary-only %+v", c)
	}
}

// withTuning applies edit to the saved tuning for the test, then restores it.
func withTuning(t *testing.T, ctx context.Context, s *SecurityStore, edit func(*SecurityTuning)) {
	t.Helper()
	old, err := s.Tuning(ctx)
	if err != nil {
		t.Fatal(err)
	}
	next := old
	edit(&next)
	if err := s.SetTuning(ctx, next); errors.Is(err, ErrNoSettingsRow) {
		t.Skip("no settings row in this database")
	} else if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := s.SetTuning(context.Background(), old); err != nil {
			t.Errorf("restore tuning: %v", err)
		}
	})
}

func detailCount(t *testing.T, ctx context.Context, d *database.DB, host string) int {
	t.Helper()
	var n int
	if err := d.RawQueryRow(ctx, `SELECT count(*) FROM host_security_report_details WHERE host_id = $1`, host).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func TestSecurityHistorySnapshotsAndCompare(t *testing.T) {
	ctx, d, s, host := newIngestHost(t)
	withTuning(t, ctx, s, func(tu *SecurityTuning) { tu.HistoryMax = 10; tu.HistoryDays = 7 })
	salt := saltID(t, ctx, d, host)
	for i := range 12 {
		peers := []map[string]any{peer("curl", "93.184.216.34", 443, 40000)}
		if i == 11 {
			peers = append(peers, peer("dig", "9.9.9.9", 53, 40001))
		}
		if _, err := s.Ingest(ctx, host, report(salt, conns(peers...))); err != nil {
			t.Fatal(err)
		}
	}
	if n := detailCount(t, ctx, d, host); n != 10 {
		t.Fatalf("snapshots kept %d, want history_max 10", n)
	}
	// The snapshot holds the host's listeners, watched files and open
	// events as they stood after the report.
	if _, err := s.Ingest(ctx, host, report(salt, conns(peer("curl", "93.184.216.34", 443, 40000), peer("dig", "9.9.9.9", 53, 40001)))); err != nil {
		t.Fatal(err)
	}
	var snapOK bool
	if err := d.RawQueryRow(ctx, `SELECT detail->'listeners' @> '[{"port":22,"proc":"sshd","pkg":"openssh-server"}]'
			AND detail->'files' @> '[{"kind":"config","path":"/etc/ssh/sshd_config","pkg":"openssh-server"}]'
			AND jsonb_typeof(detail->'events') = 'array' AND detail->'latest'->'connections' IS NOT NULL
		FROM host_security_report_details WHERE host_id = $1 ORDER BY received_at DESC LIMIT 1`, host).Scan(&snapOK); err != nil || !snapOK {
		t.Fatalf("snapshot content: %v %v", snapOK, err)
	}
	h, err := s.History(ctx, host, nil, 5)
	if err != nil {
		t.Fatal(err)
	}
	if h.Retention != (SecurityHistoryRetention{Days: 7, Max: 10}) || len(h.Reports) != 5 || h.NextBefore == nil {
		t.Fatalf("history page %+v", h)
	}
	all := h.Reports
	for h.NextBefore != nil {
		if h, err = s.History(ctx, host, h.NextBefore, 5); err != nil {
			t.Fatal(err)
		}
		all = append(all, h.Reports...)
	}
	if len(all) != 13 {
		t.Fatalf("paged %d reports, want 13", len(all))
	}
	with := 0
	for i, r := range all {
		if r.HasDetail {
			with++
		}
		if i > 0 && r.ReceivedAt.After(all[i-1].ReceivedAt) {
			t.Fatal("history must be newest first")
		}
	}
	if with != 10 || !all[0].HasDetail || all[12].HasDetail {
		t.Fatalf("%d with detail; newest %v oldest %v", with, all[0].HasDetail, all[12].HasDetail)
	}

	c, err := s.CompareReports(ctx, host, all[2].ID, all[1].ID)
	if err != nil {
		t.Fatal(err)
	}
	if !c.DetailCompared || len(c.Peers.Added) != 1 || c.Peers.Added[0].Raddr != "9.9.9.9" || len(c.Peers.Removed) != 0 {
		t.Fatalf("compare %+v", c)
	}
	if c, err := s.CompareReports(ctx, host, all[12].ID, all[0].ID); err != nil || c.DetailCompared {
		t.Fatalf("a report without a snapshot compares by summary only: %+v %v", c, err)
	}

	// Another host's report is not found through this host.
	_, d2, s2, other := newIngestHost(t)
	if _, err := s2.Ingest(ctx, other, report(saltID(t, ctx, d2, other))); err != nil {
		t.Fatal(err)
	}
	oh, err := s.History(ctx, other, nil, 1)
	if err != nil || len(oh.Reports) != 1 {
		t.Fatalf("other host history %+v %v", oh, err)
	}
	if _, err := s.CompareReports(ctx, host, all[0].ID, oh.Reports[0].ID); !errors.Is(err, ErrSecurityNotFound) {
		t.Fatalf("cross-host compare: %v", err)
	}

	// Snapshots past the history days go, on the next report and in cleanup.
	run(t, d, `UPDATE host_security_report_details SET received_at = received_at - interval '8 days' WHERE host_id = $1`, host)
	if _, err := s.Ingest(ctx, host, report(salt)); err != nil {
		t.Fatal(err)
	}
	if n := detailCount(t, ctx, d, host); n != 1 {
		t.Fatalf("after aging: %d snapshots, want only the new one", n)
	}
	run(t, d, `UPDATE host_security_report_details SET received_at = received_at - interval '8 days' WHERE host_id = $1`, host)
	if _, err := d.Queries.DeleteOldHostSecurityReportDetails(ctx, db.DeleteOldHostSecurityReportDetailsParams{Now: pgtime.From(time.Now().UTC()), BatchLimit: 1000}); err != nil {
		t.Fatal(err)
	}
	if n := detailCount(t, ctx, d, host); n != 0 {
		t.Fatalf("cleanup left %d snapshots", n)
	}
}

func TestSecurityPeerIPRedaction(t *testing.T) {
	ctx, d, s, host := newIngestHost(t)
	salt := saltID(t, ctx, d, host)
	learnedHost(t, ctx, d, s, host, salt)
	withTuning(t, ctx, s, func(tu *SecurityTuning) { tu.PeerIPStorage = PeerIPStorageFull })

	// A monitored host's address and an attacker's stay in full.
	_, _, _, far := newIngestHost(t)
	monitored, attacker := "203.0.113.150", "198.51.100.77"
	run(t, d, `UPDATE hosts SET ip = $1 WHERE id = $2`, monitored, far)
	attackIP(t, ctx, d, host, attacker)

	if _, err := s.Ingest(ctx, host, report(salt, conns(
		peer("curl", "93.184.216.34", 443, 40000),
		peer("ssh", monitored, 22, 40001),
		peer("bash", attacker, 4444, 40002),
	))); err != nil {
		t.Fatal(err)
	}
	connectionsLearned(t, ctx, d, host)
	stored := func() []string {
		t.Helper()
		var out []string
		rows, err := d.Raw(ctx, `SELECT raddr FROM host_security_peers WHERE host_id = $1 ORDER BY raddr`, host)
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		for rows.Next() {
			var a string
			if err := rows.Scan(&a); err != nil {
				t.Fatal(err)
			}
			out = append(out, a)
		}
		return out
	}
	if got := stored(); !slices.Contains(got, "93.184.216.34") {
		t.Fatalf("full mode stores the address: %v", got)
	}

	// Switching to redacted rewrites what is stored.
	tu, _ := s.Tuning(ctx)
	tu.PeerIPStorage = PeerIPStorageRedacted
	if err := s.SetTuning(ctx, tu); err != nil {
		t.Fatal(err)
	}
	got := stored()
	if slices.Contains(got, "93.184.216.34") || !slices.Contains(got, monitored) || !slices.Contains(got, attacker) {
		t.Fatalf("after switching: %v", got)
	}
	var red string
	for _, a := range got {
		if IsRedactedPeer(a) {
			red = a
		}
	}
	if !strings.HasPrefix(red, "93.184.216.0/24#") {
		t.Fatalf("redacted row %q", red)
	}
	// Switching again is a no-op.
	if err := s.SetTuning(ctx, tu); err != nil || !slices.Equal(stored(), got) {
		t.Fatalf("second switch changed rows: %v %v", stored(), err)
	}

	// New reports store, show and alert with the redacted form.
	if _, err := s.Ingest(ctx, host, report(salt, conns(
		peer("curl", "93.184.216.34", 443, 40000),
		peer("nc", "93.184.216.99", 4444, 40003),
		peer("bash", attacker, 4444, 40002),
	))); err != nil {
		t.Fatal(err)
	}
	if got := stored(); slices.ContainsFunc(got, func(a string) bool { return strings.HasPrefix(a, "93.184.216.") && !IsRedactedPeer(a) }) {
		t.Fatalf("redacted mode stored a full address: %v", got)
	}
	_, ev := eventEvidence(t, ctx, d, host, "out:"+host+":nc:4444")
	if ip, _ := ev["ip"].(string); !strings.HasPrefix(ip, "93.184.216.0/24#") {
		t.Fatalf("new_outbound evidence ip %v", ev["ip"])
	}
	if _, ev := eventEvidence(t, ctx, d, host, "atk:"+host+":"+attacker); ev["ip"] != attacker {
		t.Fatalf("attacker evidence must stay in full: %v", ev)
	}
	ov := overview(t, ctx, s, host)
	if ov.Latest == nil || ov.Latest.Connections == nil {
		t.Fatal("no connections view")
	}
	for _, p := range ov.Latest.Connections.Peers {
		if strings.HasPrefix(p.Raddr, "93.184.216.") && !IsRedactedPeer(p.Raddr) {
			t.Fatalf("view shows a full address: %+v", p)
		}
		if p.Comm == "bash" && p.Raddr != attacker {
			t.Fatalf("view hides the attacker: %+v", p)
		}
	}

	// Ask matches a redacted row by its network and never shows the hash.
	res := ask(t, s, "peers_to_address", askcat.Params{"address": "93.184.216.0/28"}, sc(host))
	if len(res.Rows) == 0 {
		t.Fatal("no rows for an overlapping network")
	}
	for _, r := range res.Rows {
		if a, _ := r["remote_address"].(string); strings.Contains(a, "#") || !strings.HasSuffix(a, "(redacted)") {
			t.Fatalf("ask row %v", r)
		}
	}
	if res := ask(t, s, "peers_to_address", askcat.Params{"address": "93.184.217.0/24"}, sc(host)); len(res.Rows) != 0 {
		t.Fatalf("non-overlapping network matched: %v", res.Rows)
	}
}

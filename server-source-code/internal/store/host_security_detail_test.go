package store

import (
	"encoding/json"
	"strings"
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

	// The processes and audit checks fail: nothing left to show.
	failed := func(r *SecurityReport) {
		for _, name := range []string{CollectorProcesses, CollectorPrivesc, CollectorFileAccess} {
			r.Collectors[name] = SecurityCollectorResult{Status: "error", Reason: "boom"}
		}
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

// The privesc split, security module denials and permission changes are kept
// as latest detail. An older agent's missing fields stay absent, not zero.
func TestSecurityOverviewLatestAuditDetail(t *testing.T) {
	ctx, d, s, host := newIngestHost(t)
	salt := saltID(t, ctx, d, host)
	few, many := denial("/usr/sbin/cupsd", "open", "cupsd"), denial("/usr/sbin/nginx", "open", "nginx")
	many["count"] = 9
	fa := map[string]any{"hits": []any{}, "perm_changes": []map[string]any{
		{"path": "/etc/sudoers", "exe": "/usr/bin/chmod", "user": "user_0000000a", "op": "attr", "count": 1},
		{"path": "/etc/shadow", "exe": "/usr/bin/chown", "user": "user_0000000a", "op": "attr", "count": 3},
	}}
	mustIngest(t, ctx, s, host, report(salt,
		with(CollectorPrivesc, map[string]any{"count": 5, "sudo": 3, "su": 2, "pkexec": 0}, ""),
		with(CollectorMacDenials, map[string]any{"lsm": "apparmor", "mode": "enforcing", "total": 11,
			"denials": []map[string]any{few, many}, "truncated": true}, ""),
		with(CollectorFileAccess, fa, "")))
	ov, err := s.Overview(ctx, host, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	p := ov.Latest.Privesc
	if p == nil || p.Count != 5 || p.Sudo == nil || *p.Sudo != 3 || p.Su == nil || *p.Su != 2 ||
		p.Pkexec == nil || *p.Pkexec != 0 || p.Doas != nil {
		t.Fatalf("privesc %+v", p)
	}
	m := ov.Latest.MacDenials
	if m == nil || m.LSM != "apparmor" || m.Mode != "enforcing" || m.Total != 11 || !m.Truncated || len(m.Denials) != 2 ||
		m.Denials[0].Comm != "nginx" || m.Denials[0].Count != 9 || m.Denials[1].Target != "/etc/shadow" {
		t.Fatalf("mac denials %+v", m)
	}
	f := ov.Latest.FileAccess
	if f == nil || len(f.PermChanges) != 2 || f.PermChanges[0].Path != "/etc/shadow" || f.PermChanges[0].Count != 3 ||
		f.PermChanges[0].Op != "attr" || f.PermChanges[0].User != "user_0000000a" {
		t.Fatalf("file access %+v", f)
	}

	// An older agent: privesc total only, no perm_changes, no denials check.
	mustIngest(t, ctx, s, host, report(salt))
	ov, err = s.Overview(ctx, host, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if p := ov.Latest.Privesc; p == nil || p.Count != 2 || p.Sudo != nil || p.Su != nil || p.Pkexec != nil || p.Doas != nil {
		t.Fatalf("old privesc %+v", p)
	}
	if ov.Latest.FileAccess != nil || ov.Latest.MacDenials != nil {
		t.Fatalf("old agent detail: %+v %+v", ov.Latest.FileAccess, ov.Latest.MacDenials)
	}
	b, err := json.Marshal(ov.Latest)
	if err != nil {
		t.Fatal(err)
	}
	if js := string(b); !strings.Contains(js, `"privesc":{"count":2}`) || strings.Contains(js, `"mac_denials":{"lsm"`) || strings.Contains(js, `"file_access":{"perm_changes"`) {
		t.Fatalf("json %s", js)
	}
}

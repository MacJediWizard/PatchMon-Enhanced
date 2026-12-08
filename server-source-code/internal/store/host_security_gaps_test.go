package store

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/PatchMon/PatchMon/server-source-code/internal/ai/insights"
	"github.com/PatchMon/PatchMon/server-source-code/internal/database"
	"github.com/PatchMon/PatchMon/server-source-code/internal/db"
	"github.com/PatchMon/PatchMon/server-source-code/internal/security"
)

// conns is a connections result with these peers.
func conns(peers ...map[string]any) reportOpt {
	if peers == nil {
		peers = []map[string]any{}
	}
	return with(CollectorConnections, map[string]any{"total": len(peers), "truncated": false, "peers": peers}, "")
}

func peer(comm, raddr string, rport, lport int) map[string]any {
	return map[string]any{"proto": "tcp", "raddr": raddr, "rport": rport, "lport": lport, "comm": comm, "exe": "/usr/bin/" + comm, "count": 1}
}

// attackIP records a failed login from ip on host, as the auth check would.
func attackIP(t *testing.T, ctx context.Context, d *database.DB, host, ip string) {
	t.Helper()
	if _, err := d.Exec(ctx, `INSERT INTO host_security_attack_ips (ip, host_id, failures) VALUES ($1, $2, 3)`, ip, host); err != nil {
		t.Fatal(err)
	}
}

// connectionsLearned ends the outbound baseline's own learning window.
func connectionsLearned(t *testing.T, ctx context.Context, d *database.DB, host string) {
	t.Helper()
	if _, err := d.Exec(ctx, `INSERT INTO host_security_baselines (host_id, metric, n) VALUES ($1, 'connection_count', 60)
		ON CONFLICT (host_id, metric) DO UPDATE SET n = 60`, host); err != nil {
		t.Fatal(err)
	}
}

func lastMetrics(t *testing.T, ctx context.Context, d *database.DB, host string) map[string]float64 {
	t.Helper()
	reps, err := d.Queries.ListHostSecurityReports(ctx, db.ListHostSecurityReportsParams{HostID: host, Limit: 1})
	if err != nil || len(reps) == 0 {
		t.Fatalf("reports: %v", err)
	}
	var m map[string]float64
	if err := json.Unmarshal(reps[0].Metrics, &m); err != nil {
		t.Fatal(err)
	}
	return m
}

func TestSecurityIngestProcessFlags(t *testing.T) {
	ctx, d, s, host := newIngestHost(t)
	salt := saltID(t, ctx, d, host)
	learnedHost(t, ctx, d, s, host, salt)
	procs := with(CollectorProcesses, map[string]any{"total": 120, "zombies": 0, "high_fd": []any{},
		"stuck": 2, "long_running": 4, "high_mem": []map[string]any{
			{"comm": "java", "exe": "/usr/lib/jvm/bin/java", "rss_mb": 4096, "user": "user_0a1b2c3d"},
			{"comm": "postgres", "rss_mb": 1500},
		}}, "")
	res, err := s.Ingest(ctx, host, report(salt, procs))
	if err != nil {
		t.Fatal(err)
	}
	m := lastMetrics(t, ctx, d, host)
	if m["stuck_processes"] != 2 || m["long_running"] != 4 {
		t.Fatalf("metrics %v", m)
	}
	codes := factorCodes(t, ctx, d, host)
	if !slices.Contains(codes, security.CodeStuckProcesses) || !slices.Contains(codes, security.CodeHighMemory) || res.RiskScore < 6 {
		t.Fatalf("factors %v risk %d", codes, res.RiskScore)
	}
	st, _ := d.Queries.GetHostSecurityState(ctx, host)
	var fs []security.Factor
	_ = json.Unmarshal(st.LastFactors, &fs)
	for _, f := range fs {
		if f.Code == security.CodeHighMemory && (f.Points != 0 || !slices.Equal(f.Evidence, []string{"/usr/lib/jvm/bin/java 4096 MB", "postgres 1500 MB"})) {
			t.Fatalf("high memory factor %+v", f)
		}
	}

	// An older agent sends none of the new fields.
	if _, err := s.Ingest(ctx, host, report(salt)); err != nil {
		t.Fatal(err)
	}
	if codes := factorCodes(t, ctx, d, host); slices.Contains(codes, security.CodeStuckProcesses) || slices.Contains(codes, security.CodeHighMemory) {
		t.Fatalf("factors without flags %v", codes)
	}
	if m := lastMetrics(t, ctx, d, host); m["stuck_processes"] != 0 {
		t.Fatalf("metrics %v", m)
	}
}

func TestSecurityIngestWorldWritableConfig(t *testing.T) {
	ctx, d, s, host := newIngestHost(t)
	salt := saltID(t, ctx, d, host)
	learnedHost(t, ctx, d, s, host, salt)
	cfg := func(mode string) reportOpt {
		return with(CollectorConfigs, []map[string]any{
			{"path": "/etc/ssh/sshd_config", "sha256": testSHA, "pkg": "openssh-server", "mode": mode, "owner": "root"},
		}, "h-cfg-1")
	}
	if _, err := s.Ingest(ctx, host, report(salt, cfg("0646"))); err != nil {
		t.Fatal(err)
	}
	key := "ww:" + host + ":/etc/ssh/sshd_config"
	sev, ev := eventEvidence(t, ctx, d, host, key)
	if sev != "warning" || ev["path"] != "/etc/ssh/sshd_config" || ev["mode"] != "0646" || ev["owner"] != "root" {
		t.Fatalf("event %s %v", sev, ev)
	}
	if !slices.Contains(factorCodes(t, ctx, d, host), security.CodeWorldWritable) {
		t.Fatalf("factors %v", factorCodes(t, ctx, d, host))
	}
	if acceptableEvent("config_world_writable", nil) {
		t.Fatal("a world-writable file is fixed, not accepted")
	}

	// The hash is not accepted while the file is open to everyone, so a
	// report that leaves the data out asks for it again.
	r := report(salt)
	r.Collectors[CollectorConfigs] = SecurityCollectorResult{Status: "ok", Hash: "h-cfg-1"}
	res, err := s.Ingest(ctx, host, r)
	if err != nil || !res.SnapshotRequired {
		t.Fatalf("omitted data: %+v %v", res, err)
	}

	// Fixed: the event closes once it has been quiet for three intervals.
	age(t, ctx, d, host, key, "16 minutes")
	if _, err := s.Ingest(ctx, host, report(salt, cfg("0644"))); err != nil {
		t.Fatal(err)
	}
	if isOpen(t, ctx, d, host, key) {
		t.Fatal("fixing the mode must resolve the event")
	}
	if slices.Contains(factorCodes(t, ctx, d, host), security.CodeWorldWritable) {
		t.Fatal("factor after the fix")
	}

	// Windows sends no mode; a mode that is not octal is not world-writable.
	for _, mode := range []string{"", "rw-rw-rw-"} {
		if _, err := s.Ingest(ctx, host, report(salt, cfg(mode))); err != nil {
			t.Fatal(err)
		}
		if isOpen(t, ctx, d, host, key) {
			t.Fatalf("mode %q opened an event", mode)
		}
	}
}

func TestWorldWritable(t *testing.T) {
	for mode, want := range map[string]bool{"0646": true, "0777": true, "0002": true, "1777": true, "0644": false, "0660": false, "": false, "9": false, "x": false} {
		if got := worldWritable(mode); got != want {
			t.Errorf("worldWritable(%q) = %v", mode, got)
		}
	}
}

func TestOutboundKey(t *testing.T) {
	cases := []struct {
		comm string
		port int
		want string
	}{
		{"curl", 443, "curl:443"},
		{"Chrome.EXE", 443, "chrome:443"},
		{"", 53, "?:53"},
		{"java", 49152, "java:49152+"},
		{"java", 60000, "java:49152+"},
		{"java", 49151, "java:49151"},
	}
	for _, c := range cases {
		if got := outboundKey(c.comm, c.port); got != c.want {
			t.Errorf("outboundKey(%q, %d) = %q, want %q", c.comm, c.port, got, c.want)
		}
	}
	if k := outboundKey(strings.Repeat("é", 600), 443); len(k) > maxProcessKey {
		t.Fatalf("unbounded key %d", len(k))
	}
}

func TestSecurityIngestAttackerContact(t *testing.T) {
	ctx, d, s, host := newIngestHost(t)
	salt := saltID(t, ctx, d, host)
	learnedHost(t, ctx, d, s, host, salt)
	attackIP(t, ctx, d, host, "203.0.113.66")
	attackIP(t, ctx, d, host, "198.51.100.4")
	attackIP(t, ctx, d, host, "10.9.8.7")

	res, err := s.Ingest(ctx, host, report(salt, conns(
		peer("bash", "203.0.113.66", 4444, 51000),
		peer("bash", "::ffff:203.0.113.66", 4444, 51002),
		// The attacker logging in to sshd is inbound: it is the brute force,
		// already reported, not this host reaching out.
		peer("sshd", "198.51.100.4", 50123, 22),
		// A LAN machine whose user mistyped a password.
		peer("rsync", "10.9.8.7", 873, 40000),
		peer("curl", "127.0.0.1", 8080, 40001),
	)))
	if err != nil {
		t.Fatal(err)
	}
	key := "atk:" + host + ":203.0.113.66"
	sev, ev := eventEvidence(t, ctx, d, host, key)
	if sev != "critical" || ev["ip"] != "203.0.113.66" || ev["port"] != float64(4444) || ev["comm"] != "bash" || ev["exe"] != "/usr/bin/bash" {
		t.Fatalf("event %s %v", sev, ev)
	}
	open := openEvents(t, ctx, d, host)
	if open[key] != 1 {
		t.Fatalf("one event per address per report: %v", open)
	}
	for k := range open {
		if strings.HasPrefix(k, "atk:") && k != key {
			t.Fatalf("unexpected attacker event %s", k)
		}
		if strings.HasPrefix(k, "out:") {
			t.Fatalf("new_outbound while the check is learning: %s", k)
		}
	}
	if !slices.Contains(factorCodes(t, ctx, d, host), security.CodeAttackerContact) || res.RiskScore < 20 {
		t.Fatalf("factors %v risk %d", factorCodes(t, ctx, d, host), res.RiskScore)
	}
	if lastMetrics(t, ctx, d, host)["connection_count"] != 5 {
		t.Fatal("connection_count metric")
	}
	// The first connections reports calibrate the outbound baseline.
	if src := keySource(t, ctx, d, host, "outbound", "bash:4444"); src != "learned" {
		t.Fatalf("outbound key source %q", src)
	}
	if src := keySource(t, ctx, d, host, "outbound", "sshd:49152+"); src != "" {
		t.Fatal("an inbound connection must not be learned as outbound")
	}
	if acceptableEvent("attacker_contact", nil) {
		t.Fatal("attacker contact must not be acceptable")
	}

	// Raw addresses stay in the database; the AI only sees aliases.
	al := insights.NewAliaser(nil)
	b, _ := json.Marshal(al.Evidence(ev))
	if strings.Contains(string(b), "203.0.113.66") {
		t.Fatalf("AI evidence leaks the address: %s", b)
	}
	st, _ := d.Queries.GetHostSecurityState(ctx, host)
	if txt := al.Text(string(st.LastFactors)); strings.Contains(txt, "203.0.113.66") {
		t.Fatalf("AI factors leak the address: %s", txt)
	}

	// The connection ends: the event resolves after three quiet intervals.
	age(t, ctx, d, host, key, "16 minutes")
	if _, err := s.Ingest(ctx, host, report(salt, conns(peer("bash", "203.0.113.70", 4444, 51000)))); err != nil {
		t.Fatal(err)
	}
	if isOpen(t, ctx, d, host, key) {
		t.Fatal("attacker contact must resolve once the connection ends")
	}
}

func TestSecurityIngestNewOutbound(t *testing.T) {
	ctx, d, s, host := newIngestHost(t)
	salt := saltID(t, ctx, d, host)
	learnedHost(t, ctx, d, s, host, salt)
	if _, err := s.Ingest(ctx, host, report(salt, conns(peer("curl", "93.184.216.34", 443, 40000)))); err != nil {
		t.Fatal(err)
	}
	connectionsLearned(t, ctx, d, host)

	res, err := s.Ingest(ctx, host, report(salt, conns(
		peer("curl", "93.184.216.40", 443, 40002),   // known pair, new address
		peer("nc", "93.184.216.34", 4444, 40003),    // new
		peer("nc", "93.184.216.35", 4444, 40004),    // same pair again
		peer("java", "93.184.216.36", 50001, 40005), // dynamic port
	)))
	if err != nil {
		t.Fatal(err)
	}
	if res.RiskScore != 0 {
		t.Fatalf("new_outbound has no score factor, risk %d", res.RiskScore)
	}
	open := openEvents(t, ctx, d, host)
	if open["out:"+host+":curl:443"] != 0 || open["out:"+host+":nc:4444"] != 1 || open["out:"+host+":java:49152+"] != 1 {
		t.Fatalf("events %v", open)
	}
	sev, ev := eventEvidence(t, ctx, d, host, "out:"+host+":nc:4444")
	if sev != "warning" || ev["key"] != "nc:4444" || ev["ip"] != "93.184.216.34" || ev["port"] != float64(4444) {
		t.Fatalf("event %s %v", sev, ev)
	}

	ov := overview(t, ctx, s, host)
	var id string
	for _, e := range ov.Events {
		var evk struct {
			Key string `json:"key"`
		}
		_ = json.Unmarshal(e.Evidence, &evk)
		if e.Type == "new_outbound" && e.ResolvedAt == nil && evk.Key == "nc:4444" {
			id = e.ID
			if !e.Acceptable {
				t.Fatal("new_outbound must be acceptable")
			}
		}
	}
	if id == "" {
		t.Fatalf("no nc event in %+v", ov.Events)
	}
	acc, err := s.AcceptEvent(ctx, host, id, "")
	if err != nil || acc.Kind != "outbound" || acc.Key != "nc:4444" || acc.Resolved != 1 {
		t.Fatalf("accept: %+v %v", acc, err)
	}
	if _, err := s.Ingest(ctx, host, report(salt, conns(peer("nc", "93.184.216.34", 4444, 40003)))); err != nil {
		t.Fatal(err)
	}
	if isOpen(t, ctx, d, host, "out:"+host+":nc:4444") {
		t.Fatal("an accepted pair must stay quiet")
	}
	for _, action := range []string{SecurityKeyPin, SecurityKeyUnpin, SecurityKeyRemove} {
		if err := s.ChangeBaselineKey(ctx, host, "outbound", "nc:4444", action, ""); err != nil {
			t.Fatalf("%s: %v", action, err)
		}
	}
}

func TestSecurityIngestNewOutboundCap(t *testing.T) {
	ctx, d, s, host := newIngestHost(t)
	salt := saltID(t, ctx, d, host)
	learnedHost(t, ctx, d, s, host, salt)
	connectionsLearned(t, ctx, d, host)
	var peers []map[string]any
	for i := range maxNewOutboundEvents + 5 {
		peers = append(peers, peer("p", "93.184.216.34", 1000+i, 40000))
	}
	if _, err := s.Ingest(ctx, host, report(salt, conns(peers...))); err != nil {
		t.Fatal(err)
	}
	n := 0
	for k := range openEvents(t, ctx, d, host) {
		if strings.HasPrefix(k, "out:") {
			n++
		}
	}
	if n != maxNewOutboundEvents {
		t.Fatalf("%d new_outbound events, want %d", n, maxNewOutboundEvents)
	}
}

func TestSecurityIngestConnectionsRejects(t *testing.T) {
	ctx, d, s, host := newIngestHost(t)
	salt := saltID(t, ctx, d, host)
	p := func(change func(map[string]any)) map[string]any {
		c := peer("curl", "93.184.216.34", 443, 40000)
		change(c)
		return c
	}
	bad := map[string]reportOpt{
		"udp":             conns(p(func(c map[string]any) { c["proto"] = "udp" })),
		"zero rport":      conns(p(func(c map[string]any) { c["rport"] = 0 })),
		"big lport":       conns(p(func(c map[string]any) { c["lport"] = 70000 })),
		"bad address":     conns(p(func(c map[string]any) { c["raddr"] = "example.com" })),
		"relative exe":    conns(p(func(c map[string]any) { c["exe"] = "bin/curl" })),
		"negative count":  conns(p(func(c map[string]any) { c["count"] = -1 })),
		"NUL in comm":     conns(p(func(c map[string]any) { c["comm"] = "c\x00url" })),
		"negative total":  with(CollectorConnections, map[string]any{"total": -1, "peers": []any{}}, ""),
		"negative stuck":  with(CollectorProcesses, map[string]any{"total": 1, "stuck": -1}, ""),
		"plain user name": with(CollectorProcesses, map[string]any{"total": 1, "high_mem": []map[string]any{{"comm": "java", "rss_mb": 2048, "user": "alice"}}}, ""),
		"relative hm exe": with(CollectorProcesses, map[string]any{"total": 1, "high_mem": []map[string]any{{"comm": "java", "exe": "java", "rss_mb": 2048}}}, ""),
		"negative rss":    with(CollectorProcesses, map[string]any{"total": 1, "high_mem": []map[string]any{{"comm": "java", "rss_mb": -1}}}, ""),
		"bad config mode": with(CollectorConfigs, []map[string]any{{"path": "/etc/hosts", "sha256": testSHA, "mode": "0\x00644"}}, ""),
	}
	many := make([]map[string]any, maxSecurityPeers+1)
	for i := range many {
		many[i] = peer("curl", "93.184.216.34", 443, 40000)
	}
	bad["too many peers"] = conns(many...)
	hm := make([]map[string]any, maxSecurityHighMem+1)
	for i := range hm {
		hm[i] = map[string]any{"comm": "java", "rss_mb": 2048}
	}
	bad["too many high_mem"] = with(CollectorProcesses, map[string]any{"total": 1, "high_mem": hm}, "")
	for name, opt := range bad {
		var verr *SecurityValidationError
		if _, err := s.Ingest(ctx, host, report(salt, opt)); !errors.As(err, &verr) {
			t.Errorf("%s: err %v, want a validation error", name, err)
		}
	}
}

func TestSecurityIngestConnectionsLateCollector(t *testing.T) {
	ctx, d, s, host := newIngestHost(t)
	salt := saltID(t, ctx, d, host)
	learnedHost(t, ctx, d, s, host, salt)
	ov := overview(t, ctx, s, host)
	c := ov.Latest.Checks[CollectorConnections]
	if c.Status != security.CollectorUnsupported || c.Reason != "update the PatchMon agent to use this check" {
		t.Fatalf("late check: %+v", c)
	}
	if slices.Contains(factorCodes(t, ctx, d, host), security.CodeCoverageGap) {
		t.Fatal("a check the agent is too old for is not a coverage gap")
	}
}

func TestBaselineEntryNewOutbound(t *testing.T) {
	kind, key, err := baselineEntry(db.HostSecurityEvent{Type: "new_outbound", Evidence: []byte(`{"key":"anything","comm":"NC.exe","port":4444}`)})
	if err != nil || kind != "outbound" || key != "nc:4444" {
		t.Fatalf("%s %s %v", kind, key, err)
	}
	for name, ev := range map[string]string{"no port": `{"comm":"nc"}`, "big port": `{"comm":"nc","port":70000}`, "not json": `{`} {
		if _, _, err := baselineEntry(db.HostSecurityEvent{Type: "new_outbound", Evidence: []byte(ev)}); !errors.Is(err, ErrSecurityNotAcceptable) {
			t.Errorf("%s: err %v", name, err)
		}
	}
	for _, typ := range []string{"attacker_contact", "config_world_writable"} {
		if _, _, err := baselineEntry(db.HostSecurityEvent{Type: typ, Evidence: []byte(`{"ip":"203.0.113.1","path":"/etc/hosts","port":1}`)}); !errors.Is(err, ErrSecurityNotAcceptable) {
			t.Errorf("%s accepted", typ)
		}
	}
}

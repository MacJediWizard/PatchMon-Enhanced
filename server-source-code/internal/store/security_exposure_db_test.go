package store

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/PatchMon/PatchMon/server-source-code/internal/database"
	"github.com/PatchMon/PatchMon/server-source-code/internal/db"
	"github.com/PatchMon/PatchMon/server-source-code/internal/pgtest"
	"github.com/PatchMon/PatchMon/server-source-code/internal/pgtime"
	"github.com/PatchMon/PatchMon/server-source-code/internal/security"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

type storedListener struct {
	proto, addr, proc, pkg string
	port                   int32
	libs                   []string
}

func storedListeners(t *testing.T, ctx context.Context, d *database.DB, host string) []storedListener {
	t.Helper()
	rows, err := d.Queries.ListHostSecurityListeners(ctx, host)
	if err != nil {
		t.Fatal(err)
	}
	out := []storedListener{}
	for _, r := range rows {
		out = append(out, storedListener{proto: r.Proto, addr: r.Addr, port: r.Port, proc: r.Proc, pkg: r.Pkg, libs: r.LibPkgs})
	}
	return out
}

func listenersOpt(ls ...map[string]any) reportOpt {
	if ls == nil {
		ls = []map[string]any{}
	}
	return with(CollectorListeners, ls, "")
}

func failedListeners(r *SecurityReport) {
	r.Collectors[CollectorListeners] = SecurityCollectorResult{Status: "error", Reason: "ss failed"}
}

func TestSyncHostSecurityListeners(t *testing.T) {
	ctx, d, s, host := newIngestHost(t)
	salt := saltID(t, ctx, d, host)
	mustIngest(t, ctx, s, host, report(salt, listenersOpt(
		map[string]any{"proto": "tcp", "addr": "0.0.0.0", "port": 22, "proc": "sshd", "pkg": "openssh-server"},
		map[string]any{"proto": "tcp", "addr": "127.0.0.1", "port": 5432, "proc": "postgres", "pkg": "postgresql",
			"lib_pkgs": []string{"openssl", "openssl", "", "libc6"}},
		// The same socket twice is stored once.
		map[string]any{"proto": "tcp", "addr": "0.0.0.0", "port": 22, "proc": "sshd", "pkg": "openssh-server"},
	)))
	got := storedListeners(t, ctx, d, host)
	if len(got) != 2 {
		t.Fatalf("rows %+v", got)
	}
	var pg storedListener
	for _, l := range got {
		if l.port == 5432 {
			pg = l
		}
	}
	if pg.addr != "127.0.0.1" || pg.pkg != "postgresql" || !slices.Equal(pg.libs, []string{"openssl", "libc6"}) {
		t.Fatalf("postgres row %+v", pg)
	}

	// A full report replaces the set.
	mustIngest(t, ctx, s, host, report(salt, listenersOpt(
		map[string]any{"proto": "tcp", "addr": "0.0.0.0", "port": 22, "proc": "sshd", "pkg": "openssh-server"},
	)))
	if got := storedListeners(t, ctx, d, host); len(got) != 1 || got[0].port != 22 || len(got[0].libs) != 0 {
		t.Fatalf("after replace %+v", got)
	}
	// An empty list clears it.
	mustIngest(t, ctx, s, host, report(salt, listenersOpt()))
	if got := storedListeners(t, ctx, d, host); len(got) != 0 {
		t.Fatalf("after empty %+v", got)
	}
}

func TestListenerAddrValidated(t *testing.T) {
	ctx, d, s, host := newIngestHost(t)
	salt := saltID(t, ctx, d, host)
	mustIngest(t, ctx, s, host, report(salt, listenersOpt(
		map[string]any{"proto": "tcp", "addr": "*", "port": 80, "proc": "nginx", "pkg": "nginx"},
		map[string]any{"proto": "tcp", "addr": "::ffff:10.0.0.9", "port": 81, "proc": "app"},
		map[string]any{"proto": "tcp", "addr": "not an address", "port": 82, "proc": "odd"},
		map[string]any{"proto": "udp", "addr": "::", "port": 53, "proc": "dnsmasq"},
	)))
	want := map[int32]string{80: "", 81: "10.0.0.9", 82: "", 53: "::"}
	got := storedListeners(t, ctx, d, host)
	if len(got) != len(want) {
		t.Fatalf("rows %+v", got)
	}
	for _, l := range got {
		if w, ok := want[l.port]; !ok || l.addr != w {
			t.Errorf("port %d addr %q, want %q", l.port, l.addr, w)
		}
	}
	// A NUL in the address rejects the report.
	if _, err := s.Ingest(ctx, host, report(salt, listenersOpt(
		map[string]any{"proto": "tcp", "addr": "10.0.0.1\x00", "port": 80, "proc": "nginx"},
	))); err == nil {
		t.Fatal("NUL in a listener address must be rejected")
	}
}

func TestListenerRowsSurviveOneFailedReport(t *testing.T) {
	ctx, d, s, host := newIngestHost(t)
	salt := saltID(t, ctx, d, host)
	mustIngest(t, ctx, s, host, report(salt))
	if n := len(storedListeners(t, ctx, d, host)); n != 1 {
		t.Fatalf("rows after ok report: %d", n)
	}
	mustIngest(t, ctx, s, host, report(salt, failedListeners))
	if n := len(storedListeners(t, ctx, d, host)); n != 1 {
		t.Fatalf("one failed report must keep the rows: %d", n)
	}
	mustIngest(t, ctx, s, host, report(salt, failedListeners))
	if n := len(storedListeners(t, ctx, d, host)); n != 0 {
		t.Fatalf("two failed reports in a row must drop the rows: %d", n)
	}
	// An ok report in between resets the count.
	mustIngest(t, ctx, s, host, report(salt))
	mustIngest(t, ctx, s, host, report(salt, failedListeners))
	mustIngest(t, ctx, s, host, report(salt))
	mustIngest(t, ctx, s, host, report(salt, failedListeners))
	if n := len(storedListeners(t, ctx, d, host)); n != 1 {
		t.Fatalf("failures separated by an ok report must not drop the rows: %d", n)
	}

	// Turning the check off clears the stored set.
	all := map[string]bool{}
	for _, c := range SecurityCollectors {
		all[c] = c != CollectorListeners
	}
	if err := s.UpdateSettings(ctx, host, SecuritySettings{Enabled: true, Collectors: all}); err != nil {
		t.Fatal(err)
	}
	mustIngest(t, ctx, s, host, report(salt))
	if n := len(storedListeners(t, ctx, d, host)); n != 0 {
		t.Fatalf("disabled listeners check must clear the rows: %d", n)
	}
}

type storedPeer struct {
	exe, comm, raddr string
	rport            int32
}

func storedPeers(t *testing.T, ctx context.Context, d *database.DB, host string) []storedPeer {
	t.Helper()
	rows, err := d.Raw(ctx, `SELECT exe, comm, raddr, rport FROM host_security_peers WHERE host_id = $1 ORDER BY exe, raddr, rport`, host)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	out := []storedPeer{}
	for rows.Next() {
		var p storedPeer
		if err := rows.Scan(&p.exe, &p.comm, &p.raddr, &p.rport); err != nil {
			t.Fatal(err)
		}
		out = append(out, p)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

func TestUpsertHostSecurityPeersAndPrune(t *testing.T) {
	ctx, d, s, host := newIngestHost(t)
	salt := saltID(t, ctx, d, host)
	noExe := peer("ghost", "10.1.0.9", 443, 40010)
	delete(noExe, "exe")
	mustIngest(t, ctx, s, host, report(salt, conns(
		peer("curl", "10.1.0.5", 443, 40001),
		peer("curl", "10.1.0.5", 443, 40002), // same destination again
		peer("psql", "10.1.0.6", 5432, 40003),
		peer("lo", "127.0.0.1", 8080, 40004), // loopback is not outbound
		noExe,
	)))
	got := storedPeers(t, ctx, d, host)
	want := []storedPeer{{"/usr/bin/curl", "curl", "10.1.0.5", 443}, {"/usr/bin/psql", "psql", "10.1.0.6", 5432}}
	if !slices.Equal(got, want) {
		t.Fatalf("peers %+v, want %+v", got, want)
	}

	// Rows older than 30 days are pruned; fresh ones stay.
	if _, err := d.Exec(ctx, `UPDATE host_security_peers SET last_seen = now() - interval '31 days' WHERE host_id = $1 AND exe = '/usr/bin/psql'`, host); err != nil {
		t.Fatal(err)
	}
	if n, err := d.Queries.DeleteOldHostSecurityPeers(ctx); err != nil || n < 1 {
		t.Fatalf("prune: %d %v", n, err)
	}
	if got := storedPeers(t, ctx, d, host); len(got) != 1 || got[0].exe != "/usr/bin/curl" {
		t.Fatalf("after prune %+v", got)
	}

	// Turning the connections check off clears the rows.
	all := map[string]bool{}
	for _, c := range SecurityCollectors {
		all[c] = c != CollectorConnections
	}
	if err := s.UpdateSettings(ctx, host, SecuritySettings{Enabled: true, Collectors: all}); err != nil {
		t.Fatal(err)
	}
	mustIngest(t, ctx, s, host, report(salt))
	if got := storedPeers(t, ctx, d, host); len(got) != 0 {
		t.Fatalf("disabled connections check must clear the peers: %+v", got)
	}
}

func TestIngestPeerPkgFromAgent(t *testing.T) {
	ctx, d, s, host := newIngestHost(t)
	salt := saltID(t, ctx, d, host)
	learnedHost(t, ctx, d, s, host, salt)
	mustIngest(t, ctx, s, host, report(salt, conns(peer("curl", "93.184.216.34", 443, 40000))))
	connectionsLearned(t, ctx, d, host)

	p := peer("nc", "93.184.216.34", 4444, 40003)
	p["pkg"] = "netcat-openbsd"
	mustIngest(t, ctx, s, host, report(salt, conns(p)))
	_, ev := eventEvidence(t, ctx, d, host, "out:"+host+":nc:4444")
	if ev["pkg"] != "netcat-openbsd" || ev["exe"] != "/usr/bin/nc" {
		t.Fatalf("evidence %v", ev)
	}
	if _, ok := ev["pkg_updated"]; ok {
		t.Fatalf("no package update was seen: %v", ev)
	}
	// An older agent sends no pkg: the key stays out of the evidence.
	mustIngest(t, ctx, s, host, report(salt, conns(peer("socat", "93.184.216.34", 4445, 40004))))
	if _, ev := eventEvidence(t, ctx, d, host, "out:"+host+":socat:4445"); ev["pkg"] != nil {
		t.Fatalf("evidence %v", ev)
	}
}

func TestIngestAnnotatesPkgUpdated(t *testing.T) {
	ctx, d, s, host := newIngestHost(t)
	salt := saltID(t, ctx, d, host)
	learnedHost(t, ctx, d, s, host, salt)
	mustIngest(t, ctx, s, host, report(salt, conns(peer("curl", "93.184.216.34", 443, 40000))))
	connectionsLearned(t, ctx, d, host)

	// The package that owns a watched config changed in this report window,
	// but nothing shows it wrote sshd_config: the package is not taken as
	// updated, so the new connection is not marked.
	changed := time.Now().UTC()
	p := peer("nc", "93.184.216.34", 4444, 40003)
	p["pkg"] = "openssh-server"
	rep := report(salt, conns(p), with(CollectorConfigs, []map[string]any{
		{"path": "/etc/ssh/sshd_config", "sha256": sha('c'), "pkg": "openssh-server", "pkg_changed_at": changed},
	}, ""))
	rep.CollectedAt = changed.Add(time.Second)
	mustIngest(t, ctx, s, host, rep)
	if _, ev := eventEvidence(t, ctx, d, host, "out:"+host+":nc:4444"); ev["pkg_updated"] != nil {
		t.Fatalf("an unproven change marked the connection: %v", ev)
	}

	// The audit log now shows the package wrote it: the connection is marked.
	rep = report(salt, conns(p), with(CollectorConfigs, []map[string]any{
		{"path": "/etc/ssh/sshd_config", "sha256": sha('b'), "pkg": "openssh-server", "pkg_changed_at": changed},
	}, ""), pkgWrote("/etc/ssh/sshd_config"))
	rep.CollectedAt = changed.Add(2 * time.Second)
	mustIngest(t, ctx, s, host, rep)
	if _, ev := eventEvidence(t, ctx, d, host, "out:"+host+":nc:4444"); ev["pkg_updated"] != true {
		t.Fatalf("evidence %v", ev)
	}

	// F7: the next report rewrites the evidence; the flag must survive it.
	var before string
	if err := d.RawQueryRow(ctx, `SELECT count::text FROM host_security_events WHERE host_id = $1 AND condition_key = $2`, host, "out:"+host+":nc:4444").Scan(&before); err != nil {
		t.Fatal(err)
	}
	rep2 := report(salt, conns(p), with(CollectorConfigs, []map[string]any{
		{"path": "/etc/ssh/sshd_config", "sha256": sha('b'), "pkg": "openssh-server", "pkg_changed_at": changed},
	}, ""))
	rep2.CollectedAt = changed.Add(time.Minute)
	mustIngest(t, ctx, s, host, rep2)
	var after string
	if err := d.RawQueryRow(ctx, `SELECT count::text FROM host_security_events WHERE host_id = $1 AND condition_key = $2`, host, "out:"+host+":nc:4444").Scan(&after); err != nil {
		t.Fatal(err)
	}
	if after == before {
		t.Fatal("the second report did not bump the event, so the test proves nothing")
	}
	if _, ev := eventEvidence(t, ctx, d, host, "out:"+host+":nc:4444"); ev["pkg_updated"] != true {
		t.Fatalf("flag lost on the second report: %v", ev)
	}

	// A later report outside the window, with the config unchanged and no
	// package change, still keeps the flag.
	rep3 := report(salt, conns(p), with(CollectorConfigs, []map[string]any{
		{"path": "/etc/ssh/sshd_config", "sha256": sha('b'), "pkg": "openssh-server", "pkg_changed_at": changed.Add(-72 * time.Hour)},
	}, ""))
	rep3.CollectedAt = changed.Add(2 * time.Minute)
	mustIngest(t, ctx, s, host, rep3)
	if _, ev := eventEvidence(t, ctx, d, host, "out:"+host+":nc:4444"); ev["pkg_updated"] != true {
		t.Fatalf("flag lost outside the window: %v", ev)
	}
}

func TestIngestPkgUpdatedNotAddedToOldEvent(t *testing.T) {
	ctx, d, s, host := newIngestHost(t)
	salt := saltID(t, ctx, d, host)
	learnedHost(t, ctx, d, s, host, salt)
	mustIngest(t, ctx, s, host, report(salt, conns(peer("curl", "93.184.216.34", 443, 40000))))
	connectionsLearned(t, ctx, d, host)

	// Monday: the connection opens with no package change.
	p := peer("nc", "93.184.216.34", 4444, 40003)
	p["pkg"] = "openssh-server"
	mustIngest(t, ctx, s, host, report(salt, conns(p)))
	key := "out:" + host + ":nc:4444"
	if _, err := d.Exec(ctx, `UPDATE host_security_events SET first_seen = now() - interval '3 days' WHERE host_id = $1 AND condition_key = $2`, host, key); err != nil {
		t.Fatal(err)
	}

	// Friday: the package updates; the open event is sent again.
	changed := time.Now().UTC()
	rep := report(salt, conns(p), with(CollectorConfigs, []map[string]any{
		{"path": "/etc/ssh/sshd_config", "sha256": sha('b'), "pkg": "openssh-server", "pkg_changed_at": changed},
	}, ""))
	rep.CollectedAt = changed.Add(time.Second)
	mustIngest(t, ctx, s, host, rep)
	if _, ev := eventEvidence(t, ctx, d, host, key); ev["pkg_updated"] != nil {
		t.Fatalf("a 3-day-old event gained pkg_updated: %v", ev)
	}
	row, err := d.Queries.GetOpenHostSecurityEventByKey(ctx, db.GetOpenHostSecurityEventByKeyParams{HostID: host, ConditionKey: key})
	if err != nil {
		t.Fatal(err)
	}
	c, err := s.EventContext(ctx, host, row.ID)
	if err != nil {
		t.Fatal(err)
	}
	if slices.Contains(factCodes(c.Facts), "pkg_updated") || c.MaxVerdict != verdictInvestigate {
		t.Fatalf("facts %v max %s", factCodes(c.Facts), c.MaxVerdict)
	}
}

func insertPeerHost(t *testing.T, ctx context.Context, d *database.DB, name, ip, ifaces string, watchdog bool) string {
	t.Helper()
	id := "peer-" + uuid.NewString()
	if _, err := d.Exec(ctx, `INSERT INTO hosts (id, friendly_name, os_type, os_version, updated_at, api_id, api_key, ip, network_interfaces, security_enabled)
		VALUES ($1, $2, 'linux', '1', now(), $1, $1, NULLIF($3, ''), NULLIF($4, '')::jsonb, $5)`, id, name, ip, ifaces, watchdog); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(ctx, `DELETE FROM hosts WHERE id = $1`, id) })
	return id
}

func TestFindHostsByAddressInterfaces(t *testing.T) {
	ctx := context.Background()
	d := pgtest.Open(t)
	addr := "10.250.77.1"
	byIP := insertPeerHost(t, ctx, d, "by-ip", addr, "", true)
	byIface := insertPeerHost(t, ctx, d, "by-iface", "192.0.2.1", `[{"name":"eth1","addresses":[{"address":"`+addr+`"}]}]`, false)
	insertPeerHost(t, ctx, d, "object-ifaces", "", `{"addresses":[{"address":"`+addr+`"}]}`, false)
	insertPeerHost(t, ctx, d, "bad-addresses", "", `[{"addresses":"`+addr+`"}]`, false)
	rows, err := d.Queries.FindHostsByAddress(ctx, addr)
	if err != nil {
		t.Fatal(err)
	}
	ids := []string{}
	for _, r := range rows {
		ids = append(ids, r.ID)
	}
	slices.Sort(ids)
	want := []string{byIP, byIface}
	slices.Sort(want)
	if !slices.Equal(ids, want) {
		t.Fatalf("matches %v, want %v", ids, want)
	}
}

func TestEventContextLoads(t *testing.T) {
	ctx, d, s, host := newIngestHost(t)
	far := insertPeerHost(t, ctx, d, "db-server", "10.250.88.2", "", true)
	if _, err := d.Exec(ctx, `INSERT INTO host_security_listeners (host_id, proto, addr, port, proc, pkg) VALUES ($1, 'tcp', '0.0.0.0', 5432, 'postgres', 'postgresql')`, far); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(ctx, `INSERT INTO host_security_peers (host_id, exe, comm, raddr, rport) VALUES ($1, '/usr/bin/psql', 'psql', '10.250.88.2', 5432)`, host); err != nil {
		t.Fatal(err)
	}
	id := addEvent(t, d, host, "new_outbound", `{"ip":"10.250.88.2","port":5432,"proto":"tcp","comm":"psql","exe":"/usr/bin/psql","key":"psql:5432","count":1}`, time.Now().UTC())

	c, err := s.EventContext(ctx, host, id)
	if err != nil {
		t.Fatal(err)
	}
	if !c.Eligible || !c.HintEligible || c.Digest == "" {
		t.Fatalf("context %+v", c)
	}
	if c.FarHost == nil || c.FarHost.Status != "monitored" || c.FarHost.HostID != far || c.FarHost.HostName != "db-server" {
		t.Fatalf("far host %+v", c.FarHost)
	}
	codes := factCodes(c.Facts)
	for _, want := range []string{"far_host", "far_listener"} {
		if !slices.Contains(codes, want) {
			t.Fatalf("facts %v missing %s", codes, want)
		}
	}
	if c.Event().ID != id {
		t.Fatalf("event %+v", c.Event())
	}
	// Same digest when nothing changed.
	again, err := s.EventContext(ctx, host, id)
	if err != nil || again.Digest != c.Digest {
		t.Fatalf("digest changed: %v", err)
	}

	// Another host cannot load it.
	other := insertPeerHost(t, ctx, d, "other", "", "", true)
	if _, err := s.EventContext(ctx, other, id); !errors.Is(err, ErrSecurityNotFound) {
		t.Fatalf("other host: %v", err)
	}
	// A resolved event has no facts and no hint.
	if _, err := d.Exec(ctx, `UPDATE host_security_events SET resolved_at = now() WHERE id = $1`, id); err != nil {
		t.Fatal(err)
	}
	c, err = s.EventContext(ctx, host, id)
	if err != nil || c.Eligible || c.HintEligible || len(c.Facts) != 0 {
		t.Fatalf("resolved: %+v %v", c, err)
	}
	// A persistence type gets facts but no hint.
	unit := addEvent(t, d, host, "unit_change", `{"path":"/etc/systemd/system/x.service","sha256":"`+testSHA+`"}`, time.Now().UTC())
	c, err = s.EventContext(ctx, host, unit)
	if err != nil || !c.Eligible || c.HintEligible {
		t.Fatalf("unit: %+v %v", c, err)
	}
}

func TestEventContextSharedBridgeAddress(t *testing.T) {
	ctx, d, s, host := newIngestHost(t)
	bridge := `[{"name":"docker0","addresses":[{"address":"172.17.0.1"}]}]`
	if _, err := d.Exec(ctx, `UPDATE hosts SET network_interfaces = $2::jsonb WHERE id = $1`, host, bridge); err != nil {
		t.Fatal(err)
	}
	other := insertPeerHost(t, ctx, d, "other-docker", "10.250.99.9", bridge, true)
	addListenerRow(t, ctx, d, other, "0.0.0.0", 5432, "postgres", "postgresql", nil)
	if _, err := d.Exec(ctx, `INSERT INTO host_security_peers (host_id, exe, comm, raddr, rport) VALUES ($1, '/usr/bin/psql', 'psql', '172.17.0.1', 6432)`, host); err != nil {
		t.Fatal(err)
	}
	id := addEvent(t, d, host, "new_outbound", `{"ip":"172.17.0.1","port":5432,"proto":"tcp","comm":"psql","exe":"/usr/bin/psql","key":"psql:5432","count":1}`, time.Now().UTC())
	c, err := s.EventContext(ctx, host, id)
	if err != nil {
		t.Fatal(err)
	}
	codes := factCodes(c.Facts)
	if c.FarHost == nil || c.FarHost.Status != "ambiguous" || c.FarHost.Matches != 2 || slices.Contains(codes, "far_host") || slices.Contains(codes, "far_listener") {
		t.Fatalf("far %+v codes %v", c.FarHost, codes)
	}
	if c.MaxVerdict != verdictInvestigate {
		t.Fatalf("max verdict %s", c.MaxVerdict)
	}
}

// addPending adds a pending update for a package on a host.
func addPending(t *testing.T, ctx context.Context, d *database.DB, host, name string, sec bool, since *time.Time) {
	t.Helper()
	pkgID := uuid.NewString()
	if _, err := d.Exec(ctx, `INSERT INTO packages (id, name, created_at, updated_at) VALUES ($1, $2, now(), now()) ON CONFLICT (name) DO NOTHING`, pkgID, name); err != nil {
		t.Fatal(err)
	}
	if err := d.RawQueryRow(ctx, `SELECT id FROM packages WHERE name = $1`, name).Scan(&pkgID); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(ctx, `INSERT INTO host_packages (id, host_id, package_id, current_version, available_version, needs_update, is_security_update)
		VALUES ($1, $2, $3, '1.0', '1.1', true, $4)`, uuid.NewString(), host, pkgID, sec); err != nil {
		t.Fatal(err)
	}
	if since != nil {
		if _, err := d.Exec(ctx, `INSERT INTO host_package_pending_since (host_id, package_id, is_security, first_seen_pending) VALUES ($1, $2, $3, $4)`,
			host, pkgID, sec, pgtime.From(*since)); err != nil {
			t.Fatal(err)
		}
	}
}

func addListenerRow(t *testing.T, ctx context.Context, d *database.DB, host, addr string, port int, proc, pkg string, libs []string) {
	t.Helper()
	if libs == nil {
		libs = []string{}
	}
	if _, err := d.Exec(ctx, `INSERT INTO host_security_listeners (host_id, proto, addr, port, proc, pkg, lib_pkgs) VALUES ($1, 'tcp', $2, $3, $4, $5, $6)`,
		host, addr, port, proc, pkg, libs); err != nil {
		t.Fatal(err)
	}
}

func TestHostPatchPriorityQuery(t *testing.T) {
	ctx, d, s, host := newIngestHost(t)
	old := time.Now().UTC().Add(-72 * time.Hour)
	addListenerRow(t, ctx, d, host, "0.0.0.0", 443, "nginx", "nginx", []string{"openssl"})
	addListenerRow(t, ctx, d, host, "127.0.0.1", 5432, "postgres", "postgresql", nil)
	addPending(t, ctx, d, host, "nginx", true, &old)
	addPending(t, ctx, d, host, "openssl", false, nil)
	addPending(t, ctx, d, host, "postgresql", true, nil)
	addPending(t, ctx, d, host, "vim", false, nil)

	p, err := s.HostPatchPriority(ctx, host)
	if err != nil {
		t.Fatal(err)
	}
	if !p.ExposureKnown || p.ExposureNote != "" || len(p.Items) != 4 || p.Digest == "" {
		t.Fatalf("priority %+v", p)
	}
	want := []struct {
		pkg  string
		tier security.Exposure
	}{
		{"nginx", security.TierExposedSecurity}, {"openssl", security.TierExposed},
		{"postgresql", security.TierLocalOnly}, {"vim", security.TierNoListenerLinked},
	}
	for i, w := range want {
		if p.Items[i].Package != w.pkg || p.Items[i].Tier != w.tier {
			t.Fatalf("item %d %+v, want %s %s", i, p.Items[i], w.pkg, w.tier)
		}
	}
	if p.Items[0].PendingSince == nil || p.Items[1].Via != "library" || p.Counts["exposed_security"] != 1 {
		t.Fatalf("details %+v %v", p.Items[:2], p.Counts)
	}

	// Watchdog off: exposure unknown.
	if _, err := d.Exec(ctx, `UPDATE hosts SET security_enabled = false WHERE id = $1`, host); err != nil {
		t.Fatal(err)
	}
	p, err = s.HostPatchPriority(ctx, host)
	if err != nil || p.ExposureKnown || p.ExposureNote != ExposureWatchdogOff || p.Items[0].Tier != security.TierUnknown {
		t.Fatalf("watchdog off %+v %v", p, err)
	}
	if _, err := s.HostPatchPriority(ctx, "no-such-host"); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatalf("missing host: %v", err)
	}
}

func TestFleetPatchPriorityQuery(t *testing.T) {
	ctx := context.Background()
	d := pgtest.OpenEmpty(t)
	s := NewSecurityStore(d)
	mk := func(id, name, osType string, watchdog bool) {
		if _, err := d.Exec(ctx, `INSERT INTO hosts (id, friendly_name, os_type, os_version, updated_at, api_id, api_key, security_enabled)
			VALUES ($1, $2, $3, '1', now(), $1, $1, $4)`, id, name, osType, watchdog); err != nil {
			t.Fatal(err)
		}
	}
	mk("a", "alpha", "linux", true)
	mk("b", "bravo", "linux", true)
	mk("w", "win", "windows", true)
	mk("off", "off", "linux", false)
	mk("quiet", "quiet", "linux", true)
	addListenerRow(t, ctx, d, "a", "0.0.0.0", 443, "nginx", "nginx", nil)
	addListenerRow(t, ctx, d, "a", "::", 443, "nginx", "nginx", nil)
	addListenerRow(t, ctx, d, "b", "127.0.0.1", 6379, "redis-server", "redis", nil)
	addListenerRow(t, ctx, d, "b", "0.0.0.0", 8080, "app", "app", []string{"libcurl4"})
	addListenerRow(t, ctx, d, "w", "0.0.0.0", 443, "nginx", "nginx", nil)
	addListenerRow(t, ctx, d, "off", "0.0.0.0", 443, "nginx", "nginx", nil)
	addPending(t, ctx, d, "a", "nginx", true, nil)
	addPending(t, ctx, d, "a", "vim", true, nil) // no listener: not in the fleet list
	addPending(t, ctx, d, "b", "redis", false, nil)
	addPending(t, ctx, d, "b", "libcurl4", false, nil)
	addPending(t, ctx, d, "b", "linux-image-6.8.0-50-generic", true, nil)
	addPending(t, ctx, d, "w", "nginx", true, nil)
	addPending(t, ctx, d, "off", "nginx", true, nil)

	f, err := s.FleetPatchPriority(ctx, 0)
	if err != nil {
		t.Fatal(err)
	}
	got := []string{}
	for _, it := range f.Items {
		got = append(got, it.HostID+":"+it.Package+":"+string(it.Tier))
	}
	want := []string{
		"a:nginx:exposed_security",
		"b:libcurl4:exposed",
		"b:linux-image-6.8.0-50-generic:kernel_or_library",
		"b:redis:local_only",
	}
	if !slices.Equal(got, want) {
		t.Fatalf("items %v, want %v", got, want)
	}
	if f.Items[0].Rank != 1 || f.Items[0].HostName != "alpha" || len(f.Items[0].Ports) != 1 {
		t.Fatalf("first %+v", f.Items[0])
	}
	if f.Counts["exposed_security"] != 1 || f.Counts["local_only"] != 1 {
		t.Fatalf("counts %v", f.Counts)
	}
	if f.HostsWithoutListeners < 1 {
		t.Fatalf("hosts without listeners %d", f.HostsWithoutListeners)
	}
	f, err = s.FleetPatchPriority(ctx, 2)
	if err != nil || len(f.Items) != 2 || f.Items[1].Rank != 2 {
		t.Fatalf("limit: %+v %v", f, err)
	}
}

func insertRun(t *testing.T, ctx context.Context, d *database.DB, id, feature, status, subjectType, subjectID, digest string, at time.Time) {
	t.Helper()
	if err := d.Queries.InsertAIRun(ctx, db.InsertAIRunParams{
		ID: id, Feature: feature, Status: status, Provider: "openai", Model: "m",
		SubjectType: &subjectType, SubjectID: &subjectID, Output: []byte(`{"verdict":"investigate"}`),
		CreatedAt: pgtime.From(at), InputDigest: digest,
	}); err != nil {
		t.Fatal(err)
	}
}

func TestLatestAIRunForSubject(t *testing.T) {
	ctx := context.Background()
	d := pgtest.OpenEmpty(t)
	s := NewAIInsightsStore(d)
	now := time.Now().UTC()
	insertRun(t, ctx, d, "r1", "accept_hint", "ok", "event", "e1", "d1", now.Add(-2*time.Hour))
	insertRun(t, ctx, d, "r2", "accept_hint", "failed", "event", "e1", "d2", now.Add(-time.Hour))
	insertRun(t, ctx, d, "r3", "accept_hint", "ok", "event", "e2", "d3", now)
	insertRun(t, ctx, d, "r4", "patch_priority", "ok", "event", "e1", "d4", now)

	r, err := s.LatestRun(ctx, "accept_hint", "event", "e1")
	if err != nil || r == nil || r.ID != "r2" || r.Status != "failed" {
		t.Fatalf("latest %+v %v", r, err)
	}
	if r, err := s.LatestRun(ctx, "accept_hint", "event", "none"); err != nil || r != nil {
		t.Fatalf("none %+v %v", r, err)
	}
	if r, err := s.LatestRun(ctx, "patch_priority", "host", "e1"); err != nil || r != nil {
		t.Fatalf("subject type must match %+v %v", r, err)
	}
}

func TestAIRunInputDigestStored(t *testing.T) {
	ctx := context.Background()
	d := pgtest.OpenEmpty(t)
	s := NewAIInsightsStore(d)
	insertRun(t, ctx, d, "r1", "patch_priority", "ok", "host", "h1", "abc123", time.Now().UTC())
	r, err := s.LatestRun(ctx, "patch_priority", "host", "h1")
	if err != nil || r == nil || r.InputDigest != "abc123" {
		t.Fatalf("digest %+v %v", r, err)
	}
	// Runs saved without a digest store "".
	insertRun(t, ctx, d, "r2", "triage", "ok", "host", "h1", "", time.Now().UTC())
	var got string
	if err := d.RawQueryRow(ctx, `SELECT input_digest FROM ai_runs WHERE id = 'r2'`).Scan(&got); err != nil || got != "" {
		t.Fatalf("empty digest %q %v", got, err)
	}
}

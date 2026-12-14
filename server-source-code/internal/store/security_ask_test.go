package store

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/PatchMon/PatchMon/server-source-code/internal/database"
	"github.com/PatchMon/PatchMon/server-source-code/internal/db"
	"github.com/PatchMon/PatchMon/server-source-code/internal/pgtest"
	"github.com/PatchMon/PatchMon/server-source-code/internal/security"
	"github.com/PatchMon/PatchMon/server-source-code/internal/security/askcat"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"
)

// askHost adds a watchdog host with a fresh security and package report.
func askHost(t *testing.T, d *database.DB, name string) string {
	t.Helper()
	ctx := context.Background()
	id := "ask-" + uuid.NewString()
	if _, err := d.Exec(ctx, `INSERT INTO hosts (id, friendly_name, os_type, os_version, updated_at, api_id, api_key, security_enabled, last_update)
		VALUES ($1, $2, 'linux', '1', now(), $1, $1, true, now())`, id, name); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(ctx, `DELETE FROM hosts WHERE id = $1`, id) })
	if _, err := d.Exec(ctx, `INSERT INTO host_security_state (host_id, last_report_at, sample_count, phase, posture)
		VALUES ($1, now(), 60, 'active', 'HEALTHY')
		ON CONFLICT (host_id) DO UPDATE SET last_report_at = now(), posture = 'HEALTHY'`, id); err != nil {
		t.Fatal(err)
	}
	return id
}

func sc(ids ...string) map[string]struct{} {
	m := map[string]struct{}{}
	for _, id := range ids {
		m[id] = struct{}{}
	}
	return m
}

func run(t *testing.T, d *database.DB, sql string, args ...any) {
	t.Helper()
	if _, err := d.Exec(context.Background(), sql, args...); err != nil {
		t.Fatalf("%s: %v", sql, err)
	}
}

// askPackage adds (or reuses) a package and a pending update for it on host.
func askPackage(t *testing.T, d *database.DB, host, name string, sec bool) {
	t.Helper()
	var pid string
	if err := d.RawQueryRow(context.Background(), `INSERT INTO packages (id, name, updated_at) VALUES ($1, $2, now())
		ON CONFLICT (name) DO UPDATE SET updated_at = now() RETURNING id`, uuid.NewString(), name).Scan(&pid); err != nil {
		t.Fatal(err)
	}
	run(t, d, `INSERT INTO host_packages (id, host_id, package_id, current_version, available_version, needs_update, is_security_update)
		VALUES ($1, $2, $3, '1.0', '1.1', true, $4)`, uuid.NewString(), host, pid, sec)
	run(t, d, `INSERT INTO host_package_pending_since (host_id, package_id, is_security) VALUES ($1, $2, $3)`, host, pid, sec)
}

// askSeed puts one of everything the catalogue reads on host.
func askSeed(t *testing.T, d *database.DB, host, pkg, ip string) {
	t.Helper()
	run(t, d, `INSERT INTO host_security_listeners (host_id, proto, addr, port, proc, pkg) VALUES
		($1, 'tcp', '0.0.0.0', 22, 'sshd', $2), ($1, 'tcp', '127.0.0.1', 3306, 'mysqld', '')`, host, pkg)
	run(t, d, `INSERT INTO host_security_peers (host_id, exe, comm, raddr, rport, last_seen) VALUES ($1, '/usr/sbin/sshd', 'sshd', '10.1.2.3', 443, now())`, host)
	for _, typ := range []string{"new_listener", "ssh_key_change", "unit_change", "setuid_change"} {
		addEvent(t, d, host, typ, `{"user":"u1","path":"/etc/x"}`, time.Now().UTC())
	}
	run(t, d, `INSERT INTO host_security_config_diffs (id, host_id, path, source, sha256_after, status, lines, added)
		VALUES ($1, $2, '/etc/ssh/sshd_config', 'config', 'abc', 'ok', '[{"op":"+","n":1,"text":"PermitRootLogin yes"}]', 1)`, uuid.NewString(), host)
	run(t, d, `INSERT INTO host_security_baseline_keys (host_id, kind, key) VALUES
		($1, 'ssh_key', 'root|SHA256:abc|'), ($1, 'module', 'nfx|P'), ($1, 'setuid', '/usr/bin/x@abcdef0123456789')`, host)
	askPackage(t, d, host, pkg, true)
	run(t, d, `INSERT INTO host_security_attack_ips (ip, host_id, last_seen, failures) VALUES ($1, $2, now(), 5)`, ip, host)
}

// askParams fills each required param of q with a sample value.
func askParams(q askcat.Query, host, pkg string) askcat.Params {
	p := askcat.Params{}
	for _, prm := range q.Params {
		if !prm.Required {
			continue
		}
		switch prm.Kind {
		case askcat.KindHost:
			p[prm.Name] = host
		case askcat.KindPort:
			p[prm.Name] = 22
		case askcat.KindProgram:
			p[prm.Name] = "sshd"
		case askcat.KindAddress:
			p[prm.Name] = "10.0.0.0/8"
		case askcat.KindPackage:
			p[prm.Name] = pkg
		case askcat.KindPath:
			p[prm.Name] = "/etc/ssh/sshd_config"
		case askcat.KindEnum:
			switch prm.Name {
			case "posture":
				p[prm.Name] = "HEALTHY"
			case "tier":
				p[prm.Name] = "exposed_security"
			case "flag":
				p[prm.Name] = "ssh_root_login"
			default:
				p[prm.Name] = prm.Values[0]
			}
		}
	}
	return p
}

func ask(t *testing.T, s *SecurityStore, id string, p askcat.Params, scope map[string]struct{}) *AskResult {
	t.Helper()
	res, err := s.RunAskQuery(context.Background(), id, p, scope, time.Now())
	if err != nil {
		t.Fatalf("%s %v: %v", id, p, err)
	}
	return res
}

func hostIDs(res *AskResult) []string {
	var out []string
	for _, r := range res.Rows {
		if v, ok := r["host_id"].(string); ok {
			out = append(out, v)
		}
		if v, ok := r["host_ids"].([]string); ok {
			out = append(out, v...)
		}
	}
	return out
}

func TestEveryCatalogueQueryHasRunner(t *testing.T) {
	ids := map[string]bool{}
	for _, q := range askcat.All() {
		ids[q.ID] = true
		if askRunners[q.ID] == nil {
			t.Errorf("%s: no runner", q.ID)
		}
	}
	for id := range askRunners {
		if !ids[id] {
			t.Errorf("runner %s not in catalogue", id)
		}
	}
}

func sameSet(t *testing.T, name string, got, want []string) {
	t.Helper()
	got, want = slices.Clone(got), slices.Clone(want)
	slices.Sort(got)
	slices.Sort(want)
	got, want = slices.Compact(got), slices.Compact(want)
	if !slices.Equal(got, want) {
		t.Errorf("%s:\n got %v\nwant %v", name, got, want)
	}
}

func TestEnumsMatchSources(t *testing.T) {
	types := []string{"salt_rotated"}
	for _, ts := range securityEventSources {
		types = append(types, ts...)
	}
	for _, a := range securityAnomalyEvents {
		types = append(types, a.eventType)
	}
	sameSet(t, "event types", askcat.EventTypeValues[1:], types)
	if n := len(askcat.EventTypeValues) - 1; n != 25 {
		t.Errorf("%d event types, want 25", n)
	}
	sameSet(t, "flags", askcat.FlagValues, security.ConfigFlagCodes())
	tiers := []security.Exposure{security.TierExposedSecurity, security.TierExposed, security.TierKernelOrLibrary,
		security.TierLocalOnly, security.TierNoListenerLinked, security.TierUnknown}
	var ts []string
	for _, x := range tiers {
		ts = append(ts, string(x))
	}
	sameSet(t, "tiers", askcat.TierValues, ts)
	sameSet(t, "postures", askcat.PostureValues, []string{security.PostureHealthy, security.PostureLow, security.PostureElevated,
		security.PostureHigh, security.PostureCritical, security.PostureLearning, security.PostureCalibrating,
		security.PostureStale, security.PostureUnsupported, PostureWaiting})
}

func TestAskScopeNeverReturnsOutOfScopeRows(t *testing.T) {
	d := pgtest.Open(t)
	s := NewSecurityStore(d)
	h1, h2 := askHost(t, d, "ask-web1"), askHost(t, d, "ask-web2")
	pkg := "askpkg-" + uuid.NewString()[:8]
	ip := "203.0.113.77"
	t.Cleanup(func() { _, _ = d.Exec(context.Background(), `DELETE FROM packages WHERE name = $1`, pkg) })
	askSeed(t, d, h1, pkg, ip)
	askSeed(t, d, h2, pkg, ip)
	inc := uuid.NewString()
	run(t, d, `INSERT INTO security_incidents (id, kind, indicator, host_ids) VALUES ($1, 'source_ip', $2, $3)`, inc, ip, []string{h1, h2})
	t.Cleanup(func() { _, _ = d.Exec(context.Background(), `DELETE FROM security_incidents WHERE id = $1`, inc) })

	sawH1 := 0
	for _, q := range askcat.All() {
		res := ask(t, s, q.ID, askParams(q, h1, pkg), sc(h1))
		ids := hostIDs(res)
		if slices.Contains(ids, h2) {
			t.Errorf("%s returned out-of-scope host: %v", q.ID, res.Rows)
		}
		if slices.Contains(ids, h1) {
			sawH1++
		}
		if res.HostsInScope != 1 {
			t.Errorf("%s: hosts in scope %d", q.ID, res.HostsInScope)
		}
	}
	if sawH1 < 15 {
		t.Errorf("only %d queries returned h1 rows; the seed does not exercise the runners", sawH1)
	}
}

func TestAskEmptyScopeReturnsNothing(t *testing.T) {
	d := pgtest.Open(t)
	s := NewSecurityStore(d)
	h := askHost(t, d, "ask-empty")
	for _, q := range askcat.All() {
		p := askParams(q, "", "x")
		if _, ok := p["host"]; ok {
			continue // a required host outside an empty scope is a 404, tested below
		}
		res := ask(t, s, q.ID, p, sc())
		if len(res.Rows) != 0 || res.HostsInScope != 0 || res.HostsChecked != 0 {
			t.Errorf("%s: %d rows, %d of %d", q.ID, len(res.Rows), res.HostsChecked, res.HostsInScope)
		}
	}
	if _, err := s.RunAskQuery(context.Background(), "ssh_keys_on_host", askcat.Params{"host": h}, sc(), time.Now()); !errors.Is(err, ErrAskHostNotFound) {
		t.Fatalf("err %v", err)
	}
}

func TestAskHostSelectorOutOfScope404(t *testing.T) {
	d := pgtest.Open(t)
	s := NewSecurityStore(d)
	h1, h2 := askHost(t, d, "ask-a"), askHost(t, d, "ask-b")
	ctx := context.Background()
	for _, host := range []string{h2, "ask-no-such-host"} {
		_, err := s.RunAskQuery(ctx, "events_open", askcat.Params{"host": host}, sc(h1), time.Now())
		if !errors.Is(err, ErrAskHostNotFound) {
			t.Errorf("%s: err %v", host, err)
		}
	}
	if _, err := s.RunAskQuery(ctx, "events_open", askcat.Params{"host": "ask-no-such-host"}, nil, time.Now()); !errors.Is(err, ErrAskHostNotFound) {
		t.Errorf("unknown host with full scope: err %v", err)
	}
	if _, err := s.RunAskQuery(ctx, "events_open", askcat.Params{"group": "ask-no-such-group"}, nil, time.Now()); !errors.Is(err, ErrAskHostNotFound) {
		t.Errorf("unknown group: err %v", err)
	}
	g := "ask-g-" + uuid.NewString()
	run(t, d, `INSERT INTO host_groups (id, name, updated_at) VALUES ($1, $1, now())`, g)
	t.Cleanup(func() { _, _ = d.Exec(ctx, `DELETE FROM host_groups WHERE id = $1`, g) })
	run(t, d, `INSERT INTO host_group_memberships (id, host_id, host_group_id) VALUES ($1, $2, $3)`, uuid.NewString(), h2, g)
	addEvent(t, d, h2, "new_listener", `{}`, time.Now().UTC())
	res := ask(t, s, "events_open", askcat.Params{"group": g}, sc(h1))
	if len(res.Rows) != 0 || res.HostsInScope != 0 {
		t.Fatalf("group outside scope: %v", res.Rows)
	}
	res = ask(t, s, "events_open", askcat.Params{"group": g}, sc(h1, h2))
	if len(res.Rows) != 1 || !strings.Contains(res.Words, "limited to group "+g) {
		t.Fatalf("group in scope: %d rows, %q", len(res.Rows), res.Words)
	}
}

func TestAskRowCapAndTruncated(t *testing.T) {
	d := pgtest.Open(t)
	s := NewSecurityStore(d)
	h := askHost(t, d, "ask-cap")
	run(t, d, `INSERT INTO host_security_listeners (host_id, proto, addr, port, proc) SELECT $1, 'tcp', '0.0.0.0', g, 'capd' FROM generate_series(1000, 1204) g`, h)
	res := ask(t, s, "listeners_by_program", askcat.Params{"program": "capd", "limit": 200}, sc(h))
	if len(res.Rows) != 200 || !res.Truncated || res.Incomplete {
		t.Fatalf("%d rows truncated=%v incomplete=%v", len(res.Rows), res.Truncated, res.Incomplete)
	}
}

func TestAskNetworkListenerNotHiddenByLoopback(t *testing.T) {
	d := pgtest.Open(t)
	s := NewSecurityStore(d)
	h := askHost(t, d, "ask-loop")
	run(t, d, `INSERT INTO host_security_listeners (host_id, proto, addr, port, proc)
		SELECT $1, 'tcp', '127.0.' || (g / 200) || '.' || (g % 200 + 1), 3306, 'mysqld' FROM generate_series(0, 299) g`, h)
	run(t, d, `INSERT INTO host_security_listeners (host_id, proto, addr, port, proc) VALUES ($1, 'tcp', '0.0.0.0', 3306, 'mysqld')`, h)
	res := ask(t, s, "listeners_on_port", askcat.Params{"port": 3306, "scope": "network"}, sc(h))
	if len(res.Rows) != 1 || res.Rows[0]["addr"] != "0.0.0.0" || res.Rows[0]["scope"] != "non-loopback" {
		t.Fatalf("rows %v", res.Rows)
	}
}

func TestAskInputCapSetsIncomplete(t *testing.T) {
	d := pgtest.Open(t)
	s := NewSecurityStore(d)
	h := askHost(t, d, "ask-input")
	run(t, d, `INSERT INTO host_security_listeners (host_id, proto, addr, port, proc) SELECT $1, 'tcp', '0.0.0.0', g, 'capd' FROM generate_series(1, $2::int) g`, h, askListenerCap+1)
	res := ask(t, s, "listeners_by_program", askcat.Params{"program": "capd"}, sc(h))
	if !res.Incomplete || !res.Truncated {
		t.Fatalf("incomplete=%v truncated=%v", res.Incomplete, res.Truncated)
	}
}

func TestAskPendingByTierScopedBeforeTruncation(t *testing.T) {
	d := pgtest.Open(t)
	s := NewSecurityStore(d)
	h1, h2 := askHost(t, d, "ask-tier1"), askHost(t, d, "ask-tier2")
	prefix := "asktier-" + uuid.NewString()[:8] + "-"
	t.Cleanup(func() { _, _ = d.Exec(context.Background(), `DELETE FROM packages WHERE name LIKE $1`, prefix+"%") })
	for i := range 250 {
		name := fmt.Sprintf("%s%03d", prefix, i)
		askPackage(t, d, h2, name, false)
		run(t, d, `INSERT INTO host_security_listeners (host_id, proto, addr, port, proc, pkg) VALUES ($1, 'tcp', '0.0.0.0', $2, 'd', $3)`, h2, 2000+i, name)
	}
	mine := prefix + "zzz"
	askPackage(t, d, h1, mine, false)
	run(t, d, `INSERT INTO host_security_listeners (host_id, proto, addr, port, proc, pkg) VALUES ($1, 'tcp', '0.0.0.0', 80, 'd', $2)`, h1, mine)
	res := ask(t, s, "pending_by_tier", askcat.Params{"tier": "exposed"}, sc(h1))
	if len(res.Rows) != 1 || res.Rows[0]["package"] != mine || res.Rows[0]["host_id"] != h1 {
		t.Fatalf("rows %v", res.Rows)
	}
	// The per-host tiers are ranked through hostPatchPriority.
	if _, err := s.RunAskQuery(context.Background(), "pending_by_tier", askcat.Params{"tier": "no_listener_linked"}, nil, time.Now()); err == nil {
		t.Fatal("per-host tier on the whole fleet accepted")
	}
	ask(t, s, "pending_by_tier", askcat.Params{"tier": "no_listener_linked", "host": h1}, sc(h1))
}

func TestAskPeersBadRaddrDoesNotFail(t *testing.T) {
	d := pgtest.Open(t)
	s := NewSecurityStore(d)
	h := askHost(t, d, "ask-peers")
	for i, a := range []string{"1.2.3", ":::", "garbage", "10.9.9.9"} {
		run(t, d, `INSERT INTO host_security_peers (host_id, exe, comm, raddr, rport) VALUES ($1, '/usr/bin/curl', 'curl', $2, $3)`, h, a, 443+i)
	}
	res := ask(t, s, "peers_to_address", askcat.Params{"address": "10.9.0.0/16"}, sc(h))
	if len(res.Rows) != 1 || res.Rows[0]["remote_address"] != "10.9.9.9" {
		t.Fatalf("rows %v", res.Rows)
	}
}

func TestAskAttackersScopeBeforeMinHosts(t *testing.T) {
	d := pgtest.Open(t)
	s := NewSecurityStore(d)
	h1, h2 := askHost(t, d, "ask-att1"), askHost(t, d, "ask-att2")
	ip, old := "198.51.100.41", "198.51.100.42"
	run(t, d, `INSERT INTO host_security_attack_ips (ip, host_id, last_seen, failures) VALUES ($1, $2, now(), 3), ($1, $3, now(), 4)`, ip, h1, h2)
	run(t, d, `INSERT INTO host_security_attack_ips (ip, host_id, last_seen, failures) VALUES ($1, $2, now() - interval '10 days', 3)`, old, h1)
	has := func(res *AskResult, addr string) bool {
		return slices.ContainsFunc(res.Rows, func(r map[string]any) bool { return r["address"] == addr })
	}
	if res := ask(t, s, "attackers_recent", askcat.Params{"min_hosts": 2}, sc(h1)); has(res, ip) {
		t.Fatal("address counted an out-of-scope host")
	}
	if res := ask(t, s, "attackers_recent", askcat.Params{"min_hosts": 2}, sc(h1, h2)); !has(res, ip) {
		t.Fatal("address on two in-scope hosts missing")
	}
	if res := ask(t, s, "attackers_recent", askcat.Params{"days": 7}, sc(h1)); has(res, old) {
		t.Fatal("10-day-old address inside a 7-day window")
	}
	if res := ask(t, s, "attackers_recent", askcat.Params{"days": 30}, sc(h1)); !has(res, old) {
		t.Fatal("10-day-old address outside a 30-day window")
	}
}

func TestAskCoverageCounts(t *testing.T) {
	d := pgtest.Open(t)
	s := NewSecurityStore(d)
	a, b, c := askHost(t, d, "ask-c1"), askHost(t, d, "ask-c2"), askHost(t, d, "ask-c3")
	run(t, d, `UPDATE host_security_state SET last_report_at = now() - interval '2 days' WHERE host_id = $1`, c)
	res := ask(t, s, "events_open", askcat.Params{}, sc(a, b, c))
	if res.HostsInScope != 3 || res.HostsChecked != 2 || res.HostsWithoutData != 1 {
		t.Fatalf("coverage %d of %d, without %d", res.HostsChecked, res.HostsInScope, res.HostsWithoutData)
	}
}

// TestAskCoverageByCheck: a query that reads one check counts only hosts
// whose newest report has that check working. Listener queries also need a
// stored listening set (empty right after migration 78 until the host resends).
func TestAskCoverageByCheck(t *testing.T) {
	d := pgtest.Open(t)
	s := NewSecurityStore(d)
	report := func(host, status string, age string) {
		t.Helper()
		run(t, d, `INSERT INTO host_security_reports (id, host_id, collected_at, schema_version, posture, collector_status)
			VALUES ($1, $2, now() - $3::interval, 1, 'HEALTHY', $4::jsonb)`, uuid.NewString(), host, age, status)
	}
	ok, withHash := askHost(t, d, "cov-ok"), askHost(t, d, "cov-nohash")
	failing, turnedOff, none := askHost(t, d, "cov-err"), askHost(t, d, "cov-off"), askHost(t, d, "cov-none")
	report(ok, `{"listeners":"ok","connections":"ok"}`, "1 minute")
	run(t, d, `UPDATE host_security_state SET accepted_hashes = '{"listeners":"h"}' WHERE host_id = $1`, ok)
	report(withHash, `{"listeners":"ok","connections":"ok"}`, "1 minute") // no stored listening set yet
	// Unaccepted listeners: no hash, but the full set is stored.
	unclean := askHost(t, d, "cov-unclean")
	report(unclean, `{"listeners":"ok"}`, "1 minute")
	run(t, d, `INSERT INTO host_security_listeners (host_id, proto, addr, port, proc, pkg, updated_at)
		VALUES ($1, 'tcp', '0.0.0.0', 9999, 'promtail', '', now())`, unclean)
	report(failing, `{"listeners":"error","connections":"unavailable"}`, "1 minute")
	run(t, d, `UPDATE host_security_state SET accepted_hashes = '{"listeners":"h"}' WHERE host_id = $1`, failing)
	report(turnedOff, `{"listeners":"ok","connections":"ok"}`, "1 hour") // older report had it on
	report(turnedOff, `{"auth":"ok"}`, "1 minute")
	run(t, d, `UPDATE host_security_state SET accepted_hashes = '{"listeners":"h"}' WHERE host_id = $1`, turnedOff)
	all := sc(ok, withHash, failing, turnedOff, none, unclean)

	cases := []struct {
		id      string
		params  askcat.Params
		checked int
		check   string
	}{
		{"listeners_on_port", askcat.Params{"port": 22}, 2, askcat.CheckListeners},
		{"peers_to_port", askcat.Params{"port": 443}, 2, askcat.CheckConnections},
		{"events_open", askcat.Params{}, 6, ""},
	}
	for _, c := range cases {
		res := ask(t, s, c.id, c.params, all)
		if res.HostsInScope != 6 || res.HostsChecked != c.checked || res.HostsWithoutData != 6-c.checked || res.Check != c.check {
			t.Errorf("%s: checked %d of %d, without %d, check %q", c.id, res.HostsChecked, res.HostsInScope, res.HostsWithoutData, res.Check)
		}
	}
}

// TestAskChecksAreCollectors keeps askcat's check names in step with the
// collectors a host can report.
func TestAskChecksAreCollectors(t *testing.T) {
	n := 0
	for _, q := range askcat.UIQueries() {
		if q.Check == "" {
			continue
		}
		n++
		if !slices.Contains(SecurityCollectors, q.Check) {
			t.Errorf("%s: check %q is not a collector", q.ID, q.Check)
		}
	}
	if n == 0 {
		t.Fatal("no query names a check")
	}
}

func TestAskSSHKeyForms(t *testing.T) {
	d := pgtest.Open(t)
	s := NewSecurityStore(d)
	h := askHost(t, d, "ask-keys")
	run(t, d, `INSERT INTO host_security_baseline_keys (host_id, kind, key) VALUES
		($1, 'ssh_key', 'alice|SHA256:fp1|command="x"'), ($1, 'ssh_key', 'ca|SHA256:fp2'),
		($1, 'ssh_key', 'bob|big:/home/x/.ssh/authorized_keys'), ($1, 'ssh_key', 'carol|link:/path#abc')`, h)
	res := ask(t, s, "ssh_keys_on_host", askcat.Params{"host": h}, nil)
	if len(res.Rows) != 4 {
		t.Fatalf("rows %v", res.Rows)
	}
	opts := map[string]string{}
	for _, r := range res.Rows {
		if r["user"] == "" {
			t.Errorf("empty user: %v", r)
		}
		opts[r["user"].(string)] = r["options"].(string)
	}
	if opts["bob"] != "oversized file" || opts["carol"] != "symlink to /path" || opts["alice"] != `command="x"` {
		t.Fatalf("options %v", opts)
	}
}

func TestAskRunsReadOnly(t *testing.T) {
	d := pgtest.Open(t)
	s := NewSecurityStore(d)
	h := askHost(t, d, "ask-ro")
	withAskRunner(t, "events_open", func(ctx context.Context, _ *db.Queries, _ askcat.Params, _ hostSel, _ time.Time, _ int) (askOut, error) {
		_, err := askTx(ctx).Exec(ctx, `INSERT INTO host_groups (id, name, updated_at) VALUES ('ask-ro-x', 'ask-ro-x', now())`)
		return askOut{}, err
	})
	_, err := s.RunAskQuery(context.Background(), "events_open", askcat.Params{}, sc(h), time.Now())
	var pg *pgconn.PgError
	if !errors.As(err, &pg) || pg.Code != "25006" {
		t.Fatalf("err %v", err)
	}
}

func TestAskReusedCodeUsesTx(t *testing.T) {
	d := pgtest.Open(t)
	s := NewSecurityStore(d)
	h := askHost(t, d, "ask-tx")
	called := false
	withAskRunner(t, "pending_by_tier", func(ctx context.Context, q *db.Queries, _ askcat.Params, _ hostSel, _ time.Time, _ int) (askOut, error) {
		called = true
		if _, _, _, err := fleetPatchItems(ctx, q); err != nil {
			return askOut{}, err
		}
		if _, err := hostPatchPriority(ctx, q, h); err != nil {
			return askOut{}, err
		}
		var ro string
		if err := askTx(ctx).QueryRow(ctx, `SELECT current_setting('transaction_read_only')`).Scan(&ro); err != nil {
			return askOut{}, err
		}
		if ro != "on" {
			return askOut{}, fmt.Errorf("transaction_read_only %q", ro)
		}
		// The querier the runner got writes through the same read-only tx.
		if _, err := q.AskHostsExist(ctx, []string{h}); err != nil {
			return askOut{}, err
		}
		return askOut{}, nil
	})
	ask(t, s, "pending_by_tier", askcat.Params{"tier": "exposed"}, sc(h))
	if !called {
		t.Fatal("runner not called")
	}
}

func TestAskTimeoutMapsToErrAskTimeout(t *testing.T) {
	d := pgtest.Open(t)
	s := NewSecurityStore(d)
	h := askHost(t, d, "ask-slow")
	withAskRunner(t, "events_open", func(ctx context.Context, _ *db.Queries, _ askcat.Params, _ hostSel, _ time.Time, _ int) (askOut, error) {
		_, err := askTx(ctx).Exec(ctx, `SELECT pg_sleep(6)`)
		return askOut{}, err
	})
	start := time.Now()
	_, err := s.RunAskQuery(context.Background(), "events_open", askcat.Params{}, sc(h), time.Now())
	if !errors.Is(err, ErrAskTimeout) {
		t.Fatalf("err %v", err)
	}
	if took := time.Since(start); took > 5800*time.Millisecond {
		t.Fatalf("took %v", took)
	}
}

func TestAskPackagePatternEscapesLike(t *testing.T) {
	d := pgtest.Open(t)
	s := NewSecurityStore(d)
	h := askHost(t, d, "ask-like")
	t.Cleanup(func() {
		_, _ = d.Exec(context.Background(), `DELETE FROM packages WHERE name IN ('lib_ssl3', 'libXssl')`)
	})
	askPackage(t, d, h, "lib_ssl3", true)
	askPackage(t, d, h, "libXssl", true)
	names := func(res *AskResult) []string {
		var out []string
		for _, r := range res.Rows {
			out = append(out, r["package"].(string))
		}
		return out
	}
	if got := names(ask(t, s, "pending_package", askcat.Params{"package": "lib_ssl*"}, sc(h))); !slices.Equal(got, []string{"lib_ssl3"}) {
		t.Fatalf("lib_ssl*: %v", got)
	}
	if got := names(ask(t, s, "pending_package", askcat.Params{"package": "lib_ssl"}, sc(h))); len(got) != 0 {
		t.Fatalf("lib_ssl: %v", got)
	}
}

func TestAskConfigFlagFilter(t *testing.T) {
	d := pgtest.Open(t)
	s := NewSecurityStore(d)
	h := askHost(t, d, "ask-flag")
	id := uuid.NewString()
	run(t, d, `INSERT INTO host_security_config_diffs (id, host_id, path, source, sha256_after, status, lines, added)
		VALUES ($1, $2, '/etc/ssh/sshd_config', 'config', 'abc', 'ok', '[{"op":"+","n":3,"text":"PermitRootLogin yes"}]', 1)`, id, h)
	res := ask(t, s, "config_changes_with_flag", askcat.Params{"flag": "ssh_root_login"}, sc(h))
	if len(res.Rows) != 1 || res.Rows[0]["diff_id"] != id || res.Rows[0]["kind"] != "sshd" {
		t.Fatalf("rows %v", res.Rows)
	}
	if _, ok := res.Rows[0]["lines"]; ok {
		t.Fatal("diff lines leaked into the result")
	}
	if res := ask(t, s, "config_changes_with_flag", askcat.Params{"flag": "sudo_nopasswd"}, sc(h)); len(res.Rows) != 0 {
		t.Fatalf("sudo_nopasswd rows %v", res.Rows)
	}
}

func TestAskPendingPackageListening(t *testing.T) {
	d := pgtest.Open(t)
	s := NewSecurityStore(d)
	h := askHost(t, d, "ask-listen")
	pkg := "asklisten-" + uuid.NewString()[:8]
	t.Cleanup(func() { _, _ = d.Exec(context.Background(), `DELETE FROM packages WHERE name = $1`, pkg) })
	askPackage(t, d, h, pkg, false)
	run(t, d, `INSERT INTO host_security_listeners (host_id, proto, addr, port, proc, pkg) VALUES ($1, 'tcp', '127.0.0.1', 6379, 'redis', $2)`, h, pkg)
	if res := ask(t, s, "pending_package", askcat.Params{"package": pkg, "listening": "network"}, sc(h)); len(res.Rows) != 0 {
		t.Fatalf("network: %v", res.Rows)
	}
	res := ask(t, s, "pending_package", askcat.Params{"package": pkg, "listening": "any"}, sc(h))
	if len(res.Rows) != 1 || res.Rows[0]["listening"] != "loopback only" {
		t.Fatalf("any: %v", res.Rows)
	}
}

func TestFleetPatchPriorityUnchanged(t *testing.T) {
	d := pgtest.Open(t)
	s := NewSecurityStore(d)
	h := askHost(t, d, "ask-fleet")
	pkg := "askfleet-" + uuid.NewString()[:8]
	t.Cleanup(func() { _, _ = d.Exec(context.Background(), `DELETE FROM packages WHERE name = $1`, pkg) })
	askPackage(t, d, h, pkg, true)
	run(t, d, `INSERT INTO host_security_listeners (host_id, proto, addr, port, proc, pkg) VALUES ($1, 'tcp', '0.0.0.0', 8080, 'd', $2)`, h, pkg)
	ctx := context.Background()
	fleet, err := s.FleetPatchPriority(ctx, 0)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.ContainsFunc(fleet.Items, func(it FleetPatchItem) bool {
		return it.HostID == h && it.Package == pkg && it.Tier == security.TierExposedSecurity
	}) {
		t.Fatal("fleet list lost the exposed security item")
	}
	host, err := s.HostPatchPriority(ctx, h)
	if err != nil {
		t.Fatal(err)
	}
	if len(host.Items) != 1 || host.Items[0].Tier != security.TierExposedSecurity {
		t.Fatalf("host items %v", host.Items)
	}
}

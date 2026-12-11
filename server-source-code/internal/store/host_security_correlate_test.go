package store

import (
	"context"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/PatchMon/PatchMon/server-source-code/internal/database"
	"github.com/PatchMon/PatchMon/server-source-code/internal/security"
	"github.com/google/uuid"
)

func TestIncidentIndicator(t *testing.T) {
	cases := []struct {
		name, typ, evidence string
		kind, indicator     string
	}{
		{"brute force by address", "brute_force", `{"ip":"203.0.113.7","failures":9}`, IncidentSourceIP, "203.0.113.7"},
		{"temp program by hash", "tmp_exec", `{"path":"/tmp/x","sha256":"abc"}`, IncidentTmpProgram, "abc"},
		{"temp program without a hash is not shared", "tmp_exec", `{"path":"/tmp/x"}`, "", ""},
		{"config by path and content", "config_drift", `{"path":"/etc/ssh/sshd_config","sha256":"def"}`, IncidentConfigChange, "/etc/ssh/sshd_config@def"},
		{"config without content is not shared", "config_drift", `{"path":"/etc/ssh/sshd_config"}`, "", ""},
		{"listener with program", "new_listener", `{"proto":"tcp","port":4444,"proc":"nc"}`, IncidentListener, "tcp:4444 nc"},
		{"listener without program", "new_listener", `{"proto":"udp","port":53}`, IncidentListener, "udp:53"},
		{"listener without port", "new_listener", `{"proto":"tcp"}`, "", ""},
		{"random port by program", "new_listener", `{"proto":"udp","port":56993,"proc":"node"}`, IncidentListener, "udp:ephemeral:node"},
		{"reachable random tcp port keeps its number", "new_listener", `{"proto":"tcp","addr":"0.0.0.0","port":45000,"proc":"node"}`, IncidentListener, "tcp:45000 node"},
		{"random port without program", "new_listener", `{"proto":"udp","port":56993}`, IncidentListener, "udp:56993"},
		{"miner by hash", "suspicious_process", `{"pattern":"miner_name","exe":"/opt/xmrig","sha256":"abc"}`, IncidentTmpProgram, "abc"},
		{"program run from temp by hash", "suspicious_process", `{"pattern":"running_from_tmp","exe":"/tmp/x","sha256":"abc"}`, IncidentTmpProgram, "abc"},
		{"suspicious program without a hash is not shared", "suspicious_process", `{"pattern":"miner_name","exe":"/opt/xmrig"}`, "", ""},
		{"web shell is not shared", "suspicious_process", `{"pattern":"web_shell","sha256":"abc"}`, "", ""},
		{"shell surge is not shared", "suspicious_process", `{"pattern":"shell_surge","count":9}`, "", ""},
		{"other types are not shared", "password_change", `{"path":"/etc/shadow"}`, "", ""},
		{"bad evidence", "brute_force", `{not json`, "", ""},
	}
	for _, c := range cases {
		kind, ind, ok := incidentIndicator(c.typ, []byte(c.evidence))
		if kind != c.kind || ind != c.indicator || ok != (c.kind != "") {
			t.Errorf("%s: got %q %q %v", c.name, kind, ind, ok)
		}
	}
}

// testIP returns a documentation address unique to this test run, so tests
// sharing the database never see each other's attackers or incidents.
func testIP() string {
	u := uuid.New()
	// Canonical form, as ingest stores it.
	return netip.MustParseAddr(fmt.Sprintf("2001:db8:%x:%x::%x", u[0:2], u[2:4], u[4:6])).String()
}

func addEvent(t *testing.T, d *database.DB, host, typ, evidence string, lastSeen time.Time) string {
	t.Helper()
	id := uuid.NewString()
	if _, err := d.Exec(context.Background(), `INSERT INTO host_security_events (id, host_id, type, severity, condition_key, evidence, first_seen, last_seen)
		VALUES ($1, $2, $3, 'warning', $1, $4::jsonb, $5, $5)`, id, host, typ, evidence, lastSeen); err != nil {
		t.Fatal(err)
	}
	return id
}

type incidentRow struct {
	id, status string
	hosts      []string
	events     int
}

func incidentFor(t *testing.T, d *database.DB, kind, indicator string) []incidentRow {
	t.Helper()
	rows, err := d.Raw(context.Background(), `SELECT id, status, host_ids, cardinality(event_ids) FROM security_incidents
		WHERE kind = $1 AND indicator = $2 ORDER BY created_at`, kind, indicator)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []incidentRow
	for rows.Next() {
		var r incidentRow
		if err := rows.Scan(&r.id, &r.status, &r.hosts, &r.events); err != nil {
			t.Fatal(err)
		}
		out = append(out, r)
	}
	return out
}

func TestCorrelateSecurityIncidents(t *testing.T) {
	ctx, d, _, a := newIngestHost(t)
	_, _, _, b := newIngestHost(t)
	_, _, _, c := newIngestHost(t)
	now := time.Now().UTC().Truncate(time.Millisecond)
	ip, lone := testIP(), testIP()
	sha := strings.ReplaceAll(uuid.NewString(), "-", "")

	// The same address on two hosts, the same program on two hosts, a temp
	// program with no hash on two hosts, and an address on one host only.
	addEvent(t, d, a, "brute_force", `{"ip":"`+ip+`","failures":9}`, now.Add(-time.Minute))
	addEvent(t, d, b, "brute_force", `{"ip":"`+ip+`","failures":7}`, now.Add(-2*time.Minute))
	addEvent(t, d, a, "tmp_exec", `{"path":"/tmp/x","sha256":"`+sha+`"}`, now)
	addEvent(t, d, b, "tmp_exec", `{"path":"/tmp/x","sha256":"`+sha+`"}`, now)
	addEvent(t, d, a, "tmp_exec", `{"path":"/tmp/`+sha+`"}`, now)
	addEvent(t, d, b, "tmp_exec", `{"path":"/tmp/`+sha+`"}`, now)
	addEvent(t, d, c, "brute_force", `{"ip":"`+lone+`","failures":9}`, now)
	// Seen too long ago to group with anything.
	addEvent(t, d, c, "brute_force", `{"ip":"`+ip+`","failures":9}`, now.Add(-IncidentWindow-time.Minute))

	if _, err := CorrelateSecurityIncidents(ctx, d.Queries, now); err != nil {
		t.Fatal(err)
	}
	want := []string{a, b}
	slices.Sort(want)
	src := incidentFor(t, d, IncidentSourceIP, ip)
	if len(src) != 1 || src[0].status != "open" || !slices.Equal(src[0].hosts, want) || src[0].events != 2 {
		t.Fatalf("address incident: %+v", src)
	}
	if prog := incidentFor(t, d, IncidentTmpProgram, sha); len(prog) != 1 || !slices.Equal(prog[0].hosts, want) {
		t.Fatalf("program incident: %+v", prog)
	}
	if n := incidentFor(t, d, IncidentSourceIP, lone); len(n) != 0 {
		t.Fatalf("one host is not an incident: %+v", n)
	}
	var pathOnly int
	if err := d.RawQueryRow(ctx, `SELECT count(*) FROM security_incidents WHERE indicator LIKE '%' || $1 || '%' AND kind <> 'tmp_program'`, sha).Scan(&pathOnly); err != nil {
		t.Fatal(err)
	}
	if pathOnly != 0 {
		t.Fatalf("a temp path with no hash opened %d incidents", pathOnly)
	}

	// Running again changes nothing: no second incident, same hosts.
	if _, err := CorrelateSecurityIncidents(ctx, d.Queries, now); err != nil {
		t.Fatal(err)
	}
	again := incidentFor(t, d, IncidentSourceIP, ip)
	if len(again) != 1 || again[0].id != src[0].id || !slices.Equal(again[0].hosts, want) {
		t.Fatalf("second run: %+v", again)
	}

	// Later, only a third host shows the address: it joins the open incident.
	later := now.Add(IncidentWindow + time.Minute)
	addEvent(t, d, c, "brute_force", `{"ip":"`+ip+`","failures":4}`, later)
	if _, err := CorrelateSecurityIncidents(ctx, d.Queries, later); err != nil {
		t.Fatal(err)
	}
	joined := incidentFor(t, d, IncidentSourceIP, ip)
	want3 := []string{a, b, c}
	slices.Sort(want3)
	if len(joined) != 1 || !slices.Equal(joined[0].hosts, want3) || joined[0].events != 3 {
		t.Fatalf("third host: %+v", joined)
	}

	// A day with nothing new closes it; the address showing up again on two
	// hosts then opens a new incident instead of reviving the old one.
	quiet := later.Add(IncidentQuiet + time.Minute)
	res, err := CorrelateSecurityIncidents(ctx, d.Queries, quiet)
	if err != nil {
		t.Fatal(err)
	}
	if res.Resolved < 2 {
		t.Fatalf("resolved %d, want at least the address and program incidents", res.Resolved)
	}
	if closed := incidentFor(t, d, IncidentSourceIP, ip); len(closed) != 1 || closed[0].status != "resolved" {
		t.Fatalf("after a quiet day: %+v", closed)
	}
	addEvent(t, d, a, "brute_force", `{"ip":"`+ip+`","failures":9}`, quiet)
	addEvent(t, d, b, "brute_force", `{"ip":"`+ip+`","failures":9}`, quiet)
	if _, err := CorrelateSecurityIncidents(ctx, d.Queries, quiet); err != nil {
		t.Fatal(err)
	}
	if both := incidentFor(t, d, IncidentSourceIP, ip); len(both) != 2 || both[0].status != "resolved" || both[1].status != "open" {
		t.Fatalf("return after closing: %+v", both)
	}
}

func TestCorrelateIgnoresHostsWithWatchdogOff(t *testing.T) {
	ctx, d, s, a := newIngestHost(t)
	_, _, _, b := newIngestHost(t)
	now := time.Now().UTC()
	ip := testIP()
	addEvent(t, d, a, "brute_force", `{"ip":"`+ip+`"}`, now)
	addEvent(t, d, b, "brute_force", `{"ip":"`+ip+`"}`, now)
	if err := s.UpdateSettings(ctx, b, SecuritySettings{Enabled: false}); err != nil {
		t.Fatal(err)
	}
	if _, err := CorrelateSecurityIncidents(ctx, d.Queries, now); err != nil {
		t.Fatal(err)
	}
	if got := incidentFor(t, d, IncidentSourceIP, ip); len(got) != 0 {
		t.Fatalf("a host with the watchdog off counted: %+v", got)
	}
}

func failingFrom(ip string, failures int) reportOpt {
	return with(CollectorAuth, map[string]any{"failures": failures, "successes": 0,
		"by_source": []map[string]any{{"ip": ip, "failures": failures, "successes": 0}}}, "")
}

func TestIngestFleetAttacker(t *testing.T) {
	ctx, d, s, a := newIngestHost(t)
	_, _, _, b := newIngestHost(t)
	_, _, _, c := newIngestHost(t)
	ip := testIP()

	for _, h := range []string{a, b} {
		learned(t, d, h)
		ingestOne(t, ctx, d, s, h, failingFrom(ip, 9))
		if slices.Contains(factorCodes(t, ctx, d, h), security.CodeFleetAttacker) {
			t.Fatalf("two hosts are not several: %v", factorCodes(t, ctx, d, h))
		}
	}
	learned(t, d, c)
	ingestOne(t, ctx, d, s, c, failingFrom(ip, 9))
	if !slices.Contains(factorCodes(t, ctx, d, c), security.CodeFleetAttacker) {
		t.Fatalf("third host should score FLEET_ATTACKER: %v", factorCodes(t, ctx, d, c))
	}

	// Failures add up per host; a later report from the same host does not
	// count it twice.
	ingestOne(t, ctx, d, s, a, failingFrom(ip, 3))
	var hosts int
	var failures int64
	if err := d.RawQueryRow(ctx, `SELECT count(*), sum(failures) FROM host_security_attack_ips WHERE ip = $1`, ip).Scan(&hosts, &failures); err != nil {
		t.Fatal(err)
	}
	if hosts != 3 || failures != 30 {
		t.Fatalf("attack rows: %d hosts, %d failures", hosts, failures)
	}

	// The summary lists the address with its hosts.
	sum, err := s.FleetSummary(ctx, 7, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	var found *FleetAttacker
	for i := range sum.Attackers {
		if sum.Attackers[i].IP == ip {
			found = &sum.Attackers[i]
		}
	}
	if found == nil || len(found.HostIDs) != 3 || len(found.HostNames) != 3 || found.Failures != 30 {
		t.Fatalf("summary attacker: %+v", found)
	}

	// Older than the window, the address no longer counts.
	if _, err := d.Exec(ctx, `UPDATE host_security_attack_ips SET last_seen = now() - interval '25 hours', first_seen = now() - interval '40 hours' WHERE ip = $1 AND host_id <> $2`, ip, c); err != nil {
		t.Fatal(err)
	}
	ingestOne(t, ctx, d, s, c, failingFrom(ip, 9))
	if slices.Contains(factorCodes(t, ctx, d, c), security.CodeFleetAttacker) {
		t.Fatalf("expired attacks still count: %v", factorCodes(t, ctx, d, c))
	}

	// When an old address comes back, its count starts over instead of adding
	// to attempts from the earlier wave.
	ingestOne(t, ctx, d, s, a, failingFrom(ip, 2))
	var n int64
	var fresh bool
	if err := d.RawQueryRow(ctx, `SELECT failures, first_seen > now() - interval '1 hour' FROM host_security_attack_ips WHERE ip = $1 AND host_id = $2`, ip, a).Scan(&n, &fresh); err != nil {
		t.Fatal(err)
	}
	if n != 2 || !fresh {
		t.Fatalf("returning address: failures %d, first_seen fresh %v", n, fresh)
	}
}

func TestFleetAttackerIgnoresHostsWithWatchdogOff(t *testing.T) {
	ctx, d, s, a := newIngestHost(t)
	_, _, _, b := newIngestHost(t)
	_, _, _, c := newIngestHost(t)
	ip := testIP()
	for _, h := range []string{a, b} {
		learned(t, d, h)
		ingestOne(t, ctx, d, s, h, failingFrom(ip, 9))
	}
	if err := s.UpdateSettings(ctx, b, SecuritySettings{Enabled: false}); err != nil {
		t.Fatal(err)
	}
	learned(t, d, c)
	ingestOne(t, ctx, d, s, c, failingFrom(ip, 9))
	if slices.Contains(factorCodes(t, ctx, d, c), security.CodeFleetAttacker) {
		t.Fatalf("a host with the watchdog off counted: %v", factorCodes(t, ctx, d, c))
	}
}

func TestFleetSummaryIncidents(t *testing.T) {
	ctx, d, s, a := newIngestHost(t)
	_, _, _, b := newIngestHost(t)
	now := time.Now().UTC()
	ip := testIP()
	addEvent(t, d, a, "brute_force", `{"ip":"`+ip+`"}`, now)
	addEvent(t, d, b, "brute_force", `{"ip":"`+ip+`"}`, now)
	if _, err := CorrelateSecurityIncidents(ctx, d.Queries, now); err != nil {
		t.Fatal(err)
	}
	sum, err := s.FleetSummary(ctx, 30, now)
	if err != nil {
		t.Fatal(err)
	}
	for _, inc := range sum.Incidents {
		if inc.Indicator != ip {
			continue
		}
		if inc.Status != "open" || inc.Kind != IncidentSourceIP || len(inc.HostIDs) != 2 || len(inc.HostNames) != 2 || inc.EventCount != 2 || inc.ResolvedAt != nil {
			t.Fatalf("incident: %+v", inc)
		}
		// Names line up with ids (test hosts are named after their id).
		if !slices.Equal(inc.HostIDs, inc.HostNames) {
			t.Fatalf("names %v do not line up with ids %v", inc.HostNames, inc.HostIDs)
		}
		return
	}
	t.Fatalf("incident for %s missing from %+v", ip, sum.Incidents)
}

func TestIncidentIndicatorSSHKeySingle(t *testing.T) {
	kind, ind, ok := incidentIndicator("ssh_key_change", []byte(`{"user":"user_0000000a","keys":[{"fp":"SHA256:abc","type":"ssh-ed25519"}]}`))
	if !ok || kind != IncidentSSHKey || ind != "SHA256:abc" {
		t.Fatalf("%s %s %v", kind, ind, ok)
	}
}

func TestIncidentIndicatorSSHKeyMulti(t *testing.T) {
	_, a, ok1 := incidentIndicator("ssh_key_change", []byte(`{"keys":[{"fp":"SHA256:b"},{"fp":"SHA256:a"}]}`))
	_, b, ok2 := incidentIndicator("ssh_key_change", []byte(`{"keys":[{"fp":"SHA256:a"},{"fp":"SHA256:b"}]}`))
	if !ok1 || !ok2 || a != b || a != h16("SHA256:a\nSHA256:b") {
		t.Fatalf("several keys must give one order-free indicator: %q %q", a, b)
	}
}

func TestIncidentIndicatorSSHKeyNoFPSkipped(t *testing.T) {
	if _, _, ok := incidentIndicator("ssh_key_change", []byte(`{"keys":[],"bad":1,"principals":2}`)); ok {
		t.Fatal("an event with no key must not correlate")
	}
}

func TestIncidentIndicatorSetuid(t *testing.T) {
	kind, ind, ok := incidentIndicator("setuid_change", []byte(`{"path":"/tmp/.x","sha256":"abc"}`))
	if !ok || kind != IncidentSetuid || ind != "/tmp/.x@abc" {
		t.Fatalf("%s %s %v", kind, ind, ok)
	}
	if _, _, ok := incidentIndicator("setuid_change", []byte(`{"path":"/tmp/.x"}`)); ok {
		t.Fatal("no hash, no indicator")
	}
}

func TestIncidentIndicatorUnitIsConfigChange(t *testing.T) {
	kind, ind, ok := incidentIndicator("unit_change", []byte(`{"path":"/etc/systemd/system/x.service","sha256":"abc"}`))
	if !ok || kind != IncidentConfigChange || ind != "/etc/systemd/system/x.service@abc" {
		t.Fatalf("%s %s %v", kind, ind, ok)
	}
}

func TestCorrelateSameSSHKeyOnThreeHosts(t *testing.T) {
	ctx, d, _, a := newIngestHost(t)
	_, _, _, b := newIngestHost(t)
	_, _, _, c := newIngestHost(t)
	now := time.Now().UTC().Truncate(time.Millisecond)
	fp := "SHA256:" + strings.ReplaceAll(uuid.NewString(), "-", "")
	// Users are hashed per host, so they differ; the fingerprint is shared.
	for i, h := range []string{a, b, c} {
		addEvent(t, d, h, "ssh_key_change", fmt.Sprintf(`{"path":"/root/.ssh/authorized_keys","user":"user_%08x","keys":[{"fp":%q,"type":"ssh-ed25519"}]}`, i, fp), now)
	}
	if _, err := CorrelateSecurityIncidents(ctx, d.Queries, now); err != nil {
		t.Fatal(err)
	}
	want := []string{a, b, c}
	slices.Sort(want)
	inc := incidentFor(t, d, IncidentSSHKey, fp)
	if len(inc) != 1 || !slices.Equal(inc[0].hosts, want) || inc[0].events != 3 {
		t.Fatalf("ssh key incident: %+v", inc)
	}
}

func TestIncidentIndicatorPermChange(t *testing.T) {
	kind, ind, ok := incidentIndicator("config_perm_change", []byte(`{"path":"/etc/shadow","kind":"config","mode":"0666","owner":"root:shadow"}`))
	if !ok || kind != IncidentPermChange || ind != "/etc/shadow@0666:"+h16("root:shadow") {
		t.Fatalf("%s %s %v", kind, ind, ok)
	}
	if strings.Contains(ind, "root") {
		t.Fatalf("owner name leaked into the indicator: %s", ind)
	}
	if _, _, ok := incidentIndicator("config_perm_change", []byte(`{"path":"/etc/shadow"}`)); ok {
		t.Fatal("no mode or owner, no indicator")
	}
	// Not shared across hosts: outages, fleet-wide policy noise, no hash.
	for _, typ := range []string{"listener_missing", "mac_denial", "sensitive_file_change"} {
		if _, _, ok := incidentIndicator(typ, []byte(`{"path":"/etc/shadow","exe":"/usr/bin/vi","key":"tcp:22","proto":"tcp","port":22,"lsm":"apparmor","profile":"p","op":"open","comm":"x"}`)); ok {
			t.Errorf("%s produced an indicator", typ)
		}
	}
	if !slices.Contains(incidentEventTypes, "config_perm_change") {
		t.Fatal("config_perm_change is not correlated")
	}
}

func TestCorrelateSamePermChangeOnTwoHosts(t *testing.T) {
	ctx, d, _, a := newIngestHost(t)
	_, _, _, b := newIngestHost(t)
	now := time.Now().UTC().Truncate(time.Millisecond)
	path := "/etc/x-" + uuid.NewString()
	for _, h := range []string{a, b} {
		addEvent(t, d, h, "config_perm_change", fmt.Sprintf(`{"path":%q,"kind":"config","mode_before":"0644","mode":"0666","owner":"root:root","world_writable":true}`, path), now)
	}
	if _, err := CorrelateSecurityIncidents(ctx, d.Queries, now); err != nil {
		t.Fatal(err)
	}
	want := []string{a, b}
	slices.Sort(want)
	inc := incidentFor(t, d, IncidentPermChange, path+"@0666:"+h16("root:root"))
	if len(inc) != 1 || !slices.Equal(inc[0].hosts, want) || inc[0].events != 2 {
		t.Fatalf("perm change incident: %+v", inc)
	}
}

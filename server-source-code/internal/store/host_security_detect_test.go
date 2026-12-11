package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/PatchMon/PatchMon/server-source-code/internal/database"
	"github.com/PatchMon/PatchMon/server-source-code/internal/pgtime"
	"github.com/PatchMon/PatchMon/server-source-code/internal/security"
)

func lst(proto, addr string, port int, proc string) map[string]any {
	return map[string]any{"proto": proto, "addr": addr, "port": port, "proc": proc, "pkg": ""}
}

func withListeners(hash string, ls ...map[string]any) reportOpt {
	if ls == nil {
		ls = []map[string]any{}
	}
	return with(CollectorListeners, ls, hash)
}

// eventResolved reports whether the event with this condition key exists
// and is closed.
func eventResolved(t *testing.T, ctx context.Context, d *database.DB, host, key string) bool {
	t.Helper()
	var resolved bool
	if err := d.RawQueryRow(ctx, `SELECT resolved_at IS NOT NULL FROM host_security_events WHERE host_id = $1 AND condition_key = $2
		ORDER BY first_seen DESC LIMIT 1`, host, key).Scan(&resolved); err != nil {
		t.Fatalf("event %s: %v", key, err)
	}
	return resolved
}

func TestSecurityIngestListenerMissing(t *testing.T) {
	ctx, d, s, host := newIngestHost(t)
	salt := saltID(t, ctx, d, host)
	all := withListeners("h-all",
		lst("tcp", "0.0.0.0", 22, "sshd"),
		lst("udp", "0.0.0.0", 40000, "chronyd"), // learned as a program key
		lst("tcp", "0.0.0.0", 45000, "java"),    // numbered, but in the random range
	)
	mustIngest(t, ctx, s, host, report(salt, all))
	if got := keysOfKind(t, ctx, d, host, "listener"); !slices.Contains(got, "tcp:22") || !slices.Contains(got, "tcp:45000") {
		t.Fatalf("learned listener keys %v", got)
	}
	learned(t, d, host)

	gone := withListeners("h-none")
	key := "lmiss:" + host + ":tcp:22"
	for i := 1; i <= 2; i++ {
		mustIngest(t, ctx, s, host, report(salt, gone))
		if evs := openOfType(t, ctx, d, host, "listener_missing"); len(evs) != 0 {
			t.Fatalf("report %d: opened too early: %v", i, evs)
		}
	}
	mustIngest(t, ctx, s, host, report(salt, gone))
	evs := openOfType(t, ctx, d, host, "listener_missing")
	if len(evs) != 1 || evs[0].ConditionKey != key || evs[0].Severity != "warning" {
		t.Fatalf("third report: want only %s, got %+v", key, evs)
	}
	ev := evidenceOf(t, evs[0])
	if ev["key"] != "tcp:22" || ev["proto"] != "tcp" || ev["port"] != float64(22) || ev["proc"] != "sshd" || ev["misses"] != float64(3) {
		t.Fatalf("evidence %v", ev)
	}
	if !hasCode(t, ctx, d, host, security.CodeListenerMissing) {
		t.Fatalf("factors %v", factorCodes(t, ctx, d, host))
	}
	// Still missing: the same event, not a second one.
	res := mustIngest(t, ctx, s, host, report(salt, gone))
	if n := len(openOfType(t, ctx, d, host, "listener_missing")); n != 1 {
		t.Fatalf("%d open events", n)
	}
	if _, ok := res.AcceptedHashes[CollectorListeners]; ok {
		t.Fatal("a set missing an expected port must not be accepted")
	}

	// The port comes back: the event closes and the streak restarts.
	mustIngest(t, ctx, s, host, report(salt, withListeners("h-22", lst("tcp", "0.0.0.0", 22, "sshd"))))
	if !eventResolved(t, ctx, d, host, key) || hasCode(t, ctx, d, host, security.CodeListenerMissing) {
		t.Fatal("listener_missing must resolve when the port returns")
	}
	st, _ := d.Queries.GetHostSecurityState(ctx, host)
	if m := parseListenerMisses(st.ListenerMisses); len(m) != 0 {
		t.Fatalf("misses after return %v", m)
	}
}

// Only ports the last full report showed (or already being counted) are
// expected: learned keys of ports gone long ago, accepted ports in the
// random range and legacy numbered ephemeral keys raise nothing. A pinned
// key is always expected.
func TestSecurityIngestListenerMissingSkipsStaleAndRandom(t *testing.T) {
	ctx, d, s, host := newIngestHost(t)
	salt := saltID(t, ctx, d, host)
	mustIngest(t, ctx, s, host, report(salt))
	learned(t, d, host)
	if _, err := d.Exec(ctx, `INSERT INTO host_security_baseline_keys (host_id, kind, key, source, first_seen, last_seen) VALUES
		($1, 'listener', 'tcp:8080', 'learned', now() - interval '60 days', now()),
		($1, 'listener', 'tcp:45000', 'accepted', now(), now()),
		($1, 'listener', 'udp:50000', 'accepted', now(), now()),
		($1, 'listener', 'tcp:9090', 'pinned', now(), now())`, host); err != nil {
		t.Fatal(err)
	}
	// The last stored set has tcp:45000 and udp:50000, as if they were there.
	java := withListeners("h-java", lst("tcp", "0.0.0.0", 22, "sshd"), lst("tcp", "0.0.0.0", 45000, "java"),
		lst("udp", "127.0.0.1", 50000, "dnsmasq"), lst("tcp", "0.0.0.0", 9090, "app"))
	mustIngest(t, ctx, s, host, report(salt, java))
	moved := withListeners("h-moved", lst("tcp", "0.0.0.0", 22, "sshd"), lst("tcp", "0.0.0.0", 41000, "java"),
		lst("udp", "127.0.0.1", 50001, "dnsmasq"))
	for range 3 {
		mustIngest(t, ctx, s, host, report(salt, moved))
	}
	evs := openOfType(t, ctx, d, host, "listener_missing")
	if len(evs) != 1 || evs[0].ConditionKey != "lmiss:"+host+":tcp:9090" {
		t.Fatalf("want only the pinned port missing, got %+v", evs)
	}
}

func TestSecurityIngestListenerMissingSkipsOldAgentsAndLearning(t *testing.T) {
	ctx, d, s, host := newIngestHost(t)
	salt := saltID(t, ctx, d, host)
	mustIngest(t, ctx, s, host, report(salt))
	// Still learning: an absent port is not missed.
	for range 4 {
		mustIngest(t, ctx, s, host, report(salt, withListeners("h-none")))
	}
	if evs := openOfType(t, ctx, d, host, "listener_missing"); len(evs) != 0 {
		t.Fatalf("learning host opened %v", evs)
	}
	// A report without the listeners check does not count as a miss.
	learned(t, d, host)
	for range 4 {
		rep := report(salt)
		delete(rep.Collectors, CollectorListeners)
		mustIngest(t, ctx, s, host, rep)
	}
	if evs := openOfType(t, ctx, d, host, "listener_missing"); len(evs) != 0 {
		t.Fatalf("reports without listeners opened %v", evs)
	}
}

func TestSecurityStopExpectingListener(t *testing.T) {
	ctx, d, s, host := newIngestHost(t)
	salt := saltID(t, ctx, d, host)
	mustIngest(t, ctx, s, host, report(salt))
	learned(t, d, host)
	for range 3 {
		mustIngest(t, ctx, s, host, report(salt, withListeners("h-none")))
	}
	evs := openOfType(t, ctx, d, host, "listener_missing")
	if len(evs) != 1 {
		t.Fatalf("open %v", evs)
	}
	if _, err := s.StopExpectingListener(ctx, host, "no-such-event"); err == nil {
		t.Fatal("unknown event must fail")
	}
	key, err := s.StopExpectingListener(ctx, host, evs[0].ID)
	if err != nil || key != "tcp:22" {
		t.Fatalf("stop expecting: %q %v", key, err)
	}
	if slices.Contains(keysOfKind(t, ctx, d, host, "listener"), "tcp:22") || !eventResolved(t, ctx, d, host, evs[0].ConditionKey) {
		t.Fatal("key must be forgotten and the event closed")
	}
	for range 3 {
		mustIngest(t, ctx, s, host, report(salt, withListeners("h-none")))
	}
	if evs := openOfType(t, ctx, d, host, "listener_missing"); len(evs) != 0 {
		t.Fatalf("forgotten port reopened %v", evs)
	}

	// Another event type is refused.
	mustIngest(t, ctx, s, host, report(salt, withListeners("h-x", lst("tcp", "0.0.0.0", 4444, "nc"))))
	nl := openOfType(t, ctx, d, host, "new_listener")
	if len(nl) != 1 {
		t.Fatalf("new_listener %v", nl)
	}
	if _, err := s.StopExpectingListener(ctx, host, nl[0].ID); err != ErrSecurityNotAcceptable {
		t.Fatalf("new_listener: %v", err)
	}
}

func cfg(sha, mode, owner, mtime string) reportOpt {
	return with(CollectorConfigs, []map[string]any{
		{"path": "/etc/ssh/sshd_config", "sha256": sha, "pkg": "openssh-server", "mode": mode, "owner": owner, "mtime": mtime},
	}, "h-cfg-"+mode+owner+sha[:1])
}

func TestSecurityIngestConfigPermChange(t *testing.T) {
	ctx, d, s, host := newIngestHost(t)
	salt := saltID(t, ctx, d, host)
	mustIngest(t, ctx, s, host, report(salt, cfg(testSHA, "0644", "root:root", "2026-12-01T10:00:00Z")))
	learned(t, d, host)
	files, err := s.Files(ctx, host)
	if err != nil || len(files) != 1 || files[0].Mode != "0644" || files[0].Mtime == nil || files[0].Mtime.UTC().Format("2006-01-02T15:04") != "2026-12-01T10:00" {
		t.Fatalf("files %+v %v", files, err)
	}

	// Same content, now writable by everyone.
	mustIngest(t, ctx, s, host, report(salt, cfg(testSHA, "0666", "root:root", "2026-12-02T10:00:00Z")))
	evs := openOfType(t, ctx, d, host, "config_perm_change")
	if len(evs) != 1 || evs[0].ConditionKey != "perm:"+host+":config:/etc/ssh/sshd_config" {
		t.Fatalf("perm events %+v", evs)
	}
	ev := evidenceOf(t, evs[0])
	if ev["mode_before"] != "0644" || ev["mode"] != "0666" || ev["world_writable"] != true || ev["mtime"] != "2026-12-02T10:00:00Z" {
		t.Fatalf("evidence %v", ev)
	}
	if !hasCode(t, ctx, d, host, security.CodePermChange) {
		t.Fatalf("factors %v", factorCodes(t, ctx, d, host))
	}
	if len(openOfType(t, ctx, d, host, "config_drift")) != 0 {
		t.Fatal("a mode change is not a content change")
	}

	// Owner change on new content is drift, not a perm change.
	mustIngest(t, ctx, s, host, report(salt, cfg(sha('b'), "0666", "bob:root", "")))
	if evs := openOfType(t, ctx, d, host, "config_perm_change"); len(evs) != 1 {
		t.Fatalf("content change counted as perm change: %+v", evs)
	}
	// Old agent without mode/owner: nothing.
	mustIngest(t, ctx, s, host, report(salt, cfg(sha('b'), "", "", "")))
	if hasCode(t, ctx, d, host, security.CodePermChange) {
		t.Fatal("missing mode must not score")
	}
}

func TestSecurityIngestUnitPermChange(t *testing.T) {
	ctx, d, s, host := newIngestHost(t)
	salt := saltID(t, ctx, d, host)
	unit := func(mode string) reportOpt {
		u := unitEntry("/etc/systemd/system/x.service", sha('c'), "", nil)
		u["mode"], u["owner"] = mode, "root:root"
		return withUnits("h-u-"+mode, u)
	}
	mustIngest(t, ctx, s, host, report(salt, unit("0644")))
	persistLearned(t, ctx, d, host)
	mustIngest(t, ctx, s, host, report(salt, unit("0644")))
	if evs := openOfType(t, ctx, d, host, "config_perm_change"); len(evs) != 0 {
		t.Fatalf("unchanged unit %+v", evs)
	}
	mustIngest(t, ctx, s, host, report(salt, unit("0664")))
	evs := openOfType(t, ctx, d, host, "config_perm_change")
	if len(evs) != 1 || !strings.HasSuffix(evs[0].ConditionKey, ":unit:/etc/systemd/system/x.service") {
		t.Fatalf("unit perm events %+v", evs)
	}
	if ev := evidenceOf(t, evs[0]); ev["world_writable"] != false || ev["kind"] != "unit" {
		t.Fatalf("evidence %v", ev)
	}
}

func macReport(denials ...map[string]any) reportOpt {
	if denials == nil {
		denials = []map[string]any{}
	}
	return with(CollectorMacDenials, map[string]any{"lsm": "apparmor", "mode": "enforcing", "total": len(denials), "denials": denials, "truncated": false}, "")
}

func denial(profile, op, comm string) map[string]any {
	return map[string]any{"lsm": "apparmor", "profile": profile, "op": op, "class": "file", "denied": "r", "comm": comm,
		"exe": "/usr/sbin/" + comm, "target": "/etc/shadow", "count": 2}
}

func TestSecurityIngestMacDenialAfterLearning(t *testing.T) {
	ctx, d, s, host := newIngestHost(t)
	salt := saltID(t, ctx, d, host)
	known := denial("/usr/sbin/cupsd", "open", "cupsd")
	mustIngest(t, ctx, s, host, report(salt, macReport(known)))
	if evs := openOfType(t, ctx, d, host, "mac_denial"); len(evs) != 0 {
		t.Fatalf("learning opened %+v", evs)
	}
	if got := keysOfKind(t, ctx, d, host, "mac_denial"); len(got) != 1 || got[0] != "apparmor|/usr/sbin/cupsd|open|cupsd" {
		t.Fatalf("learned %v", got)
	}
	learned(t, d, host)
	if _, err := d.Exec(ctx, `INSERT INTO host_security_baselines (host_id, metric, n) VALUES ($1, $2, 60)
		ON CONFLICT (host_id, metric) DO UPDATE SET n = 60`, host, "seen:"+CollectorMacDenials); err != nil {
		t.Fatal(err)
	}
	mustIngest(t, ctx, s, host, report(salt, macReport(known)))
	if evs := openOfType(t, ctx, d, host, "mac_denial"); len(evs) != 0 || hasCode(t, ctx, d, host, security.CodeMacDenials) {
		t.Fatalf("known denial alerted %+v", evs)
	}
	mustIngest(t, ctx, s, host, report(salt, macReport(known, denial("/usr/sbin/nginx", "open", "nginx"))))
	evs := openOfType(t, ctx, d, host, "mac_denial")
	if len(evs) != 1 || evs[0].ConditionKey != "mac:"+host+":apparmor|/usr/sbin/nginx|open|nginx" {
		t.Fatalf("mac events %+v", evs)
	}
	if ev := evidenceOf(t, evs[0]); ev["target"] != "/etc/shadow" || ev["mode"] != "enforcing" || ev["count"] != float64(2) {
		t.Fatalf("evidence %v", ev)
	}
	if !hasCode(t, ctx, d, host, security.CodeMacDenials) || lastMetrics(t, ctx, d, host)["mac_denials_total"] != 2 {
		t.Fatalf("factors %v metrics %v", factorCodes(t, ctx, d, host), lastMetrics(t, ctx, d, host))
	}
}

func TestSecurityIngestPrivescSuSplit(t *testing.T) {
	ctx, d, s, host := newIngestHost(t)
	salt := saltID(t, ctx, d, host)
	mustIngest(t, ctx, s, host, report(salt))
	learned(t, d, host)

	// Old agent: count only, no su_count metric, no SU_USE.
	mustIngest(t, ctx, s, host, report(salt))
	if _, ok := lastMetrics(t, ctx, d, host)["su_count"]; ok || hasCode(t, ctx, d, host, security.CodeSuUse) {
		t.Fatal("an old agent must not report su")
	}
	// su_count still learning: counted, not scored.
	mustIngest(t, ctx, s, host, report(salt, with(CollectorPrivesc, map[string]any{"count": 5, "sudo": 3, "su": 2, "pkexec": 0, "doas": 0}, "")))
	if m := lastMetrics(t, ctx, d, host); m["su_count"] != 2 || hasCode(t, ctx, d, host, security.CodeSuUse) {
		t.Fatalf("learning su: metrics %v factors %v", m, factorCodes(t, ctx, d, host))
	}
	setSuBaseline := func(mean float64) {
		t.Helper()
		if _, err := d.Exec(ctx, `UPDATE host_security_baselines SET n = 60, mean = $2, m2 = 0, ewma_mean = $2, ewma_var = 0
			WHERE host_id = $1 AND metric = 'su_count'`, host, mean); err != nil {
			t.Fatal(err)
		}
	}
	// A host whose jobs run su twice every interval: the usual is not scored.
	setSuBaseline(2)
	mustIngest(t, ctx, s, host, report(salt, with(CollectorPrivesc, map[string]any{"count": 5, "sudo": 3, "su": 2, "pkexec": 0, "doas": 0}, "")))
	if hasCode(t, ctx, d, host, security.CodeSuUse) {
		t.Fatalf("routine su scored: %v", factorCodes(t, ctx, d, host))
	}
	// A host that never runs su: one run scores.
	setSuBaseline(0)
	mustIngest(t, ctx, s, host, report(salt, with(CollectorPrivesc, map[string]any{"count": 5, "sudo": 3, "su": 2, "pkexec": 0, "doas": 0}, "")))
	if m := lastMetrics(t, ctx, d, host); m["su_count"] != 2 || !hasCode(t, ctx, d, host, security.CodeSuUse) {
		t.Fatalf("metrics %v factors %v", m, factorCodes(t, ctx, d, host))
	}
	mustIngest(t, ctx, s, host, report(salt, with(CollectorPrivesc, map[string]any{"count": 3, "sudo": 3, "su": 0}, "")))
	if m := lastMetrics(t, ctx, d, host); m["su_count"] != 0 || hasCode(t, ctx, d, host, security.CodeSuUse) {
		t.Fatalf("zero su: metrics %v", m)
	}
	if _, err := s.Ingest(ctx, host, report(salt, with(CollectorPrivesc, map[string]any{"count": 1, "su": -1}, ""))); err == nil {
		t.Fatal("negative su must be rejected")
	}
}

func TestSecurityIngestSensitiveFileChange(t *testing.T) {
	ctx, d, s, host := newIngestHost(t)
	salt := saltID(t, ctx, d, host)
	mustIngest(t, ctx, s, host, report(salt))
	learned(t, d, host)
	perms := []map[string]any{}
	for i := range 200 {
		perms = append(perms, map[string]any{"path": fmt.Sprintf("/usr/bin/tool%d", i), "exe": "/usr/bin/rpm", "op": "attr", "count": 1})
	}
	fa := map[string]any{
		"hits": []map[string]any{
			{"path": "/etc/shadow", "exe": "/usr/bin/vim", "user": "user_0000000a", "op": "write", "count": 2},
			{"path": "/etc/shadow", "exe": "/usr/bin/vim", "user": "user_0000000a", "op": "attr", "count": 1},
			{"path": "/etc/sudoers", "exe": "/usr/bin/vim", "user": "user_0000000a", "op": "write", "count": 1},
			{"path": "/etc/passwd", "exe": "/usr/bin/chmod", "op": "attr", "count": 1},
			{"path": "/etc/pam.d/sshd", "exe": "/usr/bin/dpkg", "op": "write", "count": 3},
		},
		"perm_changes": perms,
	}
	mustIngest(t, ctx, s, host, report(salt, with(CollectorFileAccess, fa, "")))
	evs := openOfType(t, ctx, d, host, "sensitive_file_change")
	// One per program; dpkg is a package install; perm_changes raise none.
	if len(evs) != 2 {
		t.Fatalf("events %+v", evs)
	}
	for _, e := range evs {
		ev := evidenceOf(t, e)
		if ev["exe"] == "/usr/bin/vim" && (ev["path"] != "/etc/shadow" || ev["count"] != float64(4) || ev["op"] != "attr" || ev["files"] != float64(2)) {
			t.Fatalf("merged evidence %v", ev)
		}
		if ev["exe"] == "/usr/bin/dpkg" || ev["exe"] == "/usr/bin/rpm" {
			t.Fatalf("package manager raised %v", ev)
		}
	}
	if lastMetrics(t, ctx, d, host)["perm_change_count"] != 200 {
		t.Fatalf("metrics %v", lastMetrics(t, ctx, d, host))
	}
	if _, err := s.Ingest(ctx, host, report(salt, with(CollectorFileAccess, map[string]any{"hits": []map[string]any{{"path": "/etc/x", "op": "delete"}}}, ""))); err == nil {
		t.Fatal("unknown op must be rejected")
	}
}

func TestSecurityExtraPaths(t *testing.T) {
	ctx, d, s, host := newIngestHost(t)
	if _, err := s.SetHostExtraPaths(ctx, host, []string{"/etc/../root/x"}); err == nil {
		t.Fatal("bad path saved")
	}
	got, err := s.SetHostExtraPaths(ctx, host, []string{"/opt/app/conf/*.yml", "/etc/app.conf", "/etc/app.conf"})
	if err != nil || !slices.Equal(got, []string{"/etc/app.conf", "/opt/app/conf/*.yml"}) {
		t.Fatalf("host paths %v %v", got, err)
	}
	if _, err := s.SetHostExtraPaths(ctx, "no-such-host", []string{"/etc/x"}); err != ErrSecurityNotFound {
		t.Fatalf("unknown host: %v", err)
	}
	old, err := s.GlobalExtraPaths(ctx)
	if err != nil {
		t.Skipf("no settings row: %v", err)
	}
	t.Cleanup(func() { _, _ = s.SetGlobalExtraPaths(ctx, old) })
	if _, err := s.SetGlobalExtraPaths(ctx, []string{"/srv/site/app.ini", "/etc/app.conf"}); err != nil {
		t.Fatal(err)
	}
	cfg, err := s.AgentConfig(ctx, host)
	if err != nil || cfg == nil || !slices.Equal(cfg.ExtraPaths, []string{"/etc/app.conf", "/opt/app/conf/*.yml", "/srv/site/app.ini"}) {
		t.Fatalf("agent config %+v %v", cfg, err)
	}
	_ = d
}

func TestValidateExtraPaths(t *testing.T) {
	ok := [][]string{nil, {}, {"/etc/nginx/conf.d/*.conf"}, {" /opt/app/app.yml "}, {"/usr/local/etc/x.conf", "/var/www/site/.env"}}
	for _, in := range ok {
		if _, err := ValidateExtraPaths(in); err != nil {
			t.Errorf("%q: %v", in, err)
		}
	}
	bad := [][]string{
		{""}, {"etc/x"}, {"/root/.bashrc"}, {"/etc/../root/x"}, {"/etc//x"}, {"/etc/x/"}, {"/etc/*/x.conf"},
		{"/etc/x\ny"}, {"/etc/x\x00"}, {`/etc\x`}, {"/etc/[x"}, {"/home/a/.ssh/config"}, {"/etc"},
		{"/" + strings.Repeat("a", 1100)},
		// The agent skips these, so the server must refuse them too.
		{"/etc/app/**.conf"}, {"/etc/app/**"}, {"/etc/a\tb"}, {"/etc/a\x1b[31mb"}, {"/etc/a\x7fb"}, {"/etc/a\x01b"},
	}
	for _, in := range bad {
		if _, err := ValidateExtraPaths(in); err == nil {
			t.Errorf("%q accepted", in)
		}
	}
	many := make([]string, maxSecurityExtraPaths+1)
	for i := range many {
		many[i] = "/etc/app" + strings.Repeat("x", i) + ".conf"
	}
	if _, err := ValidateExtraPaths(many); err == nil {
		t.Error("too many paths accepted")
	}
	got, _ := ValidateExtraPaths([]string{"/opt/b", "/etc/a", "/opt/b"})
	if !slices.Equal(got, []string{"/etc/a", "/opt/b"}) {
		t.Errorf("not deduped and sorted: %v", got)
	}
}

func TestDeleteStaleLearnedKeepsMissingListener(t *testing.T) {
	ctx, d, s, host := newIngestHost(t)
	salt := saltID(t, ctx, d, host)
	mustIngest(t, ctx, s, host, report(salt, withListeners("h-2", lst("tcp", "0.0.0.0", 22, "sshd"), lst("tcp", "0.0.0.0", 80, "nginx"))))
	learned(t, d, host)
	for range 3 {
		mustIngest(t, ctx, s, host, report(salt, withListeners("h-80", lst("tcp", "0.0.0.0", 80, "nginx"))))
	}
	if evs := openOfType(t, ctx, d, host, "listener_missing"); len(evs) != 1 {
		t.Fatalf("open %+v", evs)
	}
	if _, err := d.Exec(ctx, `UPDATE host_security_baseline_keys SET last_seen = now() - interval '400 days' WHERE host_id = $1 AND kind = 'listener'`, host); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Queries.DeleteStaleLearnedHostSecurityBaselineKeys(ctx, pgtime.From(time.Now().Add(-24*time.Hour))); err != nil {
		t.Fatal(err)
	}
	if got := keysOfKind(t, ctx, d, host, "listener"); !slices.Equal(got, []string{"tcp:22"}) {
		t.Fatalf("after prune %v, want only the missing port kept", got)
	}
}

func TestMergeExtraPaths(t *testing.T) {
	var host, global []string
	for i := range 30 {
		host = append(host, fmt.Sprintf("/etc/host%02d.conf", i))
	}
	// Five of the global paths are also host paths; one is no longer valid.
	global = append(global, host[:5]...)
	global = append(global, "/root/bad")
	for i := range 30 {
		global = append(global, fmt.Sprintf("/opt/global%02d.conf", i))
	}
	eff, dropped := MergeExtraPaths(host, global)
	if len(eff) != maxSecurityExtraPaths {
		t.Fatalf("effective has %d paths", len(eff))
	}
	if !slices.IsSorted(eff) {
		t.Error("effective not sorted")
	}
	for _, p := range host {
		if !slices.Contains(eff, p) {
			t.Errorf("host path %s left out", p)
		}
	}
	// 30 host + 20 global fit; the last 10 global paths are dropped, in order.
	want := []string{}
	for i := 20; i < 30; i++ {
		want = append(want, fmt.Sprintf("/opt/global%02d.conf", i))
	}
	if !slices.Equal(dropped, want) {
		t.Errorf("dropped %v\nwant    %v", dropped, want)
	}
	if slices.Contains(eff, "/root/bad") {
		t.Error("invalid stored path sent")
	}
	eff, dropped = MergeExtraPaths(nil, []string{"/etc/b", "/etc/a"})
	if !slices.Equal(eff, []string{"/etc/a", "/etc/b"}) || len(dropped) != 0 || dropped == nil {
		t.Errorf("small merge %v %v", eff, dropped)
	}
}

// Rows with the same lsm|profile|op|comm open one event whose count is
// their sum, with the busiest row's fields and every target listed.
func TestCheckMacDenialsSumsRows(t *testing.T) {
	row := func(target, denied string, count int) secMacDenial {
		return secMacDenial{LSM: "apparmor", Profile: "/usr/sbin/nginx", Op: "open", Class: "file", Denied: denied,
			Comm: "nginx", Exe: "/usr/sbin/nginx", Target: target, Count: count}
	}
	d := &secMacDenialsData{LSM: "apparmor", Mode: "enforcing", Total: 9, Denials: []secMacDenial{
		row("/etc/shadow", "r", 2), row("/etc/gshadow", "r", 5), row("/etc/shadow", "w", 1),
		{LSM: "apparmor", Profile: "/usr/sbin/cupsd", Op: "open", Comm: "cupsd", Target: "/etc/x", Count: 1},
	}}
	var in security.Input
	calls := map[string]int{}
	events, clean := checkMacDenials("h1", d, false, func(kind, key string, _ bool) bool {
		calls[key]++
		return true
	}, &in)
	if clean || len(events) != 2 || len(in.MacDenials) != 2 {
		t.Fatalf("events %+v clean %v labels %v", events, clean, in.MacDenials)
	}
	for k, n := range calls {
		if n != 1 {
			t.Errorf("observe called %d times for %s", n, k)
		}
	}
	ev := events[0].evidence
	if events[0].key != "mac:h1:apparmor|/usr/sbin/nginx|open|nginx" || ev["count"] != 8 || ev["target"] != "/etc/gshadow" {
		t.Fatalf("event %+v", events[0])
	}
	if ts, _ := ev["targets"].([]string); !slices.Equal(ts, []string{"/etc/shadow", "/etc/gshadow"}) {
		t.Errorf("targets %v", ev["targets"])
	}
	if _, ok := events[1].evidence["targets"]; ok || events[1].evidence["count"] != 1 {
		t.Errorf("single-row group %+v", events[1].evidence)
	}
}

// The overview shows the audit rules version the agent reports, so the
// Security tab can offer an update; a missing value stays unknown.
func TestSecurityIngestAuditRulesVersion(t *testing.T) {
	ctx, d, s, host := newIngestHost(t)
	salt := saltID(t, ctx, d, host)
	mustIngest(t, ctx, s, host, report(salt))
	if v := overview(t, ctx, s, host).Latest.AuditRulesVersion; v != nil {
		t.Fatalf("old agent: version %d", *v)
	}
	mustIngest(t, ctx, s, host, report(salt, with(CollectorPrivesc, map[string]any{"count": 1, "rules_version": 1}, ""),
		with(CollectorFileAccess, map[string]any{"hits": []any{}, "rules_version": 1}, "")))
	if v := overview(t, ctx, s, host).Latest.AuditRulesVersion; v == nil || *v != 1 {
		t.Fatalf("version 1: %v", v)
	}
	// Only file_access reports it: still taken.
	mustIngest(t, ctx, s, host, report(salt, with(CollectorFileAccess, map[string]any{"hits": []any{}, "rules_version": 2}, "")))
	if v := overview(t, ctx, s, host).Latest.AuditRulesVersion; v == nil || *v != 2 {
		t.Fatalf("version 2: %v", v)
	}
	// Both checks fail: the version is no longer known.
	failed := func(r *SecurityReport) {
		r.Collectors[CollectorPrivesc] = SecurityCollectorResult{Status: "error", Reason: "auditd is not running"}
		r.Collectors[CollectorFileAccess] = SecurityCollectorResult{Status: "error", Reason: "auditd is not running"}
	}
	mustIngest(t, ctx, s, host, report(salt, failed))
	if v := overview(t, ctx, s, host).Latest.AuditRulesVersion; v != nil {
		t.Fatalf("failed checks kept version %d", *v)
	}
	for _, bad := range []int{-1, maxAuditRulesVersion + 1} {
		if _, err := s.Ingest(ctx, host, report(salt, with(CollectorPrivesc, map[string]any{"count": 1, "rules_version": bad}, ""))); err == nil {
			t.Errorf("rules_version %d accepted", bad)
		}
	}
}

// Thread counts (item 7): shown in the overview, nil when not reported, and
// the high_threads cap matches the agent's (50).
func TestSecurityIngestProcessThreads(t *testing.T) {
	ctx, d, s, host := newIngestHost(t)
	salt := saltID(t, ctx, d, host)
	ht := make([]map[string]any, maxSecurityHighThreads)
	for i := range ht {
		ht[i] = map[string]any{"comm": "java", "exe": "/usr/lib/jvm/bin/java", "threads": 1001 + i}
	}
	procs := map[string]any{"total": 200, "zombies": 0, "threads": 90000,
		"high_fd":      []map[string]any{{"name": "java", "fds": 500, "exe": "/usr/lib/jvm/bin/java", "threads": 1200}},
		"high_mem":     []map[string]any{{"comm": "java", "exe": "/usr/lib/jvm/bin/java", "rss_mb": 4096, "threads": 1200}},
		"high_threads": ht}
	mustIngest(t, ctx, s, host, report(salt, with(CollectorProcesses, procs, "")))
	p := overview(t, ctx, s, host).Latest.Processes
	if p == nil || p.Threads == nil || *p.Threads != 90000 || len(p.HighThreads) != maxSecurityHighThreads ||
		p.HighThreads[0].Threads != 1001 || len(p.HighMem) != 1 || p.HighMem[0].Threads == nil || *p.HighMem[0].Threads != 1200 {
		t.Fatalf("processes %+v", p)
	}

	// An old agent sends no thread fields: they stay absent, not 0.
	mustIngest(t, ctx, s, host, report(salt, with(CollectorProcesses, map[string]any{"total": 10, "zombies": 0, "high_fd": []any{},
		"high_mem": []map[string]any{{"comm": "java", "rss_mb": 2048}}}, "")))
	p = overview(t, ctx, s, host).Latest.Processes
	if p == nil || p.Threads != nil || len(p.HighThreads) != 0 || p.HighMem[0].Threads != nil {
		t.Fatalf("old agent processes %+v", p)
	}
	b, _ := json.Marshal(p)
	if strings.Contains(string(b), `"threads"`) {
		t.Errorf("old agent view shows threads: %s", b)
	}

	bad := map[string]map[string]any{
		"one over the cap":      {"total": 1, "high_threads": append(slices.Clone(ht), ht[0])},
		"negative total":        {"total": 1, "threads": -1},
		"negative high_threads": {"total": 1, "high_threads": []map[string]any{{"comm": "x", "threads": -1}}},
		"negative high_mem":     {"total": 1, "high_mem": []map[string]any{{"comm": "x", "rss_mb": 1, "threads": -1}}},
		"negative high_fd":      {"total": 1, "high_fd": []map[string]any{{"name": "x", "fds": 1, "threads": -1}}},
		"relative exe":          {"total": 1, "high_threads": []map[string]any{{"comm": "x", "exe": "bin/x", "threads": 1}}},
	}
	for name, data := range bad {
		var verr *SecurityValidationError
		if _, err := s.Ingest(ctx, host, report(salt, with(CollectorProcesses, data, ""))); !errors.As(err, &verr) {
			t.Errorf("%s: err %v, want a validation error", name, err)
		}
	}
}

// A newer agent or an added extra path starts watching files that were
// always there: their first report is learned, not drift. A core path, a
// later change, and a new file next to a non-core path already learned
// are still drift.
func TestSecurityIngestConfigFirstSightLearned(t *testing.T) {
	ctx, d, s, host, salt := diffHost(t)
	upgrade := []map[string]any{
		cfgEntry("/etc/fstab", sha('a'), nil),
		cfgEntry("/etc/pam.d/common-session", sha('a'), nil),
		cfgEntry("/etc/pam.d/su", sha('a'), nil),    // core only on FreeBSD
		cfgEntry("/etc/pam.d/login", sha('a'), nil), // core only on FreeBSD
		cfgEntry("/etc/nginx/nginx.conf", sha('a'), nil),
		cfgEntry("/opt/app/conf/app.yml", sha('a'), nil),
	}
	mustIngest(t, ctx, s, host, report(salt, withCfgs(upgrade...)))
	if evs := openOfType(t, ctx, d, host, "config_drift"); len(evs) != 0 {
		t.Fatalf("first sight opened %+v", evs)
	}
	if hasCode(t, ctx, d, host, security.CodeConfigDrift) {
		t.Fatalf("first sight scored: %v", factorCodes(t, ctx, d, host))
	}
	if got := keysOfKind(t, ctx, d, host, "config"); !slices.Contains(got, "/etc/fstab@"+sha('a')) {
		t.Fatalf("not learned: %v", got)
	}

	later := append(slices.Clone(upgrade[1:]),
		cfgEntry("/etc/fstab", sha('b'), nil),          // changed after its baseline
		cfgEntry("/etc/pam.d/backdoor", sha('a'), nil), // new next to a learned pam.d file
		cfgEntry("/etc/cron.d/job", sha('a'), nil),     // core: watched by every agent
		cfgEntry("/etc/redis/redis.conf", sha('a'), nil),
	)
	mustIngest(t, ctx, s, host, report(salt, withCfgs(later...)))
	var paths []string
	for _, e := range openOfType(t, ctx, d, host, "config_drift") {
		paths = append(paths, evidenceOf(t, e)["path"].(string))
	}
	slices.Sort(paths)
	if want := []string{"/etc/cron.d/job", "/etc/fstab", "/etc/pam.d/backdoor"}; !slices.Equal(paths, want) {
		t.Fatalf("drift %v, want %v", paths, want)
	}
}

// The FreeBSD agent always watched pam.d/su, so a first report of it there
// is a new file, not an upgrade.
func TestSecurityIngestConfigFirstSightFreeBSD(t *testing.T) {
	ctx, d, s, host, salt := diffHost(t)
	if _, err := d.Exec(ctx, `UPDATE hosts SET os_type = 'FreeBSD' WHERE id = $1`, host); err != nil {
		t.Fatal(err)
	}
	mustIngest(t, ctx, s, host, report(salt, withCfgs(
		cfgEntry("/etc/pam.d/su", sha('a'), nil),
		cfgEntry("/etc/pam.d/other", sha('a'), nil),
	)))
	var paths []string
	for _, e := range openOfType(t, ctx, d, host, "config_drift") {
		paths = append(paths, evidenceOf(t, e)["path"].(string))
	}
	if want := []string{"/etc/pam.d/su"}; !slices.Equal(paths, want) {
		t.Fatalf("drift %v, want %v", paths, want)
	}
}

func TestFirstSightLearn(t *testing.T) {
	seen := map[string]time.Time{"/etc/passwd": {}, "/etc/pam.d/sshd": {}, "/etc/nginx/conf.d/a.conf": {}}
	for p, want := range map[string]bool{
		"/etc/fstab":                            true,  // only core neighbours
		"/etc/pam.d/common-auth":                false, // core
		"/etc/pam.d/other":                      true,  // only a core neighbour
		"/etc/nginx/conf.d/b.conf":              false, // a learned non-core neighbour
		"/etc/sudoers.d/x":                      false, // core drop-in
		"/etc/passwd":                           false, // seen
		"/opt/app/x.yml":                        true,
		"D:/Windows/System32/drivers/etc/hosts": false, // the Windows agent's only file
	} {
		if got := firstSightLearn(p, "Ubuntu", seen, map[string]bool{}); got != want {
			t.Errorf("%s: %v, want %v", p, got, want)
		}
	}
	if firstSightLearn("/etc/fstab", "Ubuntu", map[string]time.Time{}, map[string]bool{"/etc/fstab": true}) {
		t.Error("a path with stored attributes was seen")
	}
	// The Linux agent never watched pam.d/su or pam.d/login, so after an
	// upgrade they are old files; the FreeBSD agent did, so there they are new.
	for _, tc := range []struct {
		os, path string
		want     bool
	}{
		{"Ubuntu", "/etc/pam.d/su", true},
		{"Debian", "/etc/pam.d/login", true},
		{"FreeBSD", "/etc/pam.d/su", false},
		{"pfSense", "/etc/pam.d/login", false},
		{"FreeBSD", "/etc/shadow", true},
		{"Ubuntu", "/etc/master.passwd", true},
		{"Ubuntu", "/etc/shadow", false},
	} {
		if got := firstSightLearn(tc.path, tc.os, map[string]time.Time{"/etc/pam.d/sshd": {}}, map[string]bool{}); got != tc.want {
			t.Errorf("%s on %s: %v, want %v", tc.path, tc.os, got, tc.want)
		}
	}
}

package store

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/PatchMon/PatchMon/server-source-code/internal/database"
	"github.com/PatchMon/PatchMon/server-source-code/internal/db"
	"github.com/jackc/pgx/v5"
)

func overview(t *testing.T, ctx context.Context, s *SecurityStore, host string) *SecurityOverview {
	t.Helper()
	ov, err := s.Overview(ctx, host, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	return ov
}

// eventID finds the event with this type in the overview.
func eventID(t *testing.T, ov *SecurityOverview, typ string) string {
	t.Helper()
	for _, e := range ov.Events {
		if e.Type == typ && e.ResolvedAt == nil {
			return e.ID
		}
	}
	t.Fatalf("no open %s event in %+v", typ, ov.Events)
	return ""
}

func keySource(t *testing.T, ctx context.Context, d *database.DB, host, kind, key string) string {
	t.Helper()
	var src string
	err := d.RawQueryRow(ctx, `SELECT source FROM host_security_baseline_keys WHERE host_id = $1 AND kind = $2 AND key = $3`, host, kind, key).Scan(&src)
	if errors.Is(err, pgx.ErrNoRows) {
		return ""
	}
	if err != nil {
		t.Fatal(err)
	}
	return src
}

var tmpRun = with(CollectorTmpExec, map[string]any{"execs": []map[string]any{{"path": "/tmp/x/run.sh", "sha256": sha('d')}}}, "")

func TestSecurityOverviewBeforeAndAfterReports(t *testing.T) {
	ctx, d, s, host := newIngestHost(t)
	if _, err := s.Overview(ctx, "missing-host", time.Now().UTC()); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatalf("unknown host: %v", err)
	}
	ov := overview(t, ctx, s, host)
	if !ov.Settings.Enabled || ov.State != nil || ov.Latest != nil || len(ov.Events) != 0 || len(ov.Trend) != 0 {
		t.Fatalf("before any report: %+v", ov)
	}
	if ov.Learning.LearningSamples != 10 || ov.Learning.LearnedSamples != 50 {
		t.Fatalf("learning limits: %+v", ov.Learning)
	}

	rep := report(saltID(t, ctx, d, host), func(r *SecurityReport) {
		delete(r.Collectors, CollectorPrivesc)
		r.Collectors[CollectorFileAccess] = SecurityCollectorResult{Status: "unavailable", Reason: "auditd is not running"}
	})
	if _, err := s.Ingest(ctx, host, rep); err != nil {
		t.Fatal(err)
	}
	ov = overview(t, ctx, s, host)
	if ov.State == nil || ov.State.Phase != "learning" || ov.State.SampleCount != 1 || ov.State.Stale {
		t.Fatalf("state: %+v", ov.State)
	}
	l := ov.Latest
	if l == nil || l.CoverageOK != 9 || l.CoverageTotal != 13 {
		t.Fatalf("latest: %+v", l)
	}
	if c := l.Checks[CollectorFileAccess]; c.Status != "unavailable" || c.Reason != "auditd is not running" {
		t.Fatalf("file_access check: %+v", c)
	}
	if c := l.Checks[CollectorPrivesc]; c.Status != "error" || c.Reason == "" {
		t.Fatalf("a missing check must say why: %+v", c)
	}
	if c := l.Checks[CollectorListeners]; c.Status != "ok" || c.Reason != "" {
		t.Fatalf("listeners check: %+v", c)
	}
	if len(ov.Trend) != 1 || ov.Trend[0].CoverageTotal != 13 {
		t.Fatalf("trend: %+v", ov.Trend)
	}
	found := false
	for _, k := range ov.Keys {
		found = found || (k.Kind == "listener" && k.Key == "tcp:22" && k.Source == "learned")
	}
	if !found {
		t.Fatalf("learned listener missing from keys: %+v", ov.Keys)
	}

	// Stale once no report came for three intervals.
	if _, err := d.Exec(ctx, `UPDATE host_security_state SET last_report_at = now() - interval '1 hour' WHERE host_id = $1`, host); err != nil {
		t.Fatal(err)
	}
	if ov = overview(t, ctx, s, host); !ov.State.Stale {
		t.Fatal("a host silent for an hour must be stale")
	}
}

func TestSecurityAcceptListener(t *testing.T) {
	ctx, d, s, host := newIngestHost(t)
	salt := saltID(t, ctx, d, host)
	if _, err := s.Ingest(ctx, host, report(salt)); err != nil {
		t.Fatal(err)
	}
	learned(t, d, host)
	if _, err := s.Ingest(ctx, host, report(salt, backdoor)); err != nil {
		t.Fatal(err)
	}
	ov := overview(t, ctx, s, host)
	id := eventID(t, ov, "new_listener")
	for _, e := range ov.Events {
		if e.ID == id && !e.Acceptable {
			t.Fatal("a new listener must be acceptable")
		}
	}
	res, err := s.AcceptEvent(ctx, host, id, "")
	if err != nil {
		t.Fatal(err)
	}
	if res.Kind != "listener" || res.Key != "tcp:4444" || res.Resolved != 1 {
		t.Fatalf("accept: %+v", res)
	}
	if src := keySource(t, ctx, d, host, "listener", "tcp:4444"); src != "accepted" {
		t.Fatalf("source %q", src)
	}
	if isOpen(t, ctx, d, host, "lst:"+host+":tcp:4444") {
		t.Fatal("accept must close the event")
	}

	// The next report finds the port known: no event, and the set's hash is accepted.
	got, err := s.Ingest(ctx, host, report(salt, backdoor))
	if err != nil {
		t.Fatal(err)
	}
	if isOpen(t, ctx, d, host, "lst:"+host+":tcp:4444") || got.AcceptedHashes[CollectorListeners] != "h-lst-2" {
		t.Fatalf("after accept: open=%v hashes=%v", isOpen(t, ctx, d, host, "lst:"+host+":tcp:4444"), got.AcceptedHashes)
	}

	// Accepting again never downgrades a pinned key.
	if err := s.ChangeBaselineKey(ctx, host, "listener", "tcp:4444", SecurityKeyPin, ""); err != nil {
		t.Fatal(err)
	}
	if _, err := s.AcceptEvent(ctx, host, id, ""); err != nil {
		t.Fatal(err)
	}
	if src := keySource(t, ctx, d, host, "listener", "tcp:4444"); src != "pinned" {
		t.Fatalf("accept downgraded a pinned key to %q", src)
	}
}

func TestSecurityAcceptPasswordChangeAcceptsTheConfig(t *testing.T) {
	ctx, d, s, host := newIngestHost(t)
	salt := saltID(t, ctx, d, host)
	if _, err := s.Ingest(ctx, host, report(salt)); err != nil {
		t.Fatal(err)
	}
	learned(t, d, host)
	shadow := with(CollectorConfigs, []map[string]any{{"path": "/etc/shadow", "sha256": sha('c')}}, "h-cfg-4")
	if _, err := s.Ingest(ctx, host, report(salt, shadow)); err != nil {
		t.Fatal(err)
	}
	res, err := s.AcceptEvent(ctx, host, eventID(t, overview(t, ctx, s, host), "password_change"), "")
	if err != nil {
		t.Fatal(err)
	}
	if res.Kind != "config" || res.Key != "/etc/shadow@"+sha('c') || res.Resolved != 2 {
		t.Fatalf("accept: %+v", res)
	}
	if isOpen(t, ctx, d, host, "cfg:"+host+":/etc/shadow") || isOpen(t, ctx, d, host, "pw:"+host) {
		t.Fatal("both the config and password events must close")
	}
	if _, err := s.Ingest(ctx, host, report(salt, shadow)); err != nil {
		t.Fatal(err)
	}
	if ev := openEvents(t, ctx, d, host); len(ev) != 0 {
		t.Fatalf("an accepted hash must not reopen anything: %v", ev)
	}
	// A later, different hash of the same file is new again.
	if _, err := s.Ingest(ctx, host, report(salt, with(CollectorConfigs, []map[string]any{{"path": "/etc/shadow", "sha256": sha('e')}}, "h-cfg-5"))); err != nil {
		t.Fatal(err)
	}
	if !isOpen(t, ctx, d, host, "cfg:"+host+":/etc/shadow") {
		t.Fatal("a new hash after the accepted one must open an event")
	}
}

func TestSecurityAcceptAndResolveRefusals(t *testing.T) {
	ctx, d, s, host := newIngestHost(t)
	salt := saltID(t, ctx, d, host)
	if _, err := s.Ingest(ctx, host, report(salt)); err != nil {
		t.Fatal(err)
	}
	learned(t, d, host)
	if _, err := s.Ingest(ctx, host, report(salt, tmpRun)); err != nil {
		t.Fatal(err)
	}
	id := eventID(t, overview(t, ctx, s, host), "tmp_exec")
	if _, err := s.AcceptEvent(ctx, host, id, ""); !errors.Is(err, ErrSecurityNotAcceptable) {
		t.Fatalf("a program run from /tmp is never baseline: %v", err)
	}
	if _, err := s.AcceptEvent(ctx, host, "no-such-event", ""); !errors.Is(err, ErrSecurityNotFound) {
		t.Fatalf("unknown event: %v", err)
	}
	_, _, _, other := newIngestHost(t)
	if _, err := s.AcceptEvent(ctx, other, id, ""); !errors.Is(err, ErrSecurityNotFound) {
		t.Fatalf("another host's event must not be found: %v", err)
	}
	if err := s.ResolveEvent(ctx, other, id); !errors.Is(err, ErrSecurityNotFound) {
		t.Fatalf("resolve on another host: %v", err)
	}
	if _, err := s.AcceptEvent(ctx, "missing-host", id, ""); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatalf("unknown host: %v", err)
	}

	if err := s.ResolveEvent(ctx, host, id); err != nil {
		t.Fatal(err)
	}
	if isOpen(t, ctx, d, host, "tmp:"+host+":"+sha('d')) {
		t.Fatal("resolve must close the event")
	}
	if ev := openEvents(t, ctx, d, host); len(ev) != 0 {
		t.Fatalf("only that event was open: %v", ev)
	}
}

func TestSecurityChangeBaselineKey(t *testing.T) {
	ctx, d, s, host := newIngestHost(t)
	salt := saltID(t, ctx, d, host)
	if _, err := s.Ingest(ctx, host, report(salt)); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ action, want string }{{SecurityKeyPin, "pinned"}, {SecurityKeyUnpin, "accepted"}} {
		if err := s.ChangeBaselineKey(ctx, host, "listener", "tcp:22", tc.action, ""); err != nil {
			t.Fatal(err)
		}
		if src := keySource(t, ctx, d, host, "listener", "tcp:22"); src != tc.want {
			t.Fatalf("%s: source %q", tc.action, src)
		}
	}

	var invalid *SecurityValidationError
	for _, tc := range []struct{ kind, key, action string }{
		{"argv", "x", SecurityKeyPin}, {"listener", "", SecurityKeyPin}, {"listener", "tcp:22", "delete"},
	} {
		if err := s.ChangeBaselineKey(ctx, host, tc.kind, tc.key, tc.action, ""); !errors.As(err, &invalid) {
			t.Fatalf("%+v must be refused: %v", tc, err)
		}
	}
	if err := s.ChangeBaselineKey(ctx, host, "listener", "tcp:9", SecurityKeyPin, ""); !errors.Is(err, ErrSecurityNotFound) {
		t.Fatalf("pinning an unknown key must not create it: %v", err)
	}
	if src := keySource(t, ctx, d, host, "listener", "tcp:9"); src != "" {
		t.Fatalf("unknown key was created as %q", src)
	}

	// Remove forgets the key and the check's accepted hash, so the agent has
	// to send the full list again.
	if err := s.ChangeBaselineKey(ctx, host, "listener", "tcp:22", SecurityKeyRemove, ""); err != nil {
		t.Fatal(err)
	}
	if src := keySource(t, ctx, d, host, "listener", "tcp:22"); src != "" {
		t.Fatalf("removed key still there as %q", src)
	}
	if err := s.ChangeBaselineKey(ctx, host, "listener", "tcp:22", SecurityKeyRemove, ""); !errors.Is(err, ErrSecurityNotFound) {
		t.Fatalf("second remove: %v", err)
	}
	learned(t, d, host)
	res, err := s.Ingest(ctx, host, report(salt, func(r *SecurityReport) {
		r.Collectors[CollectorListeners] = SecurityCollectorResult{Status: "ok", Hash: "h-lst-1"}
	}))
	if err != nil || !res.SnapshotRequired {
		t.Fatalf("after remove the old hash must not count as unchanged: %+v, %v", res, err)
	}
	if _, err := s.Ingest(ctx, host, report(salt)); err != nil {
		t.Fatal(err)
	}
	if !isOpen(t, ctx, d, host, "lst:"+host+":tcp:22") {
		t.Fatal("a removed listener that is still there must open an event")
	}
	if err := s.ChangeBaselineKey(ctx, "missing-host", "listener", "tcp:22", SecurityKeyPin, ""); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatalf("unknown host: %v", err)
	}
}

// --- persistence checks: accept ------------------------------------------------

func storedEvent(typ string, evidence map[string]any) db.HostSecurityEvent {
	return db.HostSecurityEvent{Type: typ, Evidence: raw(evidence)}
}

func TestBaselineEntriesSSHKeyForms(t *testing.T) {
	u := testUser(10)
	good := []string{
		u + "|" + testFP(1) + "|",
		u + "|" + testFP(1) + "|" + testH16(2),
		u + "|bad:" + testH16(3),
		u + "|principal:" + testH16(4),
		u + "|big:" + akPath,
		u + "|link:" + akPath + "#" + testH16(5),
	}
	got, err := baselineEntries(storedEvent("ssh_key_change", map[string]any{"user": u, "accept": good}))
	if err != nil || len(got) != len(good) {
		t.Fatalf("entries %v, %v", got, err)
	}
	for i, e := range got {
		if e[0] != "ssh_key" || e[1] != good[i] {
			t.Fatalf("entry %d = %v", i, e)
		}
	}
	if got, err := baselineEntries(storedEvent("ssh_key_change", map[string]any{"scope": "ca", "accept": []string{"ca|" + testFP(1)}})); err != nil || got[0][1] != "ca|"+testFP(1) {
		t.Fatalf("ca entry %v, %v", got, err)
	}
	for _, bad := range [][]string{
		{u + "|" + testFP(1) + "|" + testH16(2), "ssh-ed25519 AAAA"},
		{testUser(11) + "|" + testFP(1) + "|"},
		{u + "|bad:not-a-hash"},
		{u + "|link:" + akPath},
		{"ca|" + testFP(1)},
		{},
	} {
		if _, err := baselineEntries(storedEvent("ssh_key_change", map[string]any{"user": u, "accept": bad})); !errors.Is(err, ErrSecurityNotAcceptable) {
			t.Fatalf("%v must not be acceptable: %v", bad, err)
		}
	}
	if _, err := baselineEntries(storedEvent("ssh_key_change", map[string]any{"user": "alice", "accept": []string{"alice|" + testFP(1) + "|"}})); err == nil {
		t.Fatal("a plain user must not be acceptable")
	}
}

func TestBaselineEntryUnit(t *testing.T) {
	kind, key, err := baselineEntry(storedEvent("unit_change", map[string]any{"path": unitA, "sha256": sha('a')}))
	if err != nil || kind != "unit" || key != unitA+"@"+sha('a') {
		t.Fatalf("unit entry %s %s %v", kind, key, err)
	}
	if _, _, err := baselineEntry(storedEvent("unit_change", map[string]any{"path": unitA, "sha256": "x"})); err == nil {
		t.Fatal("bad sha must not be acceptable")
	}
}

func TestBaselineEntryModuleAndTaint(t *testing.T) {
	if kind, key, err := baselineEntry(storedEvent("new_kernel_module", map[string]any{"module": "vboxdrv"})); err != nil || kind != "module" || key != "vboxdrv" {
		t.Fatalf("module entry %s %s %v", kind, key, err)
	}
	if _, _, err := baselineEntry(storedEvent("new_kernel_module", map[string]any{"module": "a b"})); err == nil {
		t.Fatal("bad module name must not be acceptable")
	}
	if kind, key, err := baselineEntry(storedEvent("kernel_taint", map[string]any{"bits": "1000", "boot": testH16(1)})); err != nil ||
		kind != "module" || key != "taint:"+testH16(1)+":1000" {
		t.Fatalf("taint entry %s %s %v", kind, key, err)
	}
	if _, _, err := baselineEntry(storedEvent("kernel_taint", map[string]any{"bits": "zz", "boot": testH16(1)})); err == nil {
		t.Fatal("bad bits must not be acceptable")
	}
}

func TestBaselineEntrySetuidWithCaps(t *testing.T) {
	kind, key, err := baselineEntry(storedEvent("setuid_change", map[string]any{"path": "/usr/bin/x", "sha256": sha('a'), "caps": "cap_setuid+ep"}))
	if err != nil || kind != "setuid" || key != "/usr/bin/x@"+sha('a')+";caps=cap_setuid+ep" {
		t.Fatalf("setuid entry %s %s %v", kind, key, err)
	}
	if _, key, _ := baselineEntry(storedEvent("setuid_change", map[string]any{"path": "/usr/bin/x", "sha256": sha('a')})); key != "/usr/bin/x@"+sha('a') {
		t.Fatalf("no caps: %s", key)
	}
	if _, _, err := baselineEntry(storedEvent("setuid_change", map[string]any{"path": "/usr/bin/x", "sha256": sha('a'), "caps": "x;y"})); err == nil {
		t.Fatal("bad caps must not be acceptable")
	}
}

func TestAcceptSSHEventAcceptsAllListedKeys(t *testing.T) {
	ctx, d, s, host, salt := sshHost(t, testFP(1))
	rep := report(salt, withSSH("h-ssh-2", sshFile(akPath, testUser(10), testFP(1), testFP(2), testFP(3))))
	mustIngest(t, ctx, s, host, rep)
	id := eventID(t, overview(t, ctx, s, host), "ssh_key_change")
	res, err := s.AcceptEvent(ctx, host, id, "")
	if err != nil || res.Kind != "ssh_key" || res.Resolved != 1 {
		t.Fatalf("accept %+v, %v", res, err)
	}
	for _, fp := range []string{testFP(2), testFP(3)} {
		if src := keySource(t, ctx, d, host, "ssh_key", testUser(10)+"|"+fp+"|"); src != "accepted" {
			t.Fatalf("%s source %q", fp, src)
		}
	}
	got := mustIngest(t, ctx, s, host, rep)
	if len(openOfType(t, ctx, d, host, "ssh_key_change")) != 0 || got.AcceptedHashes[CollectorSSHKeys] != "h-ssh-2" {
		t.Fatalf("after accept: hashes %v", got.AcceptedHashes)
	}
}

func TestAcceptSetuidEventNextReportAcceptsHash(t *testing.T) {
	ctx, d, s, host, salt := suidHost(t, suid("/usr/bin/sudo", sha('a')))
	f := suid("/usr/bin/sudo", sha('b'))
	f["caps"] = "cap_setuid+ep"
	rep := report(salt, withSetuid("h-s-2", false, f))
	if res := mustIngest(t, ctx, s, host, rep); res.AcceptedHashes[CollectorSetuid] == "h-s-2" {
		t.Fatal("hash must be held while the event is open")
	}
	id := eventID(t, overview(t, ctx, s, host), "setuid_change")
	if res, err := s.AcceptEvent(ctx, host, id, ""); err != nil || res.Key != "/usr/bin/sudo@"+sha('b')+";caps=cap_setuid+ep" {
		t.Fatalf("accept %+v, %v", res, err)
	}
	got := mustIngest(t, ctx, s, host, rep)
	if got.AcceptedHashes[CollectorSetuid] != "h-s-2" || len(openOfType(t, ctx, d, host, "setuid_change")) != 0 {
		t.Fatalf("the next report must accept the hash: %v", got.AcceptedHashes)
	}
}

func TestAcceptableEventPersistenceTypes(t *testing.T) {
	for _, typ := range []string{"ssh_key_change", "unit_change", "new_kernel_module", "kernel_taint", "setuid_change"} {
		if !acceptableEvent(typ, nil) {
			t.Fatalf("%s must be acceptable", typ)
		}
	}
	if acceptableEvent("persistence_note", nil) {
		t.Fatal("a note has nothing to accept")
	}
}

func TestSecurityKeyCollectorNewKinds(t *testing.T) {
	want := map[string]string{"ssh_key": CollectorSSHKeys, "unit": CollectorSystemdUnits, "module": CollectorKernelModules, "setuid": CollectorSetuid}
	for k, c := range want {
		if securityKeyCollector[k] != c {
			t.Fatalf("%s -> %q, want %q", k, securityKeyCollector[k], c)
		}
	}
}

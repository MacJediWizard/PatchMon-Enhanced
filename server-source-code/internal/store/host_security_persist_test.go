package store

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/PatchMon/PatchMon/server-source-code/internal/database"
	"github.com/PatchMon/PatchMon/server-source-code/internal/db"
	"github.com/PatchMon/PatchMon/server-source-code/internal/security"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"
)

// --- helpers -----------------------------------------------------------------

func testFP(i int) string   { return fmt.Sprintf("SHA256:%043d", i) }
func testUser(i int) string { return fmt.Sprintf("user_%08x", i) }
func testH16(i int) string  { return fmt.Sprintf("%016x", i) }

func sshFile(path, user string, fps ...string) map[string]any {
	keys := []map[string]any{}
	for _, fp := range fps {
		keys = append(keys, map[string]any{"fp": fp, "type": "ssh-ed25519"})
	}
	return map[string]any{"path": path, "user": user, "keys": keys}
}

func withSSH(hash string, files ...map[string]any) reportOpt {
	if files == nil {
		files = []map[string]any{}
	}
	return with(CollectorSSHKeys, map[string]any{"files": files}, hash)
}

func unitEntry(path, sha, pkg string, changed *time.Time) map[string]any {
	u := map[string]any{"path": path, "sha256": sha, "mode": "0644", "owner": "root", "pkg": pkg}
	if changed != nil {
		u["pkg_changed_at"] = changed
	}
	return u
}

func withUnits(hash string, units ...map[string]any) reportOpt {
	if units == nil {
		units = []map[string]any{}
	}
	return with(CollectorSystemdUnits, map[string]any{"units": units}, hash)
}

func module(name, taint string) map[string]any { return map[string]any{"name": name, "taint": taint} }

func withModules(tainted *uint64, boot string, mods ...map[string]any) reportOpt {
	if mods == nil {
		mods = []map[string]any{}
	}
	d := map[string]any{"modules": mods, "boot": boot}
	if tainted != nil {
		d["tainted"] = *tainted
	}
	return with(CollectorKernelModules, d, "")
}

func suid(path, sha string) map[string]any {
	return map[string]any{"path": path, "sha256": sha, "mode": "4755", "owner": "root", "priv": true}
}

func withSetuid(hash string, swept bool, files ...map[string]any) reportOpt {
	if files == nil {
		files = []map[string]any{}
	}
	return with(CollectorSetuid, map[string]any{"files": files, "swept": swept}, hash)
}

// persistLearned ends both the host's learning window and the persistence
// checks' own key-learning windows.
func persistLearned(t *testing.T, ctx context.Context, d *database.DB, host string) {
	t.Helper()
	learned(t, d, host)
	for _, metric := range []string{"seen:" + CollectorSSHKeys, "seen:" + CollectorSystemdUnits, "seen:" + CollectorKernelModules,
		"seen:" + CollectorSetuid, setuidSweptMetric} {
		if _, err := d.Exec(ctx, `INSERT INTO host_security_baselines (host_id, metric, n) VALUES ($1, $2, 60)
			ON CONFLICT (host_id, metric) DO UPDATE SET n = 60`, host, metric); err != nil {
			t.Fatal(err)
		}
	}
}

func mustIngest(t *testing.T, ctx context.Context, s *SecurityStore, host string, rep *SecurityReport) *SecurityIngestResult {
	t.Helper()
	res, err := s.Ingest(ctx, host, rep)
	if err != nil {
		t.Fatal(err)
	}
	return res
}

// openOfType lists the open events of one type.
func openOfType(t *testing.T, ctx context.Context, d *database.DB, host, typ string) []db.HostSecurityEvent {
	t.Helper()
	evs, err := d.Queries.ListHostSecurityEvents(ctx, db.ListHostSecurityEventsParams{HostID: host, Limit: 500})
	if err != nil {
		t.Fatal(err)
	}
	var out []db.HostSecurityEvent
	for _, e := range evs {
		if e.Type == typ && !e.ResolvedAt.Valid {
			out = append(out, e)
		}
	}
	return out
}

func evidenceOf(t *testing.T, e db.HostSecurityEvent) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(e.Evidence, &m); err != nil {
		t.Fatal(err)
	}
	return m
}

func keysOfKind(t *testing.T, ctx context.Context, d *database.DB, host, kind string) []string {
	t.Helper()
	rows, err := d.Queries.ListHostSecurityBaselineKeys(ctx, host)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, k := range rows {
		if k.Kind == kind {
			out = append(out, k.Key)
		}
	}
	slices.Sort(out)
	return out
}

func baselineN(t *testing.T, ctx context.Context, d *database.DB, host, metric string) int {
	t.Helper()
	var n int
	if err := d.RawQueryRow(ctx, `SELECT COALESCE((SELECT n FROM host_security_baselines WHERE host_id = $1 AND metric = $2), 0)`, host, metric).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func lastReasons(t *testing.T, ctx context.Context, d *database.DB, host string) map[string]string {
	t.Helper()
	reps, err := d.Queries.ListHostSecurityReports(ctx, db.ListHostSecurityReportsParams{HostID: host, Limit: 1})
	if err != nil || len(reps) == 0 {
		t.Fatalf("reports: %v", err)
	}
	m := map[string]string{}
	_ = json.Unmarshal(reps[0].CollectorReasons, &m)
	return m
}

func hasCode(t *testing.T, ctx context.Context, d *database.DB, host, code string) bool {
	t.Helper()
	return slices.Contains(factorCodes(t, ctx, d, host), code)
}

// ageKeysAndSeen moves the last confirmation of a kind's keys and the
// collector's seen counter back by ago, as after an outage.
func ageKeysAndSeen(t *testing.T, ctx context.Context, d *database.DB, host, kind, collector string, ago time.Duration) {
	t.Helper()
	at := time.Now().UTC().Add(-ago)
	if _, err := d.Exec(ctx, `UPDATE host_security_baseline_keys SET last_seen = $3 WHERE host_id = $1 AND kind = $2`, host, kind, at); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(ctx, `UPDATE host_security_baselines SET updated_at = $3 WHERE host_id = $1 AND metric = $2`, host, "seen:"+collector, at); err != nil {
		t.Fatal(err)
	}
}

const (
	akPath  = "/home/user_0000000a/.ssh/authorized_keys"
	akPath2 = "/home/user_0000000b/.ssh/authorized_keys"
	unitA   = "/etc/systemd/system/app.service"
	unitB   = "/etc/systemd/system/other.service"
)

// sshHost is a learned host whose ssh_keys baseline holds user 0xa with fps.
func sshHost(t *testing.T, fps ...string) (context.Context, *database.DB, *SecurityStore, string, string) {
	t.Helper()
	ctx, d, s, host := newIngestHost(t)
	salt := saltID(t, ctx, d, host)
	mustIngest(t, ctx, s, host, report(salt, withSSH("", sshFile(akPath, testUser(10), fps...))))
	persistLearned(t, ctx, d, host)
	return ctx, d, s, host, salt
}

// --- ssh_keys ------------------------------------------------------------------

func TestSecurityIngestSSHKeysLearnThenAlert(t *testing.T) {
	ctx, d, s, host, salt := sshHost(t, testFP(1))
	if ev := openOfType(t, ctx, d, host, "ssh_key_change"); len(ev) != 0 {
		t.Fatalf("learning must not alert: %v", ev)
	}
	want := testUser(10) + "|" + testFP(1) + "|"
	if got := keysOfKind(t, ctx, d, host, "ssh_key"); !slices.Equal(got, []string{want}) {
		t.Fatalf("learned %v", got)
	}
	res := mustIngest(t, ctx, s, host, report(salt, withSSH("h-ssh-2", sshFile(akPath, testUser(10), testFP(1), testFP(2)))))
	evs := openOfType(t, ctx, d, host, "ssh_key_change")
	if len(evs) != 1 || evs[0].Severity != "warning" || !hasCode(t, ctx, d, host, security.CodeNewSSHKey) || res.RiskScore == 0 {
		t.Fatalf("new key must alert: %v risk=%d", evs, res.RiskScore)
	}
	ev := evidenceOf(t, evs[0])
	if acc, _ := ev["accept"].([]any); len(acc) != 1 || acc[0] != testUser(10)+"|"+testFP(2)+"|" {
		t.Fatalf("accept %v", ev["accept"])
	}
	if _, ok := res.AcceptedHashes[CollectorSSHKeys]; ok {
		t.Fatal("a set with a new key must hold the hash")
	}
}

func TestSecurityIngestSSHKeysReportAccepted(t *testing.T) {
	ctx, d, s, host := newIngestHost(t)
	salt := saltID(t, ctx, d, host)
	rep := report(salt, with(CollectorSSHKeys, map[string]any{
		"keys_command": false,
		"files": []map[string]any{
			{"path": "/root/.ssh/authorized_keys", "user": testUser(1), "keys": []map[string]any{
				{"fp": testFP(1), "type": "ssh-ed25519", "opts": testH16(3)}, {"fp": testFP(2), "type": "sk-ssh-ed25519@openssh.com"}}},
			{"path": "/home/user_0000000a/.ssh/authorized_keys2", "user": testUser(10), "keys": []map[string]any{}, "bad": []string{testH16(9)}},
			{"path": "/~user_0000000b/.ssh/authorized_keys", "user": testUser(11), "link_target": "/srv/keys/b", "link_id": testH16(4)},
			{"path": "/etc/ssh/auth_principals/deploy", "user": testUser(12), "scope": "principals", "principals": []string{testH16(5)}},
			{"path": "/etc/ssh/ca.pub", "scope": "ca", "keys": []map[string]any{{"fp": testFP(7), "type": "ssh-rsa"}}},
		},
	}, "h-ssh-1"))
	res := mustIngest(t, ctx, s, host, rep)
	if res.AcceptedHashes[CollectorSSHKeys] != "h-ssh-1" {
		t.Fatalf("learning set must be accepted: %v", res.AcceptedHashes)
	}
	if got := keysOfKind(t, ctx, d, host, "ssh_key"); len(got) != 6 {
		t.Fatalf("learned %v", got)
	}
	if m := lastMetrics(t, ctx, d, host); m["ssh_key_count"] != 3 {
		t.Fatalf("ssh_key_count %v", m["ssh_key_count"])
	}
}

func TestSecurityIngestSSHKeysLateEnableLearns(t *testing.T) {
	ctx, d, s, host := newIngestHost(t)
	salt := saltID(t, ctx, d, host)
	old := report(salt)
	delete(old.Collectors, CollectorSSHKeys)
	mustIngest(t, ctx, s, host, old)
	learned(t, d, host)
	// The host is past learning but ssh_keys has never reported: it learns.
	mustIngest(t, ctx, s, host, report(salt, withSSH("", sshFile(akPath, testUser(10), testFP(1)))))
	mustIngest(t, ctx, s, host, report(salt, withSSH("", sshFile(akPath, testUser(10), testFP(1), testFP(2)))))
	if ev := openOfType(t, ctx, d, host, "ssh_key_change"); len(ev) != 0 || hasCode(t, ctx, d, host, security.CodeNewSSHKey) {
		t.Fatalf("a newly enabled check must learn first: %v", ev)
	}
	if got := keysOfKind(t, ctx, d, host, "ssh_key"); len(got) != 2 {
		t.Fatalf("learned %v", got)
	}
}

func TestSecurityIngestSSHKeysHashOnlyReportsCountTowardLearning(t *testing.T) {
	ctx, d, s, host := newIngestHost(t)
	salt := saltID(t, ctx, d, host)
	mustIngest(t, ctx, s, host, report(salt, withSSH("h-ssh-1", sshFile(akPath, testUser(10), testFP(1)))))
	hashOnly := func(r *SecurityReport) {
		r.Collectors[CollectorSSHKeys] = SecurityCollectorResult{Status: "ok", Hash: "h-ssh-1"}
	}
	res := mustIngest(t, ctx, s, host, report(salt, hashOnly))
	if res.SnapshotRequired {
		t.Fatal("accepted hash must not ask for a snapshot")
	}
	if n := baselineN(t, ctx, d, host, "seen:"+CollectorSSHKeys); n != 2 {
		t.Fatalf("seen:ssh_keys n = %d, want 2", n)
	}
	for k := range lastMetrics(t, ctx, d, host) {
		if strings.HasPrefix(k, "seen:") {
			t.Fatalf("seen counters must stay out of report metrics: %s", k)
		}
	}
}

func TestSecurityIngestHashOnlyReportKeepsKeysAlive(t *testing.T) {
	ctx, d, s, host := newIngestHost(t)
	salt := saltID(t, ctx, d, host)
	mustIngest(t, ctx, s, host, report(salt, withSSH("h-ssh-1", sshFile(akPath, testUser(10), testFP(1)))))
	old := time.Now().UTC().AddDate(0, 0, -60)
	if _, err := d.Exec(ctx, `UPDATE host_security_baseline_keys SET last_seen = $2 WHERE host_id = $1`, host, old); err != nil {
		t.Fatal(err)
	}
	mustIngest(t, ctx, s, host, report(salt, func(r *SecurityReport) {
		r.Collectors[CollectorSSHKeys] = SecurityCollectorResult{Status: "ok", Hash: "h-ssh-1"}
	}))
	var stale int
	if err := d.RawQueryRow(ctx, `SELECT count(*) FROM host_security_baseline_keys WHERE host_id = $1 AND kind = 'ssh_key' AND last_seen < $2`,
		host, time.Now().UTC().Add(-time.Hour)).Scan(&stale); err != nil {
		t.Fatal(err)
	}
	if stale != 0 || len(keysOfKind(t, ctx, d, host, "ssh_key")) != 1 {
		t.Fatalf("%d keys left stale by an unchanged report: they would age out while still present", stale)
	}
}

func TestSecurityIngestSeenNotCountedOnSnapshotRequired(t *testing.T) {
	ctx, d, s, host := newIngestHost(t)
	salt := saltID(t, ctx, d, host)
	mustIngest(t, ctx, s, host, report(salt, withSSH("h-ssh-1", sshFile(akPath, testUser(10), testFP(1)))))
	res := mustIngest(t, ctx, s, host, report(salt, func(r *SecurityReport) {
		r.Collectors[CollectorSSHKeys] = SecurityCollectorResult{Status: "ok", Hash: "h-unknown"}
	}))
	if !res.SnapshotRequired {
		t.Fatal("unknown hash must ask for a snapshot")
	}
	if n := baselineN(t, ctx, d, host, "seen:"+CollectorSSHKeys); n != 1 {
		t.Fatalf("seen:ssh_keys n = %d, want 1", n)
	}
}

func TestSecurityIngestSSHKeysOneEventPerFile(t *testing.T) {
	ctx, d, s, host, salt := sshHost(t, testFP(1))
	mustIngest(t, ctx, s, host, report(salt, withSSH("",
		sshFile(akPath, testUser(10), testFP(1), testFP(2), testFP(3), testFP(4)),
		sshFile(akPath2, testUser(11), testFP(5)))))
	evs := openOfType(t, ctx, d, host, "ssh_key_change")
	if len(evs) != 2 {
		t.Fatalf("want one event per file, got %d", len(evs))
	}
	for _, e := range evs {
		ev := evidenceOf(t, e)
		acc, _ := ev["accept"].([]any)
		if (ev["path"] == akPath && len(acc) != 3) || (ev["path"] == akPath2 && len(acc) != 1) {
			t.Fatalf("evidence %v", ev)
		}
		if !strings.HasPrefix(e.ConditionKey, "ssh:"+host+":"+ev["path"].(string)+"#") {
			t.Fatalf("condition key %s", e.ConditionKey)
		}
	}
}

func TestSecurityIngestSSHKeysBadLineAlerts(t *testing.T) {
	ctx, d, s, host, salt := sshHost(t, testFP(1))
	f := sshFile(akPath, testUser(10), testFP(1))
	f["bad"] = []string{testH16(7)}
	mustIngest(t, ctx, s, host, report(salt, withSSH("", f)))
	evs := openOfType(t, ctx, d, host, "ssh_key_change")
	if len(evs) != 1 || evidenceOf(t, evs[0])["bad"] != float64(1) {
		t.Fatalf("unreadable line must alert: %v", evs)
	}
}

func TestSecurityIngestSSHKeysBigFileAlerts(t *testing.T) {
	ctx, d, s, host, salt := sshHost(t, testFP(1))
	mustIngest(t, ctx, s, host, report(salt, withSSH("", sshFile(akPath, testUser(10), testFP(1)),
		map[string]any{"path": akPath + "2", "user": testUser(10), "big": true})))
	evs := openOfType(t, ctx, d, host, "ssh_key_change")
	if len(evs) != 1 || evidenceOf(t, evs[0])["big"] != true {
		t.Fatalf("oversized file must alert: %v", evs)
	}
}

func TestSecurityIngestSSHKeysSymlinkAlerts(t *testing.T) {
	ctx, d, s, host, salt := sshHost(t, testFP(1))
	mustIngest(t, ctx, s, host, report(salt, withSSH("",
		map[string]any{"path": akPath, "user": testUser(10), "link_target": "/srv/shared/keys", "link_id": testH16(2)})))
	evs := openOfType(t, ctx, d, host, "ssh_key_change")
	if len(evs) != 1 || evidenceOf(t, evs[0])["link_target"] != "/srv/shared/keys" {
		t.Fatalf("symlinked file must alert: %v", evs)
	}
}

func TestSecurityIngestSSHKeysCAIsCritical(t *testing.T) {
	ctx, d, s, host, salt := sshHost(t, testFP(1))
	mustIngest(t, ctx, s, host, report(salt, withSSH("", sshFile(akPath, testUser(10), testFP(1)),
		map[string]any{"path": "/etc/ssh/ca.pub", "scope": "ca", "keys": []map[string]any{{"fp": testFP(9), "type": "ssh-ed25519"}}})))
	evs := openOfType(t, ctx, d, host, "ssh_key_change")
	if len(evs) != 1 || evs[0].Severity != "critical" {
		t.Fatalf("new trusted CA must be critical: %v", evs)
	}
	if acc, _ := evidenceOf(t, evs[0])["accept"].([]any); len(acc) != 1 || acc[0] != "ca|"+testFP(9) {
		t.Fatalf("accept %v", acc)
	}
}

func TestSecurityIngestSSHKeysRemovalIsQuietButReaddAlerts(t *testing.T) {
	ctx, d, s, host, salt := sshHost(t, testFP(1), testFP(2))
	mustIngest(t, ctx, s, host, report(salt, withSSH("", sshFile(akPath, testUser(10), testFP(1)))))
	if ev := openOfType(t, ctx, d, host, "ssh_key_change"); len(ev) != 0 {
		t.Fatalf("removal must be quiet: %v", ev)
	}
	if got := keysOfKind(t, ctx, d, host, "ssh_key"); len(got) != 1 {
		t.Fatalf("removed key must be pruned: %v", got)
	}
	mustIngest(t, ctx, s, host, report(salt, withSSH("", sshFile(akPath, testUser(10), testFP(1), testFP(2)))))
	if ev := openOfType(t, ctx, d, host, "ssh_key_change"); len(ev) != 1 {
		t.Fatalf("re-added key must alert: %v", ev)
	}
}

func TestSecurityIngestSSHKeysUnreadableFileKeepsKeys(t *testing.T) {
	ctx, d, s, host, salt := sshHost(t, testFP(1), testFP(2))
	unreadable := map[string]any{"path": "/etc/ssh/authorized_keys/" + testUser(10), "user": testUser(10), "unreadable": true}
	// fp2 is no longer in the readable file, but another of the user's
	// files could not be read: nothing of that user is pruned.
	mustIngest(t, ctx, s, host, report(salt, withSSH("", sshFile(akPath, testUser(10), testFP(1)), unreadable)))
	if got := keysOfKind(t, ctx, d, host, "ssh_key"); len(got) != 2 {
		t.Fatalf("keys must stay while a file is unreadable: %v", got)
	}
	if ev := openOfType(t, ctx, d, host, "ssh_key_change"); len(ev) != 0 {
		t.Fatalf("an unreadable file must not alert: %v", ev)
	}
	withKeys := map[string]any{"path": "/etc/ssh/authorized_keys/" + testUser(10), "user": testUser(10), "unreadable": true,
		"keys": []map[string]any{{"fp": testFP(3), "type": "ssh-ed25519"}}}
	if _, err := s.Ingest(ctx, host, report(salt, withSSH("", withKeys))); err == nil {
		t.Fatal("an unreadable file with entries must be rejected")
	}
}

func TestSecurityIngestSSHKeysSaltRotationWaitsWhileUnreadable(t *testing.T) {
	ctx, d, s, host, _ := sshHost(t, testFP(1))
	if _, err := d.Queries.UpsertHostSecuritySalt(ctx, db.UpsertHostSecuritySaltParams{HostID: host, SaltID: "s_new", Salt: make([]byte, 32)}); err != nil {
		t.Fatal(err)
	}
	unreadable := map[string]any{"path": "/etc/ssh/authorized_keys/" + testUser(20), "user": testUser(20), "unreadable": true}
	mustIngest(t, ctx, s, host, report("s_new", withSSH("", unreadable)))
	if got := keysOfKind(t, ctx, d, host, "ssh_key"); len(got) != 1 {
		t.Fatalf("old keys must stay while a key file is unreadable: %v", got)
	}
	if baselineN(t, ctx, d, host, sshRelearnMetric) != 1 {
		t.Fatal("the relearn must wait for a fully readable set")
	}
}

func TestSecurityIngestSSHKeysRejectsRawKeyAndPlainUser(t *testing.T) {
	ctx, d, s, host := newIngestHost(t)
	salt := saltID(t, ctx, d, host)
	rawKey := map[string]any{"path": akPath, "user": testUser(10),
		"keys": []map[string]any{{"fp": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI alice@laptop", "type": "ssh-ed25519"}}}
	if _, err := s.Ingest(ctx, host, report(salt, withSSH("", rawKey))); err == nil {
		t.Fatal("raw key text must be rejected")
	}
	if _, err := s.Ingest(ctx, host, report(salt, withSSH("", sshFile(akPath, "alice", testFP(1))))); err == nil {
		t.Fatal("plain user name must be rejected")
	}
	opts := sshFile(akPath, testUser(10))
	opts["keys"] = []map[string]any{{"fp": testFP(1), "type": "ssh-ed25519", "opts": `command="/bin/sh"`}}
	if _, err := s.Ingest(ctx, host, report(salt, withSSH("", opts))); err == nil {
		t.Fatal("raw options must be rejected")
	}
}

func TestSecurityIngestSSHKeysLimits(t *testing.T) {
	ctx, d, s, host := newIngestHost(t)
	salt := saltID(t, ctx, d, host)
	fps := make([]string, maxSecuritySSHKeysPerFile+1)
	for i := range fps {
		fps[i] = testFP(i)
	}
	if _, err := s.Ingest(ctx, host, report(salt, withSSH("", sshFile(akPath, testUser(10), fps...)))); err == nil {
		t.Fatal("too many keys in one file must be rejected")
	}
	var files []map[string]any
	for i := 0; i*maxSecuritySSHKeysPerFile <= maxSecuritySSHKeysTotal; i++ {
		files = append(files, sshFile(fmt.Sprintf("/home/user_%08x/.ssh/authorized_keys", i), testUser(i), fps[:maxSecuritySSHKeysPerFile]...))
	}
	if _, err := s.Ingest(ctx, host, report(salt, withSSH("", files...))); err == nil {
		t.Fatal("too many keys in all must be rejected")
	}
	files = files[:0]
	for i := 0; i <= maxSecuritySSHKeyFiles; i++ {
		files = append(files, sshFile(fmt.Sprintf("/home/user_%08x/.ssh/authorized_keys", i), testUser(i)))
	}
	if _, err := s.Ingest(ctx, host, report(salt, withSSH("", files...))); err == nil {
		t.Fatal("too many files must be rejected")
	}
}

func TestSecurityIngestSSHKeysSaltMismatchSkipped(t *testing.T) {
	ctx, d, s, host, salt := sshHost(t, testFP(1))
	rep := report("s_stale", withSSH("h-ssh-x", sshFile(akPath, testUser(99), testFP(1), testFP(2))))
	res := mustIngest(t, ctx, s, host, rep)
	if ev := openOfType(t, ctx, d, host, "ssh_key_change"); len(ev) != 0 {
		t.Fatalf("a report with a stale salt must not alert: %v", ev)
	}
	if _, ok := res.AcceptedHashes[CollectorSSHKeys]; ok {
		t.Fatal("a stale-salt set must not be accepted")
	}
	if got := keysOfKind(t, ctx, d, host, "ssh_key"); len(got) != 1 {
		t.Fatalf("keys must be untouched: %v", got)
	}
	_ = salt
}

func TestSecurityIngestSSHKeysSaltRotationRelearnsOnlyKnownFPs(t *testing.T) {
	ctx, d, s, host, _ := sshHost(t, testFP(1))
	if _, err := d.Queries.UpsertHostSecuritySalt(ctx, db.UpsertHostSecuritySaltParams{HostID: host, SaltID: "s_new", Salt: make([]byte, 32)}); err != nil {
		t.Fatal(err)
	}
	// Same person, re-hashed with the new salt: fp1 is known, fp2 is new.
	mustIngest(t, ctx, s, host, report("s_new", withSSH("", sshFile(akPath, testUser(20), testFP(1), testFP(2)))))
	evs := openOfType(t, ctx, d, host, "ssh_key_change")
	if len(evs) != 1 {
		t.Fatalf("want one event for the new fingerprint, got %v", evs)
	}
	acc, _ := evidenceOf(t, evs[0])["accept"].([]any)
	if len(acc) != 1 || acc[0] != testUser(20)+"|"+testFP(2)+"|" {
		t.Fatalf("accept %v", acc)
	}
	want := []string{testUser(20) + "|" + testFP(1) + "|"}
	if got := keysOfKind(t, ctx, d, host, "ssh_key"); !slices.Equal(got, want) {
		t.Fatalf("keys after rotation %v, want %v", got, want)
	}
}

func TestSecurityIngestSSHKeysSaltRotationWaitsForFullSet(t *testing.T) {
	ctx, d, s, host, _ := sshHost(t, testFP(1))
	if _, err := d.Queries.UpsertHostSecuritySalt(ctx, db.UpsertHostSecuritySaltParams{HostID: host, SaltID: "s_new", Salt: make([]byte, 32)}); err != nil {
		t.Fatal(err)
	}
	// The first report with the new salt has no key set: ssh_keys failed.
	mustIngest(t, ctx, s, host, report("s_new", func(r *SecurityReport) {
		r.Collectors[CollectorSSHKeys] = SecurityCollectorResult{Status: "error", Reason: "boom"}
	}))
	if got := keysOfKind(t, ctx, d, host, "ssh_key"); len(got) != 1 {
		t.Fatalf("old keys must stay until a full set arrives: %v", got)
	}
	// The next report carries it: the known key is relearned, not reported.
	mustIngest(t, ctx, s, host, report("s_new", withSSH("", sshFile(akPath, testUser(20), testFP(1)))))
	if evs := openOfType(t, ctx, d, host, "ssh_key_change"); len(evs) != 0 {
		t.Fatalf("a known key must not alert after a delayed relearn: %v", evs)
	}
	if got := keysOfKind(t, ctx, d, host, "ssh_key"); !slices.Equal(got, []string{testUser(20) + "|" + testFP(1) + "|"}) {
		t.Fatalf("keys after relearn %v", got)
	}
	if baselineN(t, ctx, d, host, sshRelearnMetric) != 0 {
		t.Fatal("the relearn must be marked done")
	}
	// Later reports judge keys normally again.
	mustIngest(t, ctx, s, host, report("s_new", withSSH("", sshFile(akPath, testUser(20), testFP(1), testFP(2)))))
	if evs := openOfType(t, ctx, d, host, "ssh_key_change"); len(evs) != 1 {
		t.Fatalf("a new key after the relearn must alert: %v", evs)
	}
}

func TestSecurityIngestSSHKeysKeysCommandReason(t *testing.T) {
	ctx, d, s, host := newIngestHost(t)
	salt := saltID(t, ctx, d, host)
	mustIngest(t, ctx, s, host, report(salt, with(CollectorSSHKeys, map[string]any{"files": []any{}, "keys_command": true}, "")))
	if r := lastReasons(t, ctx, d, host)[CollectorSSHKeys]; r != sshKeysCommandReason {
		t.Fatalf("reason %q", r)
	}
	if hasCode(t, ctx, d, host, security.CodeCoverageGap) {
		t.Fatal("a keys command note is not a coverage gap")
	}
}

// --- systemd_units -------------------------------------------------------------

func unitHost(t *testing.T, units ...map[string]any) (context.Context, *database.DB, *SecurityStore, string, string) {
	t.Helper()
	ctx, d, s, host := newIngestHost(t)
	salt := saltID(t, ctx, d, host)
	mustIngest(t, ctx, s, host, report(salt, withUnits("", units...)))
	persistLearned(t, ctx, d, host)
	return ctx, d, s, host, salt
}

func TestSecurityIngestUnitChangeExplainedByUpdate(t *testing.T) {
	ctx, d, s, host, salt := unitHost(t, unitEntry(unitA, sha('a'), "app", nil))
	changed := time.Now().UTC().Add(-time.Minute)
	res := mustIngest(t, ctx, s, host, report(salt, withUnits("h-u-2", unitEntry(unitA, sha('b'), "app", &changed))))
	if ev := openOfType(t, ctx, d, host, "unit_change"); len(ev) != 0 || hasCode(t, ctx, d, host, security.CodeUnitChange) {
		t.Fatalf("update must explain the change: %v", ev)
	}
	if res.AcceptedHashes[CollectorSystemdUnits] != "h-u-2" {
		t.Fatalf("explained set is clean: %v", res.AcceptedHashes)
	}
}

func TestSecurityIngestUnitChangeExplainedAfterOutage(t *testing.T) {
	ctx, d, s, host, salt := unitHost(t, unitEntry(unitA, sha('a'), "app", nil))
	ageKeysAndSeen(t, ctx, d, host, "unit", CollectorSystemdUnits, 3*time.Hour)
	changed := time.Now().UTC().Add(-2 * time.Hour)
	mustIngest(t, ctx, s, host, report(salt, withUnits("", unitEntry(unitA, sha('b'), "app", &changed))))
	if ev := openOfType(t, ctx, d, host, "unit_change"); len(ev) != 0 {
		t.Fatalf("an update during the outage explains the change: %v", ev)
	}
}

func TestSecurityIngestUnitChangeOldPkgNotExplained(t *testing.T) {
	ctx, d, s, host, salt := unitHost(t, unitEntry(unitA, sha('a'), "app", nil))
	changed := time.Now().UTC().Add(-3 * time.Hour) // before the old content was last seen
	mustIngest(t, ctx, s, host, report(salt, withUnits("", unitEntry(unitA, sha('b'), "app", &changed))))
	if ev := openOfType(t, ctx, d, host, "unit_change"); len(ev) != 1 {
		t.Fatalf("an old package update must not explain the change: %v", ev)
	}
}

func TestSecurityIngestUnitChangeUnexplained(t *testing.T) {
	ctx, d, s, host, salt := unitHost(t, unitEntry(unitA, sha('a'), "", nil))
	res := mustIngest(t, ctx, s, host, report(salt, withUnits("h-u", unitEntry(unitA, sha('a'), "", nil), unitEntry(unitB, sha('c'), "", nil))))
	evs := openOfType(t, ctx, d, host, "unit_change")
	if len(evs) != 1 || evs[0].Severity != "warning" || !hasCode(t, ctx, d, host, security.CodeUnitChange) || res.RiskScore == 0 {
		t.Fatalf("new unit must alert: %v", evs)
	}
	if _, ok := res.AcceptedHashes[CollectorSystemdUnits]; ok {
		t.Fatal("hash must be held")
	}
}

func TestSecurityIngestUnitSnapExplained(t *testing.T) {
	ctx, d, s, host, salt := unitHost(t)
	changed := time.Now().UTC().Add(-time.Minute)
	mount := "/etc/systemd/system/snap-core22-1380.mount"
	mustIngest(t, ctx, s, host, report(salt, withUnits("", unitEntry(mount, sha('d'), "snap:core22", &changed))))
	if ev := openOfType(t, ctx, d, host, "unit_change"); len(ev) != 0 {
		t.Fatalf("snap refresh must explain the unit: %v", ev)
	}
}

func TestSecurityIngestUnitPkgUnknownHeld(t *testing.T) {
	ctx, d, s, host, salt := unitHost(t)
	u := unitEntry(unitA, sha('a'), "", nil)
	u["pkg_unknown"] = true
	res := mustIngest(t, ctx, s, host, report(salt, withUnits("h-u", u)))
	if ev := openOfType(t, ctx, d, host, "unit_change"); len(ev) != 0 {
		t.Fatalf("unknown owner must wait: %v", ev)
	}
	if _, ok := res.AcceptedHashes[CollectorSystemdUnits]; ok {
		t.Fatal("hash must be held until the owner is known")
	}
	if got := keysOfKind(t, ctx, d, host, "unit"); len(got) != 0 {
		t.Fatalf("must not learn: %v", got)
	}
}

func TestSecurityIngestUnitUserScopeNote(t *testing.T) {
	ctx, d, s, host, salt := unitHost(t)
	u := unitEntry("/home/user_0000000a/.config/systemd/user/miner.service", sha('e'), "", nil)
	u["scope"] = "user"
	res := mustIngest(t, ctx, s, host, report(salt, withUnits("", u)))
	notes := openOfType(t, ctx, d, host, "persistence_note")
	if len(notes) != 1 || evidenceOf(t, notes[0])["reason"] != "user_unit" || hasCode(t, ctx, d, host, security.CodeUnitChange) || res.RiskScore != 0 {
		t.Fatalf("user unit is a note: %v risk=%d", notes, res.RiskScore)
	}
}

func TestSecurityIngestUnitWorldWritable(t *testing.T) {
	ctx, d, s, host, salt := unitHost(t, unitEntry(unitA, sha('a'), "", nil))
	u := unitEntry(unitA, sha('a'), "", nil)
	u["mode"] = "0666"
	res := mustIngest(t, ctx, s, host, report(salt, withUnits("h-u", u)))
	if !hasCode(t, ctx, d, host, security.CodeWorldWritable) {
		t.Fatalf("world-writable unit must score: %v", factorCodes(t, ctx, d, host))
	}
	if _, ok := res.AcceptedHashes[CollectorSystemdUnits]; ok {
		t.Fatal("hash must be held while the unit is world-writable")
	}
}

func TestSecurityIngestUnitPathOutsideDirsRejected(t *testing.T) {
	ctx, d, s, host := newIngestHost(t)
	salt := saltID(t, ctx, d, host)
	for _, p := range []string{"/tmp/x.service", "/etc/systemd/systemx/y.service"} {
		if _, err := s.Ingest(ctx, host, report(salt, withUnits("", unitEntry(p, sha('a'), "", nil)))); err == nil {
			t.Fatalf("%s must be rejected", p)
		}
	}
	u := unitEntry("/etc/systemd/user/x.service", sha('a'), "", nil)
	u["scope"] = "user"
	if _, err := s.Ingest(ctx, host, report(salt, withUnits("", u))); err == nil {
		t.Fatal("user scope must be under a home")
	}
}

func TestSecurityIngestUnitAbsentNoCoverageGap(t *testing.T) {
	ctx, d, s, host := newIngestHost(t)
	salt := saltID(t, ctx, d, host)
	mustIngest(t, ctx, s, host, report(salt, with(CollectorSystemdUnits, map[string]any{"units": []any{}, "absent": "systemd is not in use"}, "")))
	if hasCode(t, ctx, d, host, security.CodeCoverageGap) {
		t.Fatal("absent systemd is not a coverage gap")
	}
	if r := lastReasons(t, ctx, d, host)[CollectorSystemdUnits]; r != "systemd is not in use" {
		t.Fatalf("reason %q", r)
	}
}

func TestSecurityIngestUnitConditionKeyHasSHA(t *testing.T) {
	ctx, d, s, host, salt := unitHost(t)
	mustIngest(t, ctx, s, host, report(salt, withUnits("", unitEntry(unitA, sha('a'), "", nil))))
	mustIngest(t, ctx, s, host, report(salt, withUnits("", unitEntry(unitA, sha('b'), "", nil))))
	evs := openOfType(t, ctx, d, host, "unit_change")
	keys := []string{}
	for _, e := range evs {
		keys = append(keys, e.ConditionKey)
	}
	slices.Sort(keys)
	want := []string{"unit:" + host + ":" + unitA + "@" + sha('a'), "unit:" + host + ":" + unitA + "@" + sha('b')}
	if !slices.Equal(keys, want) {
		t.Fatalf("keys %v, want %v", keys, want)
	}
}

func TestSecurityIngestUnitSupersededKeyPruned(t *testing.T) {
	ctx, d, s, host, salt := unitHost(t, unitEntry(unitA, sha('a'), "app", nil))
	changed := time.Now().UTC().Add(-time.Minute)
	mustIngest(t, ctx, s, host, report(salt, withUnits("", unitEntry(unitA, sha('b'), "app", &changed))))
	if got := keysOfKind(t, ctx, d, host, "unit"); len(got) != 1 || got[0] != unitA+"@"+sha('b') {
		t.Fatalf("superseded key must be pruned: %v", got)
	}
	mustIngest(t, ctx, s, host, report(salt, withUnits("", unitEntry(unitA, sha('a'), "app", nil))))
	if ev := openOfType(t, ctx, d, host, "unit_change"); len(ev) != 1 {
		t.Fatalf("restoring the old content must alert: %v", ev)
	}
}

func TestSecurityIngestUnitPruneSkippedWhenTruncated(t *testing.T) {
	ctx, d, s, host, salt := unitHost(t, unitEntry(unitA, sha('a'), "", nil), unitEntry(unitB, sha('b'), "", nil))
	mustIngest(t, ctx, s, host, report(salt, with(CollectorSystemdUnits,
		map[string]any{"units": []any{unitEntry(unitA, sha('a'), "", nil)}, "truncated": true}, "")))
	if got := keysOfKind(t, ctx, d, host, "unit"); len(got) != 2 {
		t.Fatalf("a truncated report must not prune: %v", got)
	}
	mustIngest(t, ctx, s, host, report(salt, withUnits("", unitEntry(unitA, sha('a'), "", nil))))
	if got := keysOfKind(t, ctx, d, host, "unit"); len(got) != 1 {
		t.Fatalf("a full report prunes the missing unit: %v", got)
	}
}

// --- kernel_modules ----------------------------------------------------------

func modHost(t *testing.T, tainted *uint64, boot string, mods ...map[string]any) (context.Context, *database.DB, *SecurityStore, string, string) {
	t.Helper()
	ctx, d, s, host := newIngestHost(t)
	salt := saltID(t, ctx, d, host)
	mustIngest(t, ctx, s, host, report(salt, withModules(tainted, boot, mods...)))
	persistLearned(t, ctx, d, host)
	return ctx, d, s, host, salt
}

func TestSecurityIngestKernelModuleInTreeIsNote(t *testing.T) {
	ctx, d, s, host, salt := modHost(t, nil, testH16(1), module("ext4", ""))
	res := mustIngest(t, ctx, s, host, report(salt, withModules(nil, testH16(1), module("ext4", ""), module("overlay", ""))))
	notes := openOfType(t, ctx, d, host, "persistence_note")
	if len(notes) != 1 || evidenceOf(t, notes[0])["reason"] != "module_loaded" || res.RiskScore != 0 ||
		len(openOfType(t, ctx, d, host, "new_kernel_module")) != 0 {
		t.Fatalf("in-tree module is a note: %v risk=%d", notes, res.RiskScore)
	}
}

func TestSecurityIngestKernelModuleTaintedAlerts(t *testing.T) {
	ctx, d, s, host, salt := modHost(t, nil, testH16(1), module("ext4", ""))
	mustIngest(t, ctx, s, host, report(salt, withModules(nil, testH16(1), module("ext4", ""), module("rootkit", "OE"))))
	evs := openOfType(t, ctx, d, host, "new_kernel_module")
	if len(evs) != 1 || evs[0].ConditionKey != "mod:"+host+":rootkit" || !hasCode(t, ctx, d, host, security.CodeNewKernelModule) {
		t.Fatalf("out-of-tree module must alert: %v", evs)
	}
}

func TestSecurityIngestKernelModuleKnownNameNowTaintedAlerts(t *testing.T) {
	ctx, d, s, host, salt := modHost(t, nil, testH16(1), module("ext4", ""), module("nvidia", "PO"))
	// The in-tree ext4 replaced by an out-of-tree module of the same name.
	mustIngest(t, ctx, s, host, report(salt, withModules(nil, testH16(1), module("ext4", "OE"), module("nvidia", "PO"))))
	evs := openOfType(t, ctx, d, host, "new_kernel_module")
	if len(evs) != 1 || evidenceOf(t, evs[0])["module"] != "ext4" {
		t.Fatalf("a known name loaded with new taint must alert once: %v", evs)
	}
	if _, err := s.AcceptEvent(ctx, host, evs[0].ID, ""); err != nil {
		t.Fatal(err)
	}
	if got := keysOfKind(t, ctx, d, host, "module"); !slices.Contains(got, "ext4|OE") {
		t.Fatalf("accept must learn the tainted key: %v", got)
	}
	mustIngest(t, ctx, s, host, report(salt, withModules(nil, testH16(1), module("ext4", "OE"), module("nvidia", "PO"))))
	if evs := openOfType(t, ctx, d, host, "new_kernel_module"); len(evs) != 0 {
		t.Fatalf("an accepted tainted module must stay quiet: %v", evs)
	}
}

func TestSecurityIngestKernelTaintHidden(t *testing.T) {
	ctx, d, s, host, salt := modHost(t, nil, testH16(1), module("ext4", ""))
	bits := uint64(1 << 12)
	mustIngest(t, ctx, s, host, report(salt, withModules(&bits, testH16(1), module("ext4", ""))))
	evs := openOfType(t, ctx, d, host, "kernel_taint")
	if len(evs) != 1 || evidenceOf(t, evs[0])["flags"] != "O" || !hasCode(t, ctx, d, host, security.CodeHiddenKernelTaint) {
		t.Fatalf("taint with no visible owner must alert: %v", evs)
	}
}

func TestSecurityIngestKernelTaintSkippedWhenListIncomplete(t *testing.T) {
	ctx, d, s, host, salt := modHost(t, nil, testH16(1), module("ext4", ""))
	bits := uint64(1 << 12)
	mustIngest(t, ctx, s, host, report(salt, withModules(&bits, testH16(1), module("ext4", "")), func(r *SecurityReport) {
		c := r.Collectors[CollectorKernelModules]
		var m map[string]any
		if err := json.Unmarshal(c.Data, &m); err != nil {
			t.Fatal(err)
		}
		m["truncated"] = true
		c.Data, _ = json.Marshal(m)
		r.Collectors[CollectorKernelModules] = c
	}))
	if evs := openOfType(t, ctx, d, host, "kernel_taint"); len(evs) != 0 || hasCode(t, ctx, d, host, security.CodeHiddenKernelTaint) {
		t.Fatalf("an incomplete module list must not prove a hidden module: %v", evs)
	}
}

func TestSecurityIngestKernelTaintExplainedByVisibleModule(t *testing.T) {
	ctx, d, s, host, salt := modHost(t, nil, testH16(1), module("vboxdrv", "OE"))
	bits := uint64(1<<12 | 1<<13 | 1<<9) // bit 9 (warning) is not a module bit
	mustIngest(t, ctx, s, host, report(salt, withModules(&bits, testH16(1), module("vboxdrv", "OE"))))
	if evs := openOfType(t, ctx, d, host, "kernel_taint"); len(evs) != 0 || hasCode(t, ctx, d, host, security.CodeHiddenKernelTaint) {
		t.Fatalf("a visible module explains its taint: %v", evs)
	}
}

func TestSecurityIngestKernelTaintPerBoot(t *testing.T) {
	bits := uint64(1 << 12)
	ctx, d, s, host, salt := modHost(t, &bits, testH16(1))
	mustIngest(t, ctx, s, host, report(salt, withModules(&bits, testH16(1))))
	if evs := openOfType(t, ctx, d, host, "kernel_taint"); len(evs) != 0 {
		t.Fatalf("taint learned for this boot: %v", evs)
	}
	mustIngest(t, ctx, s, host, report(salt, withModules(&bits, testH16(2))))
	evs := openOfType(t, ctx, d, host, "kernel_taint")
	if len(evs) != 1 || evs[0].ConditionKey != "taint:"+host+":"+testH16(2)+":1000" {
		t.Fatalf("the same taint after a reboot must alert: %v", evs)
	}
}

func TestSecurityIngestKernelModuleInvalidName(t *testing.T) {
	ctx, d, s, host := newIngestHost(t)
	salt := saltID(t, ctx, d, host)
	for _, m := range []map[string]any{module("bad name", ""), module("ok", "x"), module(strings.Repeat("a", 65), "")} {
		if _, err := s.Ingest(ctx, host, report(salt, withModules(nil, "", m))); err == nil {
			t.Fatalf("%v must be rejected", m)
		}
	}
	if _, err := s.Ingest(ctx, host, report(salt, withModules(nil, "not-a-hash"))); err == nil {
		t.Fatal("boot must be a hash")
	}
}

// --- setuid --------------------------------------------------------------------

func suidHost(t *testing.T, files ...map[string]any) (context.Context, *database.DB, *SecurityStore, string, string) {
	t.Helper()
	ctx, d, s, host := newIngestHost(t)
	salt := saltID(t, ctx, d, host)
	mustIngest(t, ctx, s, host, report(salt, withSetuid("", false, files...)))
	persistLearned(t, ctx, d, host)
	return ctx, d, s, host, salt
}

func TestSecurityIngestSetuidNewIsCritical(t *testing.T) {
	ctx, d, s, host, salt := suidHost(t, suid("/usr/bin/sudo", sha('a')))
	res := mustIngest(t, ctx, s, host, report(salt, withSetuid("h-s", false, suid("/usr/bin/sudo", sha('a')), suid("/tmp/.x", sha('b')))))
	evs := openOfType(t, ctx, d, host, "setuid_change")
	if len(evs) != 1 || evs[0].Severity != "critical" || evidenceOf(t, evs[0])["new"] != true ||
		!hasCode(t, ctx, d, host, security.CodeSetuidChange) || res.RiskScore == 0 {
		t.Fatalf("new setuid program must be critical: %v", evs)
	}
	if _, ok := res.AcceptedHashes[CollectorSetuid]; ok {
		t.Fatal("hash must be held")
	}
}

func TestSecurityIngestSetuidChangedIsWarning(t *testing.T) {
	ctx, d, s, host, salt := suidHost(t, suid("/usr/bin/sudo", sha('a')))
	mustIngest(t, ctx, s, host, report(salt, withSetuid("", false, suid("/usr/bin/sudo", sha('b')))))
	evs := openOfType(t, ctx, d, host, "setuid_change")
	if len(evs) != 1 || evs[0].Severity != "warning" || evidenceOf(t, evs[0])["new"] != false {
		t.Fatalf("changed setuid program is a warning: %v", evs)
	}
}

func TestSecurityIngestSetuidUnprivilegedIsNote(t *testing.T) {
	ctx, d, s, host, salt := suidHost(t)
	f := suid("/opt/game/bin/score", sha('c'))
	f["priv"], f["owner"] = false, "games"
	res := mustIngest(t, ctx, s, host, report(salt, withSetuid("", false, f)))
	notes := openOfType(t, ctx, d, host, "persistence_note")
	if len(notes) != 1 || evidenceOf(t, notes[0])["reason"] != "setuid_unprivileged" || res.RiskScore != 0 {
		t.Fatalf("unprivileged setuid is a note: %v", notes)
	}
}

func TestSecurityIngestSetuidExplainedIsNote(t *testing.T) {
	ctx, d, s, host, salt := suidHost(t, suid("/usr/bin/sudo", sha('a')))
	changed := time.Now().UTC().Add(-time.Minute)
	f := suid("/usr/bin/sudo", sha('b'))
	f["pkg"], f["pkg_changed_at"] = "sudo", changed
	res := mustIngest(t, ctx, s, host, report(salt, withSetuid("h-s", false, f)))
	notes := openOfType(t, ctx, d, host, "persistence_note")
	if len(notes) != 1 || evidenceOf(t, notes[0])["reason"] != "setuid_explained" ||
		len(openOfType(t, ctx, d, host, "setuid_change")) != 0 || res.RiskScore != 0 {
		t.Fatalf("explained change is a note: %v", notes)
	}
	if res.AcceptedHashes[CollectorSetuid] != "h-s" {
		t.Fatalf("explained set is clean: %v", res.AcceptedHashes)
	}
}

func TestSecurityIngestSetuidCapsInKey(t *testing.T) {
	ctx, d, s, host, salt := suidHost(t, suid("/usr/bin/tool", sha('a')))
	f := suid("/usr/bin/tool", sha('a'))
	f["caps"] = "cap_setuid+ep"
	mustIngest(t, ctx, s, host, report(salt, withSetuid("", false, f)))
	evs := openOfType(t, ctx, d, host, "setuid_change")
	if len(evs) != 1 || evidenceOf(t, evs[0])["caps"] != "cap_setuid+ep" {
		t.Fatalf("added capabilities must alert: %v", evs)
	}
}

func TestSecurityIngestSetuidModeMustBeSetuidOrCaps(t *testing.T) {
	ctx, d, s, host := newIngestHost(t)
	salt := saltID(t, ctx, d, host)
	f := suid("/usr/bin/plain", sha('a'))
	f["mode"] = "0755"
	if _, err := s.Ingest(ctx, host, report(salt, withSetuid("", false, f))); err == nil {
		t.Fatal("a plain file must be rejected")
	}
	f["caps"] = "cap_net_raw+ep"
	if _, err := s.Ingest(ctx, host, report(salt, withSetuid("", false, f))); err != nil {
		t.Fatalf("a file with capabilities is accepted: %v", err)
	}
	f["caps"] = "cap_net_raw=ep; rm -rf"
	if _, err := s.Ingest(ctx, host, report(salt, withSetuid("", false, f))); err == nil {
		t.Fatal("invalid caps must be rejected")
	}
}

func TestSecurityIngestSetuidDowngradeAlerts(t *testing.T) {
	ctx, d, s, host, salt := suidHost(t, suid("/usr/bin/sudo", sha('a')))
	changed := time.Now().UTC().Add(-time.Minute)
	f := suid("/usr/bin/sudo", sha('b'))
	f["pkg"], f["pkg_changed_at"] = "sudo", changed
	mustIngest(t, ctx, s, host, report(salt, withSetuid("", false, f)))
	if got := keysOfKind(t, ctx, d, host, "setuid"); len(got) != 1 || got[0] != "/usr/bin/sudo@"+sha('b') {
		t.Fatalf("superseded key must be pruned: %v", got)
	}
	mustIngest(t, ctx, s, host, report(salt, withSetuid("", false, suid("/usr/bin/sudo", sha('a')))))
	if evs := openOfType(t, ctx, d, host, "setuid_change"); len(evs) != 1 {
		t.Fatalf("putting the old binary back must alert: %v", evs)
	}
}

func TestSecurityIngestSetuidAbsentPrunedOnlyWhenSwept(t *testing.T) {
	ctx, d, s, host, salt := suidHost(t, suid("/usr/bin/a", sha('a')), suid("/opt/app/b", sha('b')))
	mustIngest(t, ctx, s, host, report(salt, withSetuid("", false)))
	if got := keysOfKind(t, ctx, d, host, "setuid"); len(got) != 1 || got[0] != "/opt/app/b@"+sha('b') {
		t.Fatalf("only files under fixed roots are pruned without a sweep: %v", got)
	}
	mustIngest(t, ctx, s, host, report(salt, withSetuid("", true)))
	if got := keysOfKind(t, ctx, d, host, "setuid"); len(got) != 0 {
		t.Fatalf("a finished sweep prunes the rest: %v", got)
	}
}

func TestSecurityIngestSetuidEventCap(t *testing.T) {
	ctx, d, s, host, salt := suidHost(t)
	var files []map[string]any
	for i := range 50 {
		files = append(files, suid(fmt.Sprintf("/usr/local/bin/x%02d", i), sha('a')))
	}
	res := mustIngest(t, ctx, s, host, report(salt, withSetuid("h-s", false, files...)))
	if evs := openOfType(t, ctx, d, host, "setuid_change"); len(evs) != maxPersistEvents {
		t.Fatalf("events %d, want %d", len(evs), maxPersistEvents)
	}
	st, _ := d.Queries.GetHostSecurityState(ctx, host)
	var fs []security.Factor
	_ = json.Unmarshal(st.LastFactors, &fs)
	i := slices.IndexFunc(fs, func(f security.Factor) bool { return f.Code == security.CodeSetuidChange })
	if i < 0 || !strings.Contains(fs[i].Label, "50") {
		t.Fatalf("factor must count all 50: %+v", fs)
	}
	if _, ok := res.AcceptedHashes[CollectorSetuid]; ok {
		t.Fatal("hash must be held")
	}
}

func TestSecurityIngestSetuidPkgWindowAfterOutage(t *testing.T) {
	ctx, d, s, host, salt := suidHost(t, suid("/usr/bin/sudo", sha('a')))
	ageKeysAndSeen(t, ctx, d, host, "setuid", CollectorSetuid, 3*time.Hour)
	changed := time.Now().UTC().Add(-2 * time.Hour)
	f := suid("/usr/bin/sudo", sha('b'))
	f["pkg"], f["pkg_changed_at"] = "sudo", changed
	mustIngest(t, ctx, s, host, report(salt, withSetuid("", false, f)))
	if evs := openOfType(t, ctx, d, host, "setuid_change"); len(evs) != 0 {
		t.Fatalf("an update during the outage explains the change: %v", evs)
	}
}

// --- cross-check -------------------------------------------------------------

func TestSecurityIngestConfigsPkgExplainsSince(t *testing.T) {
	ctx, d, s, host := newIngestHost(t)
	salt := saltID(t, ctx, d, host)
	mustIngest(t, ctx, s, host, report(salt))
	persistLearned(t, ctx, d, host)
	ageKeysAndSeen(t, ctx, d, host, "config", CollectorConfigs, 3*time.Hour)
	changed := time.Now().UTC().Add(-2 * time.Hour)
	cfg := func(c byte, at time.Time) reportOpt {
		return with(CollectorConfigs, []map[string]any{
			{"path": "/etc/ssh/sshd_config", "sha256": sha(c), "pkg": "openssh-server", "pkg_changed_at": at},
		}, "")
	}
	mustIngest(t, ctx, s, host, report(salt, cfg('b', changed), pkgWrote("/etc/ssh/sshd_config")))
	if ev := openOfType(t, ctx, d, host, "config_drift"); len(ev) != 0 || !hasCode(t, ctx, d, host, security.CodeDriftByUpdate) {
		t.Fatalf("update during the outage explains the config: %v %v", ev, factorCodes(t, ctx, d, host))
	}
	// An update older than the last confirmation does not.
	mustIngest(t, ctx, s, host, report(salt, cfg('c', changed), pkgWrote("/etc/ssh/sshd_config")))
	if !hasCode(t, ctx, d, host, security.CodeConfigDrift) {
		t.Fatalf("old update must not explain: %v", factorCodes(t, ctx, d, host))
	}
}

// A package change time comes from the host, so for PAM and sshd_config it
// explains a change only with audit hits showing a package manager's
// process wrote the file, and nothing else did.
func TestSecurityIngestGuardedConfigNeedsPkgWrite(t *testing.T) {
	changed := time.Now().UTC().Add(-2 * time.Hour)
	cfgOf := func(verified bool, changedAt time.Time) reportOpt {
		return with(CollectorConfigs, []map[string]any{
			{"path": "/etc/ssh/sshd_config", "sha256": sha('b'), "pkg": "openssh-server", "pkg_changed_at": changedAt, "pkg_verified": verified},
		}, "")
	}
	person := map[string]any{"path": "/etc/ssh/sshd_config", "exe": "/usr/bin/vim", "op": "write", "count": 1}
	pkg := map[string]any{"path": "/etc/ssh/sshd_config", "exe": "/usr/bin/cp", "op": "write", "count": 1, "pkg_op": true}
	other := map[string]any{"path": "/etc/ssh/sshd_config.d/x.conf", "exe": "/usr/bin/vim", "op": "write", "count": 1}
	ucf := map[string]any{"path": "/etc/ssh/sshd_config.ucf-new", "exe": "/usr/bin/cp", "op": "write", "count": 1, "pkg_op": true}
	dpkg := map[string]any{"path": "/etc/ssh/sshd_config", "exe": "/usr/bin/dpkg", "op": "write", "count": 1}
	fakeDpkg := map[string]any{"path": "/etc/ssh/sshd_config", "exe": "/tmp/x/dpkg", "op": "write", "count": 1}
	rpm := map[string]any{"path": "/etc/ssh/sshd_config", "exe": "/usr/bin/rpm", "op": "write", "count": 1}
	dropIn := map[string]any{"path": "/etc/ssh/sshd_config.d/x.conf", "exe": "/usr/bin/cp", "op": "write", "count": 1, "pkg_op": true}
	pacman := map[string]any{"path": "/etc/ssh/sshd_config", "exe": "/usr/bin/pacman", "op": "write", "count": 1}
	other2 := map[string]any{"path": "/etc/ssh/sshd_config.bak", "exe": "/usr/bin/vim", "op": "write", "count": 1}
	for _, tc := range []struct {
		name     string
		hits     []map[string]any
		noFA     bool   // the report has no file_access result
		faStatus string // the file_access status, "ok" when empty
		drift    bool
		verified bool           // the agent found the content is what the package shipped
		fa       map[string]any // more file_access fields
		oldPkg   bool           // the package changed before the file's last report
	}{
		{"no audit hits", nil, false, "", true, false, nil, false},
		{"no audit collector", nil, true, "", true, false, nil, false},
		{"a person wrote it", []map[string]any{person}, false, "", true, false, nil, false},
		{"a package and a person wrote it", []map[string]any{pkg, person}, false, "", true, false, nil, false},
		{"only a package wrote it", []map[string]any{pkg}, false, "", false, false, nil, false},
		{"a package wrote it, a person wrote another file", []map[string]any{pkg, other}, false, "", false, false, nil, false},
		{"ucf wrote the file next to it", []map[string]any{ucf}, false, "", false, false, nil, false},
		{"ucf wrote the file next to it, a person the file", []map[string]any{ucf, person}, false, "", true, false, nil, false},
		{"dpkg wrote it", []map[string]any{dpkg}, false, "", false, false, nil, false},
		{"a program named dpkg outside the system folders", []map[string]any{fakeDpkg}, false, "", true, false, nil, false},
		{"rpm wrote it (rpm --eval runs any code)", []map[string]any{rpm}, false, "", true, false, nil, false},
		{"a package wrote only a drop-in", []map[string]any{dropIn}, false, "", true, false, nil, false},
		{"pacman wrote it (its packages are not checked)", []map[string]any{pacman}, false, "", true, false, nil, false},
		{"a package wrote it, a person another name beside it", []map[string]any{pkg, other2}, false, "", false, false, nil, false},
		// A crafted local package, or a read cut short, is no proof.
		{"only a package wrote it, but a local package was installed", []map[string]any{pkg}, false, "", true, false, map[string]any{"local_pkgs": true}, false},
		{"only a package wrote it, but the read was cut short", []map[string]any{pkg}, false, "", true, false, map[string]any{"truncated": true}, false},
		// An agent from before local_pkgs does not check, so its package
		// writes prove nothing.
		{"only a package wrote it, an older agent", []map[string]any{pkg}, false, "", true, false, map[string]any{"local_pkgs": nil}, false},
		{"dpkg wrote it, an older agent", []map[string]any{dpkg}, false, "", true, false, map[string]any{"local_pkgs": nil}, false},
		// With file_access on, verified content is not enough: the dpkg and
		// ucf records and apt sources it trusts are root's to rewrite. A
		// failed or missing read does not fall back to it.
		{"verified, no audit collector", nil, true, "", true, true, nil, false},
		{"verified, the audit read failed", nil, false, "error", true, true, nil, false},
		{"verified, no audit hits", nil, false, "", true, true, nil, false},
		{"verified, a person wrote it", []map[string]any{person}, false, "", true, true, nil, false},
		{"verified, a local package was installed", []map[string]any{pkg}, false, "", true, true, map[string]any{"local_pkgs": true}, false},
		{"verified, only a package wrote it", []map[string]any{pkg}, false, "", false, true, nil, false},
		// Without file_access (the agent cannot run it), verified content
		// is the proof...
		{"verified, file_access unsupported", nil, false, "unsupported", false, true, nil, false},
		{"not verified, file_access unsupported", nil, false, "unsupported", true, false, nil, false},
		// ...but still the package window: putting the shipped file back
		// with no update (undoing hardening) drifts.
		{"verified, the package did not change", nil, false, "unsupported", true, true, nil, true},
		{"not verified, the package did not change", []map[string]any{pkg}, false, "", true, false, nil, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, d, s, host := newIngestHost(t)
			salt := saltID(t, ctx, d, host)
			mustIngest(t, ctx, s, host, report(salt))
			persistLearned(t, ctx, d, host)
			ageKeysAndSeen(t, ctx, d, host, "config", CollectorConfigs, 3*time.Hour)
			hits := tc.hits
			if hits == nil {
				hits = []map[string]any{}
			}
			fa := map[string]any{"hits": hits, "local_pkgs": false}
			for k, v := range tc.fa {
				fa[k] = v
			}
			at := changed
			if tc.oldPkg {
				at = changed.Add(-48 * time.Hour)
			}
			rep := report(salt, cfgOf(tc.verified, at), with(CollectorFileAccess, fa, ""))
			if tc.faStatus != "" {
				c := rep.Collectors[CollectorFileAccess]
				c.Status = tc.faStatus
				rep.Collectors[CollectorFileAccess] = c
			}
			if tc.noFA {
				delete(rep.Collectors, CollectorFileAccess)
			}
			mustIngest(t, ctx, s, host, rep)
			if got := len(openOfType(t, ctx, d, host, "config_drift")) == 1; got != tc.drift {
				t.Fatalf("config_drift open %v, want %v (%v)", got, tc.drift, factorCodes(t, ctx, d, host))
			}
			if !tc.drift && !hasCode(t, ctx, d, host, security.CodeDriftByUpdate) {
				t.Fatalf("explained drift not marked: %v", factorCodes(t, ctx, d, host))
			}
		})
	}
}

// A package that legitimately updated one of its files does not make an
// unproven change to its sshd_config look like the update: the score
// counts it as drift and the event is not marked pkg_updated.
func TestSecurityIngestUnprovenDriftNotUpdate(t *testing.T) {
	ctx, d, s, host := newIngestHost(t)
	salt := saltID(t, ctx, d, host)
	mustIngest(t, ctx, s, host, report(salt, with(CollectorConfigs, []map[string]any{
		{"path": "/etc/ssh/sshd_config", "sha256": testSHA, "pkg": "openssh-server"},
		{"path": "/etc/ssh/moduli", "sha256": sha('d'), "pkg": "openssh-server"},
	}, "")))
	persistLearned(t, ctx, d, host)
	ageKeysAndSeen(t, ctx, d, host, "config", CollectorConfigs, 3*time.Hour)
	changed := time.Now().UTC().Add(-2 * time.Hour)
	cfg := with(CollectorConfigs, []map[string]any{
		{"path": "/etc/ssh/sshd_config", "sha256": sha('b'), "pkg": "openssh-server", "pkg_changed_at": changed},
		{"path": "/etc/ssh/moduli", "sha256": sha('c'), "pkg": "openssh-server", "pkg_changed_at": changed},
	}, "")
	fa := with(CollectorFileAccess, map[string]any{"hits": []map[string]any{
		{"path": "/etc/ssh/sshd_config", "exe": "/usr/bin/vim", "op": "write", "count": 1},
	}}, "")
	mustIngest(t, ctx, s, host, report(salt, cfg, fa))
	if !hasCode(t, ctx, d, host, security.CodeConfigDrift) {
		t.Fatalf("unproven change scored as an update: %v", factorCodes(t, ctx, d, host))
	}
	if !hasCode(t, ctx, d, host, security.CodeDriftByUpdate) {
		t.Fatalf("the proven file is not marked an update: %v", factorCodes(t, ctx, d, host))
	}
	_, ev := eventEvidence(t, ctx, d, host, "cfg:"+host+":/etc/ssh/sshd_config")
	if ev["pkg_updated"] == true || ev["pkg_unproven"] != true {
		t.Fatalf("evidence %v", ev)
	}
	if n := len(openOfType(t, ctx, d, host, "config_drift")); n != 1 {
		t.Fatalf("%d config_drift events, want 1", n)
	}
}

// RPM hosts get no audit attribution: an update rewriting PAM raises a
// sensitive-file alert, whether a scriptlet's helper or rpm itself wrote
// it. config_drift opens unless rpm verified the content (the digest in a
// package signed by an imported key), which is the proof there even with
// file_access on. The same claim from a dpkg host, or one that does not
// say which database checked it, needs the audit proof.
func TestSecurityIngestRPMPamUpdateAlerts(t *testing.T) {
	changed := time.Now().UTC().Add(-2 * time.Hour)
	cfg := with(CollectorConfigs, []map[string]any{
		{"path": "/etc/pam.d/system-auth", "sha256": sha('b'), "pkg": "authselect", "pkg_changed_at": changed},
	}, "")
	verified := with(CollectorConfigs, []map[string]any{
		{"path": "/etc/pam.d/system-auth", "sha256": sha('b'), "pkg": "authselect", "pkg_changed_at": changed, "pkg_verified": true},
	}, "")
	verifiedBy := func(db string) reportOpt {
		c := map[string]any{"path": "/etc/pam.d/system-auth", "sha256": sha('b'), "pkg": "authselect", "pkg_changed_at": changed, "pkg_verified": true}
		if db != "" {
			c["pkg_db"] = db
		}
		return with(CollectorConfigs, []map[string]any{c}, "")
	}
	for _, exe := range []string{"/usr/bin/authselect", "/usr/bin/rpm", "/usr/bin/dnf", "verified", "verified by rpm", "verified by dpkg"} {
		t.Run(exe, func(t *testing.T) {
			ctx, d, s, host := newIngestHost(t)
			salt := saltID(t, ctx, d, host)
			mustIngest(t, ctx, s, host, report(salt))
			persistLearned(t, ctx, d, host)
			ageKeysAndSeen(t, ctx, d, host, "config", CollectorConfigs, 3*time.Hour)
			c, want := cfg, 1
			switch exe {
			case "verified":
				c, exe = verified, "/usr/bin/rpm"
			case "verified by rpm":
				c, exe, want = verifiedBy("rpm"), "/usr/bin/rpm", 0
			case "verified by dpkg":
				c, exe = verifiedBy("dpkg"), "/usr/bin/rpm"
			}
			hits := []map[string]any{{"path": "/etc/pam.d/system-auth", "exe": exe, "op": "write", "count": 1}}
			mustIngest(t, ctx, s, host, report(salt, c, with(CollectorFileAccess, map[string]any{"hits": hits, "local_pkgs": false}, "")))
			if n := len(openOfType(t, ctx, d, host, "config_drift")); n != want {
				t.Fatalf("config_drift open %d, want %d (%v)", n, want, factorCodes(t, ctx, d, host))
			}
			if n := len(openOfType(t, ctx, d, host, "sensitive_file_change")); n != 1 {
				t.Fatalf("sensitive_file_change open %d, want 1", n)
			}
		})
	}
}

// A config the package window guards by itself (not PAM or sshd_config)
// is still taken in without an alert when its package changed, with or
// without audit hits.
func TestSecurityIngestUnguardedConfigPkgWindow(t *testing.T) {
	changed := time.Now().UTC().Add(-2 * time.Hour)
	cfg := with(CollectorConfigs, []map[string]any{
		{"path": "/etc/ssh/sshd_config", "sha256": sha('a')},
		{"path": "/etc/sudoers", "sha256": sha('b'), "pkg": "sudo", "pkg_changed_at": changed},
	}, "")
	for _, noFA := range []bool{false, true} {
		t.Run(fmt.Sprintf("file_access absent %v", noFA), func(t *testing.T) {
			ctx, d, s, host := newIngestHost(t)
			salt := saltID(t, ctx, d, host)
			mustIngest(t, ctx, s, host, report(salt))
			persistLearned(t, ctx, d, host)
			ageKeysAndSeen(t, ctx, d, host, "config", CollectorConfigs, 3*time.Hour)
			rep := report(salt, cfg, with(CollectorFileAccess, map[string]any{"hits": []map[string]any{}}, ""))
			if noFA {
				delete(rep.Collectors, CollectorFileAccess)
			}
			mustIngest(t, ctx, s, host, rep)
			if n := len(openOfType(t, ctx, d, host, "config_drift")); n != 0 {
				t.Fatalf("config_drift open %d, want 0 (%v)", n, factorCodes(t, ctx, d, host))
			}
			if !hasCode(t, ctx, d, host, security.CodeDriftByUpdate) {
				t.Fatalf("drift by update not marked: %v", factorCodes(t, ctx, d, host))
			}
		})
	}
}

func TestSecurityIngestTruncatedAddsFactorAndReason(t *testing.T) {
	ctx, d, s, host := newIngestHost(t)
	salt := saltID(t, ctx, d, host)
	res := mustIngest(t, ctx, s, host, report(salt, with(CollectorSetuid, map[string]any{"files": []any{}, "truncated": true}, "h-s")))
	if !hasCode(t, ctx, d, host, security.CodeCheckTruncated) {
		t.Fatalf("truncated check must add a factor: %v", factorCodes(t, ctx, d, host))
	}
	if r := lastReasons(t, ctx, d, host)[CollectorSetuid]; r != persistTruncatedReason {
		t.Fatalf("reason %q", r)
	}
	if _, ok := res.AcceptedHashes[CollectorSetuid]; ok {
		t.Fatal("a truncated set must not be accepted")
	}
}

func TestSecurityIngestPersistenceChecksLateOnOldAgent(t *testing.T) {
	ctx, d, s, host := newIngestHost(t)
	salt := saltID(t, ctx, d, host)
	rep := report(salt)
	for _, c := range []string{CollectorSSHKeys, CollectorSystemdUnits, CollectorKernelModules, CollectorSetuid} {
		delete(rep.Collectors, c)
	}
	mustIngest(t, ctx, s, host, rep)
	reps, _ := d.Queries.ListHostSecurityReports(ctx, db.ListHostSecurityReportsParams{HostID: host, Limit: 1})
	status := map[string]string{}
	_ = json.Unmarshal(reps[0].CollectorStatus, &status)
	for _, c := range []string{CollectorSSHKeys, CollectorSystemdUnits, CollectorKernelModules, CollectorSetuid} {
		if status[c] != security.CollectorUnsupported {
			t.Fatalf("%s on an old agent: %q", c, status[c])
		}
	}
	if hasCode(t, ctx, d, host, security.CodeCoverageGap) {
		t.Fatal("an agent too old for a check is not a coverage gap")
	}
}

func TestSecurityIngestPersistenceEventsHoldHash(t *testing.T) {
	ctx, _, s, host, salt := sshHost(t, testFP(1))
	res := mustIngest(t, ctx, s, host, report(salt, withSSH("h-ssh-2", sshFile(akPath, testUser(10), testFP(1), testFP(2)))))
	if _, ok := res.AcceptedHashes[CollectorSSHKeys]; ok {
		t.Fatal("hash must be held while a key is new")
	}
	res = mustIngest(t, ctx, s, host, report(salt, func(r *SecurityReport) {
		r.Collectors[CollectorSSHKeys] = SecurityCollectorResult{Status: "ok", Hash: "h-ssh-2"}
	}))
	if !res.SnapshotRequired {
		t.Fatal("held hash must ask for the full set again")
	}
}

func TestSecurityIngestLikelyCompromiseWithSSHKey(t *testing.T) {
	ctx, d, s, host, salt := sshHost(t, testFP(1))
	tmp := with(CollectorTmpExec, map[string]any{"execs": []map[string]any{{"path": "/tmp/.x/payload", "sha256": sha('f')}}}, "")
	mustIngest(t, ctx, s, host, report(salt, tmp, withSSH("", sshFile(akPath, testUser(10), testFP(1), testFP(2)))))
	if !hasCode(t, ctx, d, host, security.CodeLikelyCompromise) {
		t.Fatalf("temp-folder run plus a new SSH key: %v", factorCodes(t, ctx, d, host))
	}
}

func TestSecurityIngestSetuidFixedRootsBoundPruneByDepth(t *testing.T) {
	ctx, d, s, host, salt := suidHost(t, suid("/usr/bin/a", sha('a')), suid("/usr/bin/x/deep", sha('b')))
	fixed := with(CollectorSetuid, map[string]any{"files": []any{}, "fixed": []map[string]any{{"path": "/usr/bin", "depth": 1}}}, "")
	mustIngest(t, ctx, s, host, report(salt, fixed))
	if got := keysOfKind(t, ctx, d, host, "setuid"); len(got) != 1 || got[0] != "/usr/bin/x/deep@"+sha('b') {
		t.Fatalf("a file below the root's depth must wait for the sweep: %v", got)
	}
	bad := with(CollectorSetuid, map[string]any{"files": []any{}, "fixed": []map[string]any{{"path": "/usr/bin", "depth": 0}}}, "")
	if _, err := s.Ingest(ctx, host, report(salt, bad)); err == nil {
		t.Fatal("a fixed root with depth 0 must be rejected")
	}
}

func TestSecurityIngestSetuidFirstSweepLearnsUncovered(t *testing.T) {
	ctx, d, s, host := newIngestHost(t)
	salt := saltID(t, ctx, d, host)
	mustIngest(t, ctx, s, host, report(salt, withSetuid("", false, suid("/usr/bin/sudo", sha('a')))))
	learned(t, d, host)
	if _, err := d.Exec(ctx, `INSERT INTO host_security_baselines (host_id, metric, n) VALUES ($1, $2, 60)
		ON CONFLICT (host_id, metric) DO UPDATE SET n = 60`, host, "seen:"+CollectorSetuid); err != nil {
		t.Fatal(err)
	}
	// The first sweep finds a program that was in /opt all along.
	mustIngest(t, ctx, s, host, report(salt, withSetuid("", true, suid("/usr/bin/sudo", sha('a')), suid("/opt/app/helper", sha('b')))))
	if evs := openOfType(t, ctx, d, host, "setuid_change"); len(evs) != 0 {
		t.Fatalf("files found by the first sweep are learned: %v", evs)
	}
	if baselineN(t, ctx, d, host, setuidSweptMetric) != 1 {
		t.Fatal("the finished sweep must be recorded")
	}
	// After it, a new file outside the fixed roots alerts.
	mustIngest(t, ctx, s, host, report(salt, withSetuid("", true, suid("/usr/bin/sudo", sha('a')), suid("/opt/app/helper", sha('b')),
		suid("/opt/app/evil", sha('c')))))
	if evs := openOfType(t, ctx, d, host, "setuid_change"); len(evs) != 1 || evidenceOf(t, evs[0])["path"] != "/opt/app/evil" {
		t.Fatalf("a new file after the first sweep must alert: %v", evs)
	}
	// A new file under a fixed root alerts even before the first sweep.
	ctx2, d2, s2, host2 := newIngestHost(t)
	salt2 := saltID(t, ctx2, d2, host2)
	mustIngest(t, ctx2, s2, host2, report(salt2, withSetuid("", false)))
	learned(t, d2, host2)
	if _, err := d2.Exec(ctx2, `INSERT INTO host_security_baselines (host_id, metric, n) VALUES ($1, $2, 60)
		ON CONFLICT (host_id, metric) DO UPDATE SET n = 60`, host2, "seen:"+CollectorSetuid); err != nil {
		t.Fatal(err)
	}
	mustIngest(t, ctx2, s2, host2, report(salt2, withSetuid("", false, suid("/usr/bin/evil", sha('d')))))
	if evs := openOfType(t, ctx2, d2, host2, "setuid_change"); len(evs) != 1 {
		t.Fatalf("a new file under a fixed root must alert before the first sweep: %v", evs)
	}
}

// --- config diffs ----------------------------------------------------------------

const cronPath = "/etc/cron.d/backup"

func cronDiff(from string, lines ...map[string]any) map[string]any {
	if lines == nil {
		lines = []map[string]any{
			{"op": "-", "n": 1, "text": "0 1 * * * root /usr/bin/backup"},
			{"op": "+", "n": 1, "text": "0 1 * * * root /tmp/x.sh"},
		}
	}
	added, removed := 0, 0
	for _, l := range lines {
		switch l["op"] {
		case "+":
			added++
		case "-":
			removed++
		}
	}
	return map[string]any{"status": "ok", "from_sha256": from, "lines": lines, "added": added, "removed": removed, "redacted": 0}
}

// cfgEntry is a configs entry; diff may be nil.
func cfgEntry(path, sha string, diff map[string]any) map[string]any {
	e := map[string]any{"path": path, "sha256": sha}
	if diff != nil {
		e["diff"] = diff
	}
	return e
}

// withCfgs keeps the learned sshd_config in the set so only the given
// entries are new.
func withCfgs(entries ...map[string]any) reportOpt {
	all := append([]map[string]any{{"path": "/etc/ssh/sshd_config", "sha256": testSHA, "pkg": "openssh-server"}}, entries...)
	return with(CollectorConfigs, all, "")
}

// diffHost is a learned host with capture on.
func diffHost(t *testing.T) (context.Context, *database.DB, *SecurityStore, string, string) {
	t.Helper()
	ctx, d, s, host := newIngestHost(t)
	setCapture(t, ctx, d, true)
	salt := saltID(t, ctx, d, host)
	mustIngest(t, ctx, s, host, report(salt))
	persistLearned(t, ctx, d, host)
	return ctx, d, s, host, salt
}

func setCapture(t *testing.T, ctx context.Context, d *database.DB, on bool) {
	t.Helper()
	if _, err := d.Exec(ctx, `UPDATE settings SET security_config_diffs_enabled = $1`, on); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(ctx, `UPDATE settings SET security_config_diffs_enabled = true`) })
}

type storedDiff struct {
	path, source, before, after, status, lines string
	added, removed, redacted                   int
	truncated                                  bool
}

func storedDiffs(t *testing.T, ctx context.Context, d *database.DB, host string) []storedDiff {
	t.Helper()
	rows, err := d.Raw(ctx, `SELECT path, source, sha256_before, sha256_after, status, coalesce(lines::text, ''), added, removed, redacted, truncated
		FROM host_security_config_diffs WHERE host_id = $1 ORDER BY created_at, id`, host)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []storedDiff
	for rows.Next() {
		var s storedDiff
		if err := rows.Scan(&s.path, &s.source, &s.before, &s.after, &s.status, &s.lines, &s.added, &s.removed, &s.redacted, &s.truncated); err != nil {
			t.Fatal(err)
		}
		out = append(out, s)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

func TestSecurityIngestStoresDiffOnDrift(t *testing.T) {
	ctx, d, s, host, salt := diffHost(t)
	mustIngest(t, ctx, s, host, report(salt, withCfgs(cfgEntry(cronPath, sha('b'), cronDiff(sha('a'))))))
	if evs := openOfType(t, ctx, d, host, "config_drift"); len(evs) != 1 {
		t.Fatalf("events %v", evs)
	}
	got := storedDiffs(t, ctx, d, host)
	if len(got) != 1 {
		t.Fatalf("diffs %+v", got)
	}
	g := got[0]
	if g.path != cronPath || g.source != "config" || g.before != sha('a') || g.after != sha('b') || g.status != "ok" ||
		g.added != 1 || g.removed != 1 || !strings.Contains(g.lines, "/tmp/x.sh") {
		t.Fatalf("row %+v", g)
	}
}

func TestSecurityIngestSkipsDiffWhenPackageExplained(t *testing.T) {
	ctx, d, s, host, salt := diffHost(t)
	ageKeysAndSeen(t, ctx, d, host, "config", CollectorConfigs, 3*time.Hour)
	changed := time.Now().UTC().Add(-2 * time.Hour)
	mustIngest(t, ctx, s, host, report(salt, with(CollectorConfigs, []map[string]any{
		{"path": "/etc/ssh/sshd_config", "sha256": sha('b'), "pkg": "openssh-server", "pkg_changed_at": changed, "diff": cronDiff(testSHA)},
	}, ""), pkgWrote("/etc/ssh/sshd_config")))
	if evs := openOfType(t, ctx, d, host, "config_drift"); len(evs) != 0 {
		t.Fatalf("update must explain the change: %v", evs)
	}
	if got := storedDiffs(t, ctx, d, host); len(got) != 0 {
		t.Fatalf("explained change stored a diff: %+v", got)
	}
}

func TestSecurityIngestSkipsDiffForKnownKey(t *testing.T) {
	ctx, d, s, host, salt := diffHost(t)
	mustIngest(t, ctx, s, host, report(salt, with(CollectorConfigs, []map[string]any{
		{"path": "/etc/ssh/sshd_config", "sha256": testSHA, "pkg": "openssh-server", "diff": cronDiff(sha('a'))},
	}, "")))
	if evs := openOfType(t, ctx, d, host, "config_drift"); len(evs) != 0 {
		t.Fatalf("known key raised %v", evs)
	}
	if got := storedDiffs(t, ctx, d, host); len(got) != 0 {
		t.Fatalf("known key stored a diff: %+v", got)
	}
}

func TestSecurityIngestDropsDiffForDeniedPath(t *testing.T) {
	ctx, d, s, host, salt := diffHost(t)
	mustIngest(t, ctx, s, host, report(salt, withCfgs(cfgEntry("/etc/shadow", sha('b'), cronDiff(sha('a'),
		map[string]any{"op": "+", "n": 1, "text": "root:$6$abc$def:19000:0:99999:7:::"})))))
	if evs := openOfType(t, ctx, d, host, "config_drift"); len(evs) != 1 {
		t.Fatalf("the event must still be raised: %v", evs)
	}
	if got := storedDiffs(t, ctx, d, host); len(got) != 0 {
		t.Fatalf("shadow diff stored: %+v", got)
	}
}

func TestSecurityIngestDropsDiffWhenCaptureOff(t *testing.T) {
	ctx, d, s, host, salt := diffHost(t)
	setCapture(t, ctx, d, false)
	mustIngest(t, ctx, s, host, report(salt, withCfgs(cfgEntry(cronPath, sha('b'), cronDiff(sha('a'))))))
	if evs := openOfType(t, ctx, d, host, "config_drift"); len(evs) != 1 {
		t.Fatalf("events %v", evs)
	}
	if got := storedDiffs(t, ctx, d, host); len(got) != 0 {
		t.Fatalf("capture off stored a diff: %+v", got)
	}
}

func TestSecurityIngestBadDiffDoesNotFailReport(t *testing.T) {
	ctx, d, s, host, salt := diffHost(t)
	bad := []map[string]any{
		cronDiff(sha('a'), map[string]any{"op": "x", "n": 1, "text": "a"}),
		cronDiff(sha('a'), map[string]any{"op": "+", "n": 1, "text": "a\x00b"}),
		cronDiff("nothex", map[string]any{"op": "+", "n": 1, "text": "a"}),
		{"status": "withheld", "from_sha256": sha('a'), "lines": []map[string]any{{"op": "+", "n": 1, "text": "a"}}},
		{"status": "bogus"},
	}
	entries := []map[string]any{}
	for i, b := range bad {
		entries = append(entries, cfgEntry(fmt.Sprintf("/etc/cron.d/bad%d", i), sha('b'), b))
	}
	res, err := s.Ingest(ctx, host, report(salt, withCfgs(entries...)))
	if err != nil || res == nil {
		t.Fatalf("bad diffs failed the report: %v", err)
	}
	if evs := openOfType(t, ctx, d, host, "config_drift"); len(evs) != len(bad) {
		t.Fatalf("events %d, want %d", len(evs), len(bad))
	}
	if got := storedDiffs(t, ctx, d, host); len(got) != 0 {
		t.Fatalf("bad diffs stored: %+v", got)
	}
}

func TestSecurityIngestOversizedDiffDoesNotFailReport(t *testing.T) {
	ctx, d, s, host, salt := diffHost(t)
	// Escape-heavy lines just under the agent caps: JSON escaping doubles them,
	// and the password value grows when it is re-redacted.
	unit := strings.Repeat(`"\`, 90) + "\t" + "PASSWORD=x"
	lines := []map[string]any{}
	// 82 lines pass the agent's 16 KiB text cap only before re-redaction.
	for i := range 82 {
		lines = append(lines, map[string]any{"op": "+", "n": i + 1, "text": unit})
	}
	res, err := s.Ingest(ctx, host, report(salt,
		with(CollectorListeners, []map[string]any{{"proto": "tcp", "addr": "0.0.0.0", "port": 22, "proc": "sshd", "pkg": "openssh-server"}}, "h-lst-1"),
		withCfgs(cfgEntry(cronPath, sha('b'), cronDiff(sha('a'), lines...)))))
	if err != nil {
		t.Fatalf("oversized diff failed the report: %v", err)
	}
	if res.AcceptedHashes[CollectorListeners] != "h-lst-1" {
		t.Fatalf("the rest of the report was not accepted: %v", res.AcceptedHashes)
	}
	if evs := openOfType(t, ctx, d, host, "config_drift"); len(evs) != 1 {
		t.Fatalf("events %v", evs)
	}
	got := storedDiffs(t, ctx, d, host)
	if len(got) != 1 {
		t.Fatalf("diffs %d, want the trimmed one", len(got))
	}
	for _, g := range got {
		var stored []security.DiffLine
		if err := json.Unmarshal([]byte(g.lines), &stored); err != nil {
			t.Fatal(err)
		}
		enc, _ := json.Marshal(stored)
		text := 0
		for _, l := range stored {
			text += len(l.Text)
		}
		if !g.truncated || len(stored) >= len(lines) || len(enc) > 32<<10 || text > 16<<10 || strings.Contains(g.lines, "PASSWORD=x") {
			t.Fatalf("stored diff not trimmed: truncated %v, %d lines, %d JSON bytes, %d text bytes", g.truncated, len(stored), len(enc), text)
		}
	}
}

func TestSecurityIngestDiffInsertErrorUsesSavepoint(t *testing.T) {
	ctx, d, s, host, salt := diffHost(t)
	fn := "pm_test_refuse_" + strings.ReplaceAll(strings.TrimPrefix(host, "sec-"), "-", "")
	for _, q := range []string{
		`CREATE FUNCTION ` + fn + `() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
			IF NEW.host_id = '` + host + `' AND NEW.path = '/etc/cron.d/refused' THEN RAISE EXCEPTION 'refused'; END IF;
			RETURN NEW; END $$`,
		`CREATE TRIGGER ` + fn + ` BEFORE INSERT ON host_security_config_diffs FOR EACH ROW EXECUTE FUNCTION ` + fn + `()`,
	} {
		if _, err := d.Exec(ctx, q); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() {
		_, _ = d.Exec(ctx, `DROP TRIGGER IF EXISTS `+fn+` ON host_security_config_diffs`)
		_, _ = d.Exec(ctx, `DROP FUNCTION IF EXISTS `+fn+`()`)
	})
	if _, err := s.Ingest(ctx, host, report(salt, withCfgs(
		cfgEntry("/etc/cron.d/refused", sha('b'), cronDiff(sha('a'))),
		cfgEntry(cronPath, sha('b'), cronDiff(sha('a')))))); err != nil {
		t.Fatalf("a refused diff failed the report: %v", err)
	}
	if evs := openOfType(t, ctx, d, host, "config_drift"); len(evs) != 2 {
		t.Fatalf("events not committed: %v", evs)
	}
	got := storedDiffs(t, ctx, d, host)
	if len(got) != 1 || got[0].path != cronPath {
		t.Fatalf("diffs %+v", got)
	}
}

func TestSecurityIngestDiffSurvivesResendWithoutDiff(t *testing.T) {
	ctx, d, s, host, salt := diffHost(t)
	mustIngest(t, ctx, s, host, report(salt, withCfgs(cfgEntry(cronPath, sha('b'), cronDiff(sha('a'))))))
	// The agent resends with the same diff (not accepted yet), then without.
	mustIngest(t, ctx, s, host, report(salt, withCfgs(cfgEntry(cronPath, sha('b'), cronDiff(sha('a'))))))
	mustIngest(t, ctx, s, host, report(salt, withCfgs(cfgEntry(cronPath, sha('b'), nil))))
	if got := storedDiffs(t, ctx, d, host); len(got) != 1 || got[0].after != sha('b') {
		t.Fatalf("diffs %+v", got)
	}
	if evs := openOfType(t, ctx, d, host, "config_drift"); len(evs) != 1 {
		t.Fatalf("events %v", evs)
	}
}

func TestSecurityIngestRevertKeepsBothDiffs(t *testing.T) {
	ctx, d, s, host, salt := diffHost(t)
	a, b := sha('a'), sha('b')
	mustIngest(t, ctx, s, host, report(salt, withCfgs(cfgEntry(cronPath, b, cronDiff(a)))))
	mustIngest(t, ctx, s, host, report(salt, withCfgs(cfgEntry(cronPath, a, cronDiff(b)))))
	got := storedDiffs(t, ctx, d, host)
	if len(got) != 2 || got[0].before != a || got[0].after != b || got[1].before != b || got[1].after != a {
		t.Fatalf("A to B to A: %+v", got)
	}
}

func TestSecurityIngestServerReRedacts(t *testing.T) {
	ctx, d, s, host, salt := diffHost(t)
	mustIngest(t, ctx, s, host, report(salt, withCfgs(cfgEntry(cronPath, sha('b'), cronDiff(sha('a'),
		map[string]any{"op": "+", "n": 1, "text": "0 2 * * * root mysqldump -pHunter2Secret db"},
		map[string]any{"op": "+", "n": 2, "text": "DB_PASSWORD=Sup3rS3cret"})))))
	got := storedDiffs(t, ctx, d, host)
	if len(got) != 1 {
		t.Fatalf("diffs %+v", got)
	}
	for _, secret := range []string{"Hunter2Secret", "Sup3rS3cret"} {
		if strings.Contains(got[0].lines, secret) {
			t.Errorf("stored %q: %s", secret, got[0].lines)
		}
	}
	if !strings.Contains(got[0].lines, "[REDACTED]") || got[0].redacted < 2 {
		t.Fatalf("not redacted: %+v", got[0])
	}
}

func unitWithDiff(path, sha string, diff map[string]any) map[string]any {
	u := unitEntry(path, sha, "", nil)
	u["diff"] = diff
	return u
}

func TestSecurityIngestStoresUnitDiff(t *testing.T) {
	ctx, d, s, host, salt := unitHost(t, unitEntry(unitA, sha('a'), "", nil))
	setCapture(t, ctx, d, true)
	diff := cronDiff(sha('a'), map[string]any{"op": "-", "n": 2, "text": "ExecStart=/usr/bin/app"}, map[string]any{"op": "+", "n": 2, "text": "ExecStart=/tmp/x"})
	mustIngest(t, ctx, s, host, report(salt, withUnits("", unitWithDiff(unitA, sha('b'), diff))))
	if evs := openOfType(t, ctx, d, host, "unit_change"); len(evs) != 1 {
		t.Fatalf("events %v", evs)
	}
	got := storedDiffs(t, ctx, d, host)
	if len(got) != 1 || got[0].source != "unit" || got[0].path != unitA || got[0].after != sha('b') || !strings.Contains(got[0].lines, "/tmp/x") {
		t.Fatalf("diffs %+v", got)
	}
}

func TestSecurityIngestUnitDiffDroppedWithCutEvent(t *testing.T) {
	ctx, d, s, host, salt := unitHost(t)
	setCapture(t, ctx, d, true)
	units := []map[string]any{}
	for i := range maxPersistEvents + 1 {
		units = append(units, unitWithDiff(fmt.Sprintf("/etc/systemd/system/u%02d.service", i), sha('b'), cronDiff(sha('a'))))
	}
	mustIngest(t, ctx, s, host, report(salt, withUnits("", units...)))
	if evs := openOfType(t, ctx, d, host, "unit_change"); len(evs) != maxPersistEvents {
		t.Fatalf("events %d", len(evs))
	}
	got := storedDiffs(t, ctx, d, host)
	if len(got) != maxPersistEvents {
		t.Fatalf("diffs %d, want %d", len(got), maxPersistEvents)
	}
	cut := fmt.Sprintf("/etc/systemd/system/u%02d.service", maxPersistEvents)
	for _, g := range got {
		if g.path == cut {
			t.Fatalf("diff of the cut event stored: %+v", g)
		}
	}
}

func TestDeleteOldConfigDiffsKeepsOpenEventPaths(t *testing.T) {
	ctx, d, _, host := newIngestHost(t)
	old := time.Now().UTC().Add(-40 * 24 * time.Hour)
	ev := func(typ, path string, resolved bool) {
		t.Helper()
		id := uuid.NewString()
		if _, err := d.Exec(ctx, `INSERT INTO host_security_events (id, host_id, type, severity, condition_key, evidence, resolved_at)
			VALUES ($1, $2, $3, 'warning', $1, jsonb_build_object('path', $4::TEXT), CASE WHEN $5 THEN now() END)`, id, host, typ, path, resolved); err != nil {
			t.Fatal(err)
		}
	}
	diff := func(path, source string, at time.Time) {
		t.Helper()
		if _, err := d.Exec(ctx, `INSERT INTO host_security_config_diffs (id, host_id, path, source, sha256_before, sha256_after, status, lines, created_at)
			VALUES ($1, $2, $3, $4, 'a', 'b', 'ok', '[]', $5)`, uuid.NewString(), host, path, source, at); err != nil {
			t.Fatal(err)
		}
	}
	ev("config_drift", "/etc/cron.d/open", false)
	ev("unit_change", "/etc/systemd/system/open.service", false)
	ev("config_drift", "/etc/cron.d/closed", true)
	ev("new_listener", "/etc/cron.d/othertype", false)
	diff("/etc/cron.d/open", "config", old)
	diff("/etc/systemd/system/open.service", "unit", old)
	diff("/etc/cron.d/closed", "config", old)
	diff("/etc/cron.d/othertype", "config", old)
	diff("/etc/cron.d/none", "config", old)
	diff("/etc/cron.d/fresh", "config", time.Now().UTC())
	if _, err := d.Queries.DeleteOldHostSecurityConfigDiffs(ctx, pgtype.Timestamp{Time: time.Now().UTC().Add(-30 * 24 * time.Hour), Valid: true}); err != nil {
		t.Fatal(err)
	}
	var kept []string
	for _, g := range storedDiffs(t, ctx, d, host) {
		kept = append(kept, g.path)
	}
	slices.Sort(kept)
	want := []string{"/etc/cron.d/fresh", "/etc/cron.d/open", "/etc/systemd/system/open.service"}
	if !slices.Equal(kept, want) {
		t.Fatalf("kept %v, want %v", kept, want)
	}
}

func TestSecurityAgentConfigCarriesConfigDiffs(t *testing.T) {
	ctx, d, s, host := newIngestHost(t)
	for _, on := range []bool{true, false, true} {
		setCapture(t, ctx, d, on)
		cfg, err := s.AgentConfig(ctx, host)
		if err != nil || cfg == nil || cfg.ConfigDiffs != on {
			t.Fatalf("capture %v: %+v %v", on, cfg, err)
		}
	}
}

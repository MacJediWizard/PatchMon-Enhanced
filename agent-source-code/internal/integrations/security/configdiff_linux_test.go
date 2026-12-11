package security

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

var diffsOn = Env{ConfigDiffs: true}

// collectConfigs runs the configs check and returns the result.
func collectConfigs(t *testing.T, h *procHost, env Env) Result {
	t.Helper()
	res := h.Collect(context.Background(), Configs, env)
	if res.Status != StatusOK {
		t.Fatalf("status %s (%s)", res.Status, res.Reason)
	}
	return res
}

// diffOf returns the diff sent for path p, or nil.
func diffOf(res Result, p string) *ConfigDiff {
	for _, c := range res.Data.([]Config) {
		if c.Path == p {
			return c.Diff
		}
	}
	return nil
}

func sentDiffs(res Result) int {
	n := 0
	for _, c := range res.Data.([]Config) {
		if c.Diff != nil {
			n++
		}
	}
	return n
}

func commit(t *testing.T, res Result) {
	t.Helper()
	if res.Commit == nil {
		t.Fatal("no commit")
	}
	if err := res.Commit(); err != nil {
		t.Fatal(err)
	}
}

func TestReadCappedRefusesSymlink(t *testing.T) {
	root := t.TempDir()
	write(t, root, "/etc/shadow", "root:$6$x$y:1::\n", 0o600)
	link(t, root, "/etc/cron.d/evil", filepath.Join(root, "/etc/shadow"))
	if _, _, err := readCapped(filepath.Join(root, "/etc/cron.d/evil")); err == nil {
		t.Fatal("symlink followed")
	}
}

func TestReadCappedRefusesNonRegular(t *testing.T) {
	root := t.TempDir()
	fifo := filepath.Join(root, "fifo")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{fifo, root} {
		if _, _, err := readCapped(p); err == nil {
			t.Errorf("%s: read", p)
		}
	}
}

func TestReadCappedTooLargeStreamsHash(t *testing.T) {
	root := t.TempDir()
	body := strings.Repeat("0123456789abcdef", (maxDiffFileLen/16)+100)
	write(t, root, "/big", body, 0o644)
	sum := sha256.Sum256([]byte(body))
	sha, content, err := readCapped(filepath.Join(root, "/big"))
	if err != nil || content != nil || sha != hex.EncodeToString(sum[:]) {
		t.Errorf("sha %s content %d err %v", sha, len(content), err)
	}
	write(t, root, "/small", "a\n", 0o644)
	sum = sha256.Sum256([]byte("a\n"))
	sha, content, err = readCapped(filepath.Join(root, "/small"))
	if err != nil || string(content) != "a\n" || sha != hex.EncodeToString(sum[:]) {
		t.Errorf("small: %s %q %v", sha, content, err)
	}
}

// diffHost is a fixture host with a crontab and a state dir.
func diffHost(t *testing.T) (*procHost, string) {
	t.Helper()
	root := fixtureRoot(t)
	write(t, root, "/etc/cron.d/backup", "0 1 * * * root /usr/bin/backup\n", 0o644)
	return newProcHost(root, &fakePkgDB{}, nil, t.TempDir()), root
}

func TestNoDiffBeforeSeeded(t *testing.T) {
	// Missing state file: the first run seeds and sends nothing.
	h, root := diffHost(t)
	res := collectConfigs(t, h, diffsOn)
	if n := sentDiffs(res); n != 0 {
		t.Errorf("first run sent %d diffs", n)
	}
	commit(t, res)
	write(t, root, "/etc/cron.d/backup", "0 2 * * * root /usr/bin/backup\n", 0o644)
	if d := diffOf(collectConfigs(t, h, diffsOn), "/etc/cron.d/backup"); d == nil || d.Status != DiffOK {
		t.Errorf("seeded run: %+v", d)
	}

	// Corrupt state file: Version 0, reseed silently.
	h2, root2 := diffHost(t)
	if err := os.WriteFile(filepath.Join(h2.stateDir, configBaselineFile), []byte("{nope"), 0o600); err != nil {
		t.Fatal(err)
	}
	write(t, root2, "/etc/cron.d/backup", "changed\n", 0o644)
	if n := sentDiffs(collectConfigs(t, h2, diffsOn)); n != 0 {
		t.Errorf("corrupt baseline sent %d diffs", n)
	}

	// No state dir: each process start seeds once.
	root3 := fixtureRoot(t)
	write(t, root3, "/etc/cron.d/backup", "a\n", 0o644)
	h3 := newProcHost(root3, &fakePkgDB{}, nil, "")
	commit(t, collectConfigs(t, h3, diffsOn))
	write(t, root3, "/etc/cron.d/backup", "b\n", 0o644)
	restarted := newProcHost(root3, &fakePkgDB{}, nil, "")
	if n := sentDiffs(collectConfigs(t, restarted, diffsOn)); n != 0 {
		t.Errorf("restart without state dir sent %d diffs", n)
	}
	if d := diffOf(collectConfigs(t, h3, diffsOn), "/etc/cron.d/backup"); d == nil {
		t.Error("same process lost its memory baseline")
	}
}

func TestBaselineCommittedOnlyOnAccept(t *testing.T) {
	h, root := diffHost(t)
	commit(t, collectConfigs(t, h, diffsOn))
	write(t, root, "/etc/cron.d/backup", "0 3 * * * root /usr/bin/backup\n", 0o644)
	first := collectConfigs(t, h, diffsOn)
	second := collectConfigs(t, h, diffsOn) // first was never accepted
	d1, d2 := diffOf(first, "/etc/cron.d/backup"), diffOf(second, "/etc/cron.d/backup")
	if d1 == nil || d2 == nil || hashData(d1) != hashData(d2) {
		t.Fatalf("resend differs: %+v / %+v", d1, d2)
	}
	commit(t, second)
	if d := diffOf(collectConfigs(t, h, diffsOn), "/etc/cron.d/backup"); d != nil {
		t.Errorf("diff resent after commit: %+v", d)
	}
}

func TestBaselineFileMode0600(t *testing.T) {
	h, _ := diffHost(t)
	commit(t, collectConfigs(t, h, diffsOn))
	fi, err := os.Stat(filepath.Join(h.stateDir, configBaselineFile))
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Errorf("mode %v", fi.Mode().Perm())
	}
}

func TestBaselineNeverHoldsUnredactedSecret(t *testing.T) {
	h, root := diffHost(t)
	write(t, root, "/etc/cron.d/db", "0 2 * * * root mysqldump -pHunter2Secret db\nDB_PASSWORD=Sup3rS3cret\n", 0o644)
	commit(t, collectConfigs(t, h, diffsOn))
	b, err := os.ReadFile(filepath.Join(h.stateDir, configBaselineFile))
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{"Hunter2Secret", "Sup3rS3cret"} {
		if strings.Contains(string(b), s) {
			t.Errorf("baseline holds %q", s)
		}
	}
	if !strings.Contains(string(b), "mysqldump -p[REDACTED] db") {
		t.Errorf("baseline lines missing: %s", b)
	}
}

func TestConfigDiffsOffReadsNoContent(t *testing.T) {
	h, root := diffHost(t)
	res := collectConfigs(t, h, Env{})
	if res.Commit != nil || sentDiffs(res) != 0 {
		t.Error("diff work done with capture off")
	}
	write(t, root, "/etc/cron.d/backup", "changed\n", 0o644)
	if sentDiffs(collectConfigs(t, h, Env{})) != 0 {
		t.Error("diff sent with capture off")
	}
	if _, err := os.Stat(filepath.Join(h.stateDir, configBaselineFile)); !os.IsNotExist(err) {
		t.Errorf("baseline written: %v", err)
	}
	// Turning it on seeds silently, then changes diff.
	res = collectConfigs(t, h, diffsOn)
	if sentDiffs(res) != 0 {
		t.Error("switching on sent diffs")
	}
	commit(t, res)
	write(t, root, "/etc/cron.d/backup", "changed again\n", 0o644)
	if diffOf(collectConfigs(t, h, diffsOn), "/etc/cron.d/backup") == nil {
		t.Error("no diff after seeding")
	}
}

func TestCachedConfigsHoldNoDiff(t *testing.T) {
	h, root := diffHost(t)
	commit(t, collectConfigs(t, h, diffsOn))
	write(t, root, "/etc/cron.d/backup", "0 4 * * * root /usr/bin/backup\n", 0o644)
	res := collectConfigs(t, h, diffsOn)
	if diffOf(res, "/etc/cron.d/backup") == nil {
		t.Fatal("no diff")
	}
	h.mu.Lock()
	for p, c := range h.configs {
		if c.Diff != nil {
			t.Errorf("%s: cached config holds a diff", p)
		}
	}
	h.mu.Unlock()
	commit(t, res)
	again := collectConfigs(t, h, diffsOn)
	if sentDiffs(again) != 0 {
		t.Error("second run resent a diff")
	}
	if hashData(res.HashOf) != hashData(again.HashOf) || hashData(again.HashOf) != hashData(again.Data) {
		t.Error("hash not stable across runs")
	}
}

func TestUnitDiffSentForEtcUnit(t *testing.T) {
	root := systemdRoot(t)
	write(t, root, "/etc/systemd/system/app.service", "[Service]\nExecStart=/usr/bin/app\n", 0o644)
	write(t, root, "/usr/lib/systemd/system/vendor.service", "[Service]\nExecStart=/usr/bin/v\n", 0o644)
	h := newProcHost(root, &fakePkgDB{}, nil, t.TempDir())
	env := Env{Salt: unitSalt, ConfigDiffs: true}
	res := h.Collect(context.Background(), SystemdUnits, env)
	for _, u := range res.Data.(UnitsData).Units {
		if u.Diff != nil {
			t.Errorf("seeding sent a diff for %s", u.Path)
		}
	}
	commit(t, res)
	write(t, root, "/etc/systemd/system/app.service", "[Service]\nExecStart=/tmp/x\nEnvironment=API_TOKEN=abc\n", 0o644)
	write(t, root, "/usr/lib/systemd/system/vendor.service", "[Service]\nExecStart=/usr/bin/w\n", 0o644)
	res = h.Collect(context.Background(), SystemdUnits, env)
	byPath := unitsByPath(res.Data.(UnitsData))
	d := byPath["/etc/systemd/system/app.service"].Diff
	if d == nil || d.Status != DiffOK || d.Added != 2 || d.Removed != 1 || d.Redacted != 1 {
		t.Fatalf("app diff %+v", d)
	}
	if byPath["/usr/lib/systemd/system/vendor.service"].Diff != nil {
		t.Error("vendor unit diffed")
	}
	if hashData(res.HashOf) == hashData(res.Data) {
		t.Error("hash includes the diff")
	}
	h.mu.Lock()
	for p, u := range h.units {
		if u.Diff != nil {
			t.Errorf("%s: cached unit holds a diff", p)
		}
	}
	h.mu.Unlock()
	b, _ := os.ReadFile(filepath.Join(h.stateDir, unitBaselineFile))
	if len(b) == 0 || strings.Contains(string(b), "API_TOKEN=abc") {
		t.Errorf("unit baseline %s", b)
	}
}

// A restart during an off period must not diff against content from before
// it, even when capture is back on by the first tick after the restart.
func TestConfigDiffsOffThenRestartReseeds(t *testing.T) {
	h, root := diffHost(t)
	commit(t, collectConfigs(t, h, diffsOn))
	if _, err := os.Stat(filepath.Join(h.stateDir, configBaselineFile)); err != nil {
		t.Fatalf("baseline not saved: %v", err)
	}
	collectConfigs(t, h, Env{})
	if _, err := os.Stat(filepath.Join(h.stateDir, configBaselineFile)); !os.IsNotExist(err) {
		t.Fatalf("baseline kept on disk while capture is off: %v", err)
	}
	write(t, root, "/etc/cron.d/backup", "edited while off\n", 0o644)
	restarted := newProcHost(root, &fakePkgDB{}, nil, h.stateDir)
	if n := sentDiffs(collectConfigs(t, restarted, diffsOn)); n != 0 {
		t.Errorf("restart after an off period sent %d diffs", n)
	}
}

// readCapped opens p once without following a final symlink, checks the open
// file is regular, and returns its sha256 and content. A file over
// maxDiffFileLen is hashed in full but its content is not kept (nil). The
// hash and the content come from the same open file, so a symlink swapped
// in after lstat cannot redirect the read.
func readCapped(p string) (sha string, content []byte, err error) {
	f, _, err := openRegular(p)
	if err != nil {
		return "", nil, err
	}
	defer func() { _ = f.Close() }()
	return readCappedFile(f)
}

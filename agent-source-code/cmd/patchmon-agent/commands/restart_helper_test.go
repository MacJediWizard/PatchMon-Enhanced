//go:build !windows

package commands

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

var restartHelpers = map[string]string{
	"freebsd": restartHelperFreeBSD,
	"systemd": restartHelperSystemd,
	"openrc":  restartHelperOpenRC,
	"noinit":  restartHelperNoInit,
}

// The service manager can kill a helper at any line, so each must remove
// itself before doing anything else.
func TestRestartHelpersRemoveThemselvesFirst(t *testing.T) {
	for name, script := range restartHelpers {
		lines := strings.Split(script, "\n")
		if len(lines) < 3 || lines[0] != "#!/bin/sh" || lines[1] != `rm -f "$0"` {
			t.Errorf("%s: helper does not remove itself first:\n%s", name, script)
		}
		if n := strings.Count(script, `rm -f "$0"`); n != 1 {
			t.Errorf("%s: removes itself %d times, want 1", name, n)
		}
	}
}

// A helper killed right after its first line, as systemd does when it stops
// the agent's service, leaves no file behind.
func TestRestartHelperKilledEarlyLeavesNoFile(t *testing.T) {
	dir := t.TempDir()
	lines := strings.SplitN(restartHelperSystemd, "\n", 3)
	marker := filepath.Join(dir, "reached")
	script := lines[0] + "\n" + lines[1] + "\nkill -KILL $$\ntouch " + marker + "\n"
	path := filepath.Join(dir, "restart-0123456789abcdef.sh")
	if err := os.WriteFile(path, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	_ = exec.Command("/bin/sh", path).Run() // killed: the error is expected
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("helper still on disk after being killed: %v", err)
	}
	if _, err := os.Stat(marker); !os.IsNotExist(err) {
		t.Fatal("the helper ran past the kill")
	}
}

func TestRemoveStaleRestartHelpers(t *testing.T) {
	now := time.Now()
	dir := t.TempDir()
	write := func(name string, age time.Duration) string {
		t.Helper()
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte("#!/bin/sh\n"), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(p, now.Add(-age), now.Add(-age)); err != nil {
			t.Fatal(err)
		}
		return p
	}
	old := write("restart-018464fc23f1e3b9.sh", time.Hour)
	fresh := write("restart-6d70f50682a4e8d2.sh", time.Minute)
	other := write("restart-notes.sh", time.Hour)
	cfg := write("config.yml", time.Hour)
	target := write("target.sh", time.Hour)
	link := filepath.Join(dir, "restart-776c184702943f8a.sh")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}

	if n := removeStaleRestartHelpers(dir, restartHelperMaxAge, now); n != 1 {
		t.Fatalf("removed %d, want 1", n)
	}
	if _, err := os.Stat(old); !os.IsNotExist(err) {
		t.Error("an old helper was kept")
	}
	for _, p := range []string{fresh, other, cfg, target, link} {
		if _, err := os.Lstat(p); err != nil {
			t.Errorf("%s was removed: %v", filepath.Base(p), err)
		}
	}

	// Nothing is removed through a symlinked directory.
	write("restart-80ef62d062406950.sh", time.Hour)
	linkDir := filepath.Join(t.TempDir(), "patchmon")
	if err := os.Symlink(dir, linkDir); err != nil {
		t.Fatal(err)
	}
	if n := removeStaleRestartHelpers(linkDir, restartHelperMaxAge, now); n != 0 {
		t.Fatalf("removed %d through a symlinked dir", n)
	}
	if n := removeStaleRestartHelpers(filepath.Join(dir, "missing"), restartHelperMaxAge, now); n != 0 {
		t.Fatalf("removed %d from a missing dir", n)
	}
}

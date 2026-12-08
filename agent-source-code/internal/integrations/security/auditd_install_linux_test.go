//go:build linux

package security

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// fakeAuditdHost is a host for installAuditd: the programs on its PATH, and
// what running each one does.
type fakeAuditdHost struct {
	root  string
	path  map[string]bool
	ran   []string
	fails map[string]int // command prefix -> times it fails before working
	// installs is what a successful package install puts on the host.
	installs bool
}

func newFakeAuditdHost(t *testing.T, tools ...string) *fakeAuditdHost {
	f := &fakeAuditdHost{root: t.TempDir(), path: map[string]bool{}, fails: map[string]int{}, installs: true}
	for _, tool := range tools {
		f.path[tool] = true
	}
	return f
}

func (f *fakeAuditdHost) lookPath(name string) (string, error) {
	if f.path[name] {
		return "/usr/bin/" + name, nil
	}
	return "", exec.ErrNotFound
}

func (f *fakeAuditdHost) addAuditd(t *testing.T) {
	t.Helper()
	if err := os.MkdirAll(filepath.Join(f.root, "etc/audit/rules.d"), 0o750); err != nil {
		t.Fatal(err)
	}
	f.path["augenrules"] = true
	f.path["auditctl"] = true
}

func (f *fakeAuditdHost) run(t *testing.T) runCommand {
	return func(_ context.Context, name string, args ...string) ([]byte, error) {
		cmd := strings.Join(append([]string{name}, args...), " ")
		f.ran = append(f.ran, cmd)
		for prefix, n := range f.fails {
			if strings.HasPrefix(cmd, prefix) && n > 0 {
				f.fails[prefix] = n - 1
				return []byte("E: Unable to locate package auditd"), errors.New("exit status 100")
			}
		}
		if f.installs && (strings.Contains(cmd, " install ") || strings.HasPrefix(cmd, "apk add") || strings.HasPrefix(cmd, "pacman -S")) {
			f.addAuditd(t)
		}
		return nil, nil
	}
}

func TestInstallAuditd(t *testing.T) {
	t.Run("already installed only makes sure it runs", func(t *testing.T) {
		f := newFakeAuditdHost(t, "apt-get", "systemctl")
		f.addAuditd(t)
		if err := installAuditd(context.Background(), f.root, f.lookPath, f.run(t)); err != nil {
			t.Fatal(err)
		}
		if strings.Join(f.ran, "|") != "systemctl enable --now auditd" {
			t.Fatalf("ran %q", f.ran)
		}
	})

	t.Run("apt installs non-interactively and waits for the lock", func(t *testing.T) {
		f := newFakeAuditdHost(t, "apt-get", "systemctl")
		if err := installAuditd(context.Background(), f.root, f.lookPath, f.run(t)); err != nil {
			t.Fatal(err)
		}
		want := "env DEBIAN_FRONTEND=noninteractive apt-get -o DPkg::Lock::Timeout=120 install -y -q auditd|systemctl enable --now auditd"
		if strings.Join(f.ran, "|") != want {
			t.Fatalf("ran %q", f.ran)
		}
	})

	t.Run("apt refreshes stale package lists and tries again", func(t *testing.T) {
		f := newFakeAuditdHost(t, "apt-get", "systemctl")
		f.fails["env DEBIAN_FRONTEND"] = 1
		if err := installAuditd(context.Background(), f.root, f.lookPath, f.run(t)); err != nil {
			t.Fatal(err)
		}
		if len(f.ran) != 3 || !strings.Contains(f.ran[1], "update -q &&") {
			t.Fatalf("ran %q", f.ran)
		}
	})

	t.Run("dnf on RHEL", func(t *testing.T) {
		f := newFakeAuditdHost(t, "dnf", "yum", "systemctl")
		if err := installAuditd(context.Background(), f.root, f.lookPath, f.run(t)); err != nil {
			t.Fatal(err)
		}
		if f.ran[0] != "dnf install -y audit" {
			t.Fatalf("ran %q", f.ran)
		}
	})

	t.Run("apk with OpenRC", func(t *testing.T) {
		f := newFakeAuditdHost(t, "apk", "rc-service", "rc-update")
		if err := installAuditd(context.Background(), f.root, f.lookPath, f.run(t)); err != nil {
			t.Fatal(err)
		}
		want := "apk add audit|rc-update add auditd default|rc-service auditd start"
		if strings.Join(f.ran, "|") != want {
			t.Fatalf("ran %q", f.ran)
		}
	})

	t.Run("no package manager", func(t *testing.T) {
		f := newFakeAuditdHost(t, "systemctl")
		err := installAuditd(context.Background(), f.root, f.lookPath, f.run(t))
		if !errors.Is(err, errNoPackageManager) || len(f.ran) != 0 {
			t.Fatalf("err %v, ran %q", err, f.ran)
		}
	})

	t.Run("install fails with the package manager's words", func(t *testing.T) {
		f := newFakeAuditdHost(t, "apt-get", "systemctl")
		f.fails["env DEBIAN_FRONTEND"] = 1
		f.fails["sh -c"] = 1
		err := installAuditd(context.Background(), f.root, f.lookPath, f.run(t))
		if err == nil || !strings.Contains(err.Error(), "Unable to locate package auditd") {
			t.Fatalf("err %v", err)
		}
		for _, c := range f.ran {
			if strings.HasPrefix(c, "systemctl") {
				t.Fatalf("started auditd after a failed install: %q", f.ran)
			}
		}
	})

	t.Run("success without auditd is an error", func(t *testing.T) {
		f := newFakeAuditdHost(t, "apt-get", "systemctl")
		f.installs = false
		err := installAuditd(context.Background(), f.root, f.lookPath, f.run(t))
		if err == nil || !strings.Contains(err.Error(), "still missing") {
			t.Fatalf("err %v", err)
		}
	})

	t.Run("start fails", func(t *testing.T) {
		f := newFakeAuditdHost(t, "apt-get", "systemctl")
		f.addAuditd(t)
		f.fails["systemctl"] = 1
		err := installAuditd(context.Background(), f.root, f.lookPath, f.run(t))
		if err == nil || !strings.Contains(err.Error(), "starting it failed") {
			t.Fatalf("err %v", err)
		}
	})

	t.Run("no service manager", func(t *testing.T) {
		f := newFakeAuditdHost(t, "apt-get")
		f.addAuditd(t)
		if err := installAuditd(context.Background(), f.root, f.lookPath, f.run(t)); err == nil {
			t.Fatal("want an error")
		}
	})
}

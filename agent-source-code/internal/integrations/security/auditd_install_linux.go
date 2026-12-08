//go:build linux

package security

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"time"
)

// auditdInstallLimit bounds installing the auditd package. apt waits up to two
// minutes for a package lock held by unattended upgrades, so this is longer.
const auditdInstallLimit = 4 * time.Minute

// auditdPackage is how one package manager installs auditd. The commands are
// fixed here: nothing in them comes from the server.
type auditdPackage struct {
	tool    string     // the package manager program, looked up on PATH
	install [][]string // tried in order until one succeeds
}

// auditdPackages lists the supported package managers, most specific first.
// apt refreshes its package lists and tries again when they are too old to
// know the package.
var auditdPackages = []auditdPackage{
	{"apt-get", [][]string{
		{"env", "DEBIAN_FRONTEND=noninteractive", "apt-get", "-o", "DPkg::Lock::Timeout=120", "install", "-y", "-q", "auditd"},
		{"sh", "-c", "DEBIAN_FRONTEND=noninteractive apt-get -o DPkg::Lock::Timeout=120 update -q && DEBIAN_FRONTEND=noninteractive apt-get -o DPkg::Lock::Timeout=120 install -y -q auditd"},
	}},
	{"dnf", [][]string{{"dnf", "install", "-y", "audit"}}},
	{"yum", [][]string{{"yum", "install", "-y", "audit"}}},
	{"zypper", [][]string{{"zypper", "--non-interactive", "install", "audit"}}},
	{"apk", [][]string{{"apk", "add", "audit"}}},
	{"pacman", [][]string{{"pacman", "-S", "--noconfirm", "--needed", "audit"}}},
}

var errNoPackageManager = errors.New("no supported package manager found (apt, dnf, yum, zypper, apk or pacman). Install auditd by hand, then try again")

// InstallAuditd installs the auditd package with the host's package manager
// when it is missing, then makes sure the service is enabled and running. It
// is a no-op install when auditd is already present.
func InstallAuditd(ctx context.Context) error {
	return installAuditd(ctx, "/", exec.LookPath, systemRun)
}

func installAuditd(ctx context.Context, root string, lookPath func(string) (string, error), run runCommand) error {
	ctx, cancel := context.WithTimeout(ctx, auditdInstallLimit)
	defer cancel()

	if !auditdPresent(root, lookPath) {
		pkg, ok := findPackageManager(lookPath)
		if !ok {
			return errNoPackageManager
		}
		var out []byte
		var err error
		for _, args := range pkg.install {
			if out, err = run(ctx, args[0], args[1:]...); err == nil {
				break
			}
		}
		if err != nil {
			if ctx.Err() != nil {
				return fmt.Errorf("installing auditd with %s did not finish within %s%s", pkg.tool, auditdInstallLimit, outputTail(out))
			}
			return fmt.Errorf("installing auditd with %s failed: %v%s", pkg.tool, err, outputTail(out))
		}
		if !auditdPresent(root, lookPath) {
			return fmt.Errorf("%s reported success, but auditd is still missing (no %s or auditctl)", pkg.tool, filepath.Dir(AuditRulesFile))
		}
	}
	return startAuditd(ctx, lookPath, run)
}

// auditdPresent reports whether auditd's rules directory and its loader exist.
func auditdPresent(root string, lookPath func(string) (string, error)) bool {
	st, err := os.Stat(filepath.Join(root, filepath.Dir(AuditRulesFile)))
	if err != nil || !st.IsDir() {
		return false
	}
	for _, name := range []string{"augenrules", "auditctl"} {
		if _, err := lookPath(name); err == nil {
			return true
		}
	}
	return false
}

func findPackageManager(lookPath func(string) (string, error)) (auditdPackage, bool) {
	for _, p := range auditdPackages {
		if _, err := lookPath(p.tool); err == nil {
			return p, true
		}
	}
	return auditdPackage{}, false
}

// startAuditd enables auditd at boot and starts it. Most packages start it on
// install; this covers the ones that do not and a service someone stopped.
func startAuditd(ctx context.Context, lookPath func(string) (string, error), run runCommand) error {
	var out []byte
	var err error
	switch {
	case has(lookPath, "systemctl"):
		out, err = run(ctx, "systemctl", "enable", "--now", "auditd")
	case has(lookPath, "rc-service"):
		if out, err = run(ctx, "rc-update", "add", "auditd", "default"); err == nil {
			out, err = run(ctx, "rc-service", "auditd", "start")
		}
	default:
		return errors.New("auditd is installed, but no service manager was found to start it (systemctl or rc-service)")
	}
	if err != nil {
		return fmt.Errorf("auditd is installed, but starting it failed: %v%s", err, outputTail(out))
	}
	return nil
}

func has(lookPath func(string) (string, error), name string) bool {
	_, err := lookPath(name)
	return err == nil
}

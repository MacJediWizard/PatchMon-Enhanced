//go:build linux

package security

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// auditInstallLimit bounds loading the rules: augenrules rebuilds and loads
// every file in rules.d.
const auditInstallLimit = 30 * time.Second

var errAuditdMissing = errors.New("auditd is not installed on this host. Use \"Install auditd and rules\", or install it by hand (Debian/Ubuntu: apt install auditd; RHEL/Fedora: dnf install audit) and try again")

// runCommand runs a program and returns its combined output.
type runCommand func(ctx context.Context, name string, args ...string) ([]byte, error)

func systemRun(ctx context.Context, name string, args ...string) ([]byte, error) {
	if _, err := exec.LookPath(name); err != nil {
		return nil, err
	}
	return exec.CommandContext(ctx, name, args...).CombinedOutput()
}

// InstallAuditRules writes PatchMon's built-in rule set (AuditRules) to
// AuditRulesFile, loads it, and checks that every PatchMon key is active.
// Nothing else is ever written: the rules are part of the agent.
func InstallAuditRules(ctx context.Context) error {
	h := newProcHost("/", nil, nil, "")
	h.auditctl = systemAuditctl
	return h.installAuditRules(ctx, systemRun)
}

func (h *procHost) installAuditRules(ctx context.Context, run runCommand) error {
	ctx, cancel := context.WithTimeout(ctx, auditInstallLimit)
	defer cancel()

	dst := h.path(AuditRulesFile)
	if st, err := os.Stat(filepath.Dir(dst)); err != nil || !st.IsDir() {
		return errAuditdMissing
	}
	// A dir= rule on a missing folder makes auditctl stop loading, which
	// would also drop every rules file after ours. Say which one instead.
	for _, d := range auditPermDirs {
		if st, err := os.Stat(h.path(d)); err != nil || !st.IsDir() {
			return fmt.Errorf("the folder %s does not exist on this host, and the PatchMon audit rules watch it for permission changes. Create it (mkdir -p %s) and try again", d, d)
		}
	}
	if err := writeIfChanged(dst, []byte(AuditRules)); err != nil {
		return fmt.Errorf("could not write %s: %w", AuditRulesFile, err)
	}

	// augenrules merges rules.d into audit.rules and loads it; without it,
	// load our file on its own.
	out, err := run(ctx, "augenrules", "--load")
	if errors.Is(err, exec.ErrNotFound) {
		out, err = run(ctx, "auditctl", "-R", AuditRulesFile)
		if errors.Is(err, exec.ErrNotFound) {
			return errAuditdMissing
		}
	}
	if err != nil {
		return fmt.Errorf("loading the rules failed: %v%s", err, outputTail(out))
	}

	loaded, known := h.auditKeysLoaded(ctx)
	if !known {
		return errors.New("the rules file is in place, but the loaded rules could not be listed (auditctl -l failed)")
	}
	var missing []string
	for _, k := range auditOurKeys {
		if !loaded[k] {
			missing = append(missing, k)
		}
	}
	if len(missing) == 0 {
		return nil
	}
	if status, err := run(ctx, "auditctl", "-s"); err == nil && auditLocked(string(status)) {
		return errors.New("the audit rules on this host are locked until it restarts (auditd is in immutable mode, enabled 2). The rules file is in place and loads at the next restart")
	}
	return fmt.Errorf("the rules were loaded but these keys are not active: %s%s", strings.Join(missing, ", "), outputTail(out))
}

// auditLocked reports whether auditctl -s shows immutable mode.
func auditLocked(status string) bool {
	for _, f := range strings.Fields(status) {
		if f == "enabled=2" {
			return true
		}
	}
	return strings.Contains(status, "enabled 2")
}

// writeIfChanged replaces path with b (mode 0640) unless it already holds b.
func writeIfChanged(path string, b []byte) error {
	if cur, err := os.ReadFile(path); err == nil && bytes.Equal(cur, b) {
		return nil
	}
	tmp := path + ".patchmon-tmp"
	if err := os.WriteFile(tmp, b, 0o640); err != nil {
		return err
	}
	if err := os.Chmod(tmp, 0o640); err != nil { // WriteFile's mode is masked by the umask
		_ = os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

// outputTail is the end of a command's output, for an error message.
func outputTail(out []byte) string {
	s := strings.TrimSpace(string(out))
	if s == "" {
		return ""
	}
	if r := []rune(s); len(r) > 300 {
		s = "..." + string(r[len(r)-300:])
	}
	return ": " + s
}

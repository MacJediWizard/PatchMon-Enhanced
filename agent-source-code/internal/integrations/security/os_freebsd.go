//go:build freebsd

package security

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"

	"github.com/shirou/gopsutil/v4/process"
	"golang.org/x/sys/unix"

	"patchmon-agent/pkg/models"
)

const reasonNoAuditd = "needs Linux auditd; FreeBSD's own audit system is not read yet"

// unsupportedChecks: the audit checks read Linux auditd records.
var unsupportedChecks = map[string]string{
	Privesc:    reasonNoAuditd,
	FileAccess: reasonNoAuditd,
	TmpExec:    reasonNoAuditd,
}

// configGlobs are the files watched for changes. FreeBSD keeps password
// hashes in master.passwd and ports software (sudo, doas) under /usr/local.
var configGlobs = []string{
	"/etc/master.passwd", "/etc/passwd", "/etc/group",
	"/usr/local/etc/sudoers", "/usr/local/etc/sudoers.d/*", "/usr/local/etc/doas.conf",
	"/etc/ssh/sshd_config", "/etc/ssh/sshd_config.d/*",
	"/etc/hosts", "/etc/resolv.conf",
	"/etc/crontab", "/etc/cron.d/*", "/usr/local/etc/cron.d/*", "/var/cron/tabs/*",
	"/etc/pam.d/sshd", "/etc/pam.d/su", "/etc/pam.d/system", "/etc/pam.d/login",
	"/etc/login.conf", "/etc/rc.conf",
}

// pkgBin is pkg(8) itself. /usr/sbin/pkg is only a bootstrap stub that offers
// to download pkg, so it is never run.
const pkgBin = "/usr/local/sbin/pkg"

// auditState is empty: FreeBSD has no auditd reader.
type auditState struct{} //nolint:unused // embedded in the shared procHost

// NewHost returns the collector for this operating system. stateDir is where
// log read positions are saved between agent restarts. SSH logins come from
// /var/log/auth.log; FreeBSD has no journald.
func NewHost(stateDir string) Host {
	return newProcHost("/", freebsdPkgDB{}, nil, stateDir)
}

// audit is never reached: unsupportedChecks lists every audit check.
func (h *procHost) audit(_ context.Context, check string, _ Env) Result {
	return unsupported(unsupportedChecks[check])
}

func (h *procHost) System() *models.SecuritySystem { return gopsutilSystem(true) }

func (h *procHost) listeners(ctx context.Context) ([]Listener, error) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	var stderr bytes.Buffer
	cmd := exec.CommandContext(ctx, "/usr/bin/sockstat", "-46", "-l", "-P", "tcp,udp")
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("sockstat: %w %s", err, cleanString(stderr.String()))
	}
	rows, err := parseSockstat(bytes.NewReader(out))
	if err != nil {
		return nil, fmt.Errorf("read sockstat output: %w", err)
	}
	exes := map[int]string{}
	ls := make([]Listener, 0, len(rows))
	for _, r := range rows {
		l := r.listener
		if r.pid > 0 {
			exe, ok := exes[r.pid]
			if !ok {
				if p, err := process.NewProcessWithContext(ctx, int32(r.pid)); err == nil {
					exe, _ = p.ExeWithContext(ctx)
				}
				exes[r.pid] = exe
			}
			l.Pkg = h.owner(ctx, exe)
		}
		ls = append(ls, l)
	}
	return finishListeners(ls), nil
}

func (h *procHost) processes(ctx context.Context) (*ProcessStats, error) {
	procs, err := process.ProcessesWithContext(ctx)
	if err != nil {
		return nil, fmt.Errorf("list processes: %w", err)
	}
	ps := &ProcessStats{HighFD: []HighFD{}}
	for _, p := range procs {
		st, err := p.StatusWithContext(ctx)
		if err != nil {
			continue // exited
		}
		ps.Total++
		if len(st) > 0 && st[0] == process.Zombie {
			ps.Zombies++
			continue
		}
		n, ok := openFiles(p.Pid)
		if !ok || n < highFDFloor {
			continue
		}
		name, _ := p.NameWithContext(ctx)
		ps.HighFD = append(ps.HighFD, HighFD{Name: cleanString(name), FDs: n})
	}
	ps.HighFD = finishHighFD(ps.HighFD)
	return ps, nil
}

// openFiles counts a process's open file descriptors from kern.proc.filedesc,
// the source procstat -f reads. (kern.proc.nfds only answers for the
// calling process.) Other users' processes need root.
func openFiles(pid int32) (int, bool) {
	b, err := unix.SysctlRaw("kern.proc.filedesc", int(pid))
	if err != nil {
		return 0, false
	}
	return countKinfoFiles(b, binary.NativeEndian)
}

// freebsdPkgDB asks pkg(8) which package owns a file and when it was
// installed.
type freebsdPkgDB struct{}

func (freebsdPkgDB) Owner(ctx context.Context, path string) string {
	if _, err := os.Stat(pkgBin); err != nil {
		return ""
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, pkgBin, "which", "-q", path).Output()
	if err != nil {
		return "" // not owned by a package
	}
	return pkgName(string(out))
}

func (freebsdPkgDB) ChangedAt(ctx context.Context, pkg string) *time.Time {
	if pkg == "" {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, pkgBin, "query", "%t", pkg).Output()
	if err != nil {
		return nil
	}
	sec, err := strconv.ParseInt(strings.TrimSpace(string(out)), 10, 64)
	if err != nil || sec <= 0 {
		return nil
	}
	t := time.Unix(sec, 0).UTC()
	return &t
}

//go:build linux

package security

import (
	"bufio"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"patchmon-agent/pkg/models"
)

// configGlobs are the files watched for changes: accounts, sudo, SSH,
// name resolution and scheduled jobs. Only hashes, modes and owners are sent.
var configGlobs = []string{
	"/etc/passwd", "/etc/shadow", "/etc/group", "/etc/gshadow",
	"/etc/sudoers", "/etc/sudoers.d/*",
	"/etc/ssh/sshd_config", "/etc/ssh/sshd_config.d/*",
	"/etc/hosts", "/etc/resolv.conf", "/etc/ld.so.preload",
	"/etc/crontab", "/etc/cron.d/*", "/var/spool/cron/crontabs/*", "/var/spool/cron/*",
	"/etc/pam.d/sshd", "/etc/pam.d/sudo", "/etc/pam.d/common-auth", "/etc/pam.d/system-auth",
}

func (h *procHost) System() *models.SecuritySystem {
	s := &models.SecuritySystem{}
	if b, err := os.ReadFile(h.path("/proc/sys/kernel/osrelease")); err == nil {
		s.Kernel = strings.TrimSpace(string(b))
	}
	if b, err := os.ReadFile(h.path("/proc/uptime")); err == nil {
		if f := strings.Fields(string(b)); len(f) > 0 {
			if v, err := strconv.ParseFloat(f[0], 64); err == nil {
				s.UptimeS = int64(v)
			}
		}
	}
	if b, err := os.ReadFile(h.path("/proc/loadavg")); err == nil {
		if f := strings.Fields(string(b)); len(f) > 0 {
			s.Load1, _ = strconv.ParseFloat(f[0], 64)
		}
	}
	if total, avail, ok := h.meminfo(); ok && total > 0 {
		s.MemUsedPct = float64(int((1-float64(avail)/float64(total))*1000)) / 10
	}
	return s
}

func (h *procHost) meminfo() (total, avail uint64, ok bool) {
	f, err := os.Open(h.path("/proc/meminfo"))
	if err != nil {
		return 0, 0, false
	}
	defer func() { _ = f.Close() }()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		k, v, found := strings.Cut(sc.Text(), ":")
		if !found {
			continue
		}
		fields := strings.Fields(v)
		if len(fields) == 0 {
			continue
		}
		n, err := strconv.ParseUint(fields[0], 10, 64)
		if err != nil {
			continue
		}
		switch k {
		case "MemTotal":
			total = n
		case "MemAvailable":
			avail = n
		}
	}
	return total, avail, total > 0 && avail > 0
}

// pids lists the numeric entries of /proc.
func (h *procHost) pids() ([]string, error) {
	ents, err := os.ReadDir(h.path("/proc"))
	if err != nil {
		return nil, err
	}
	var out []string
	for _, e := range ents {
		if _, err := strconv.Atoi(e.Name()); err == nil && e.IsDir() {
			out = append(out, e.Name())
		}
	}
	return out, nil
}

func (h *procHost) listeners(ctx context.Context) ([]Listener, error) {
	var socks []socket
	found := false
	for _, f := range []struct{ file, proto string }{
		{"tcp", "tcp"}, {"tcp6", "tcp"}, {"udp", "udp"}, {"udp6", "udp"},
	} {
		fh, err := os.Open(h.path("/proc/net/" + f.file))
		if err != nil {
			continue // IPv6 may be disabled
		}
		s, err := parseNetFile(fh, f.proto)
		_ = fh.Close()
		if err != nil {
			return nil, fmt.Errorf("read /proc/net/%s: %w", f.file, err)
		}
		found = true
		socks = append(socks, s...)
	}
	if !found {
		return nil, fmt.Errorf("/proc/net is not readable")
	}

	// Map socket inodes to the process that holds them.
	want := make(map[string]bool, len(socks))
	for _, s := range socks {
		want[s.inode] = true
	}
	owner := map[string]string{} // inode -> pid
	pids, err := h.pids()
	if err != nil {
		return nil, err
	}
	for _, pid := range pids {
		if len(owner) == len(want) {
			break
		}
		fds, err := os.ReadDir(h.path("/proc/" + pid + "/fd"))
		if err != nil {
			continue // process exited or not ours
		}
		for _, fd := range fds {
			link, err := os.Readlink(h.path("/proc/" + pid + "/fd/" + fd.Name()))
			if err != nil {
				continue
			}
			if inode, ok := socketInode(link); ok && want[inode] {
				if _, seen := owner[inode]; !seen {
					owner[inode] = pid
				}
			}
		}
	}

	out := make([]Listener, 0, len(socks))
	for _, s := range socks {
		l := Listener{Proto: s.proto, Addr: s.addr, Port: s.port}
		if pid, ok := owner[s.inode]; ok {
			l.Proc = h.comm(pid)
			if exe, err := os.Readlink(h.path("/proc/" + pid + "/exe")); err == nil {
				l.Pkg = h.owner(ctx, strings.TrimSuffix(exe, " (deleted)"))
			}
		}
		out = append(out, l)
	}
	return finishListeners(out), nil
}

func (h *procHost) comm(pid string) string {
	b, err := os.ReadFile(h.path("/proc/" + pid + "/comm"))
	if err != nil {
		return ""
	}
	return cleanString(strings.TrimSpace(string(b)))
}

func (h *procHost) processes(context.Context) (*ProcessStats, error) {
	pids, err := h.pids()
	if err != nil {
		return nil, err
	}
	ps := &ProcessStats{HighFD: []HighFD{}}
	for _, pid := range pids {
		stat, err := os.ReadFile(h.path("/proc/" + pid + "/stat"))
		if err != nil {
			continue // exited
		}
		ps.Total++
		if procState(string(stat)) == "Z" {
			ps.Zombies++
			continue
		}
		fds, err := os.ReadDir(h.path("/proc/" + pid + "/fd"))
		if err != nil || len(fds) < highFDFloor {
			continue
		}
		ps.HighFD = append(ps.HighFD, HighFD{Name: h.comm(pid), FDs: len(fds)})
	}
	ps.HighFD = finishHighFD(ps.HighFD)
	return ps, nil
}

// systemPkgDB asks dpkg or rpm, whichever is installed.
type systemPkgDB struct {
	root string // "/" in production
}

func (d systemPkgDB) run(ctx context.Context, name string, args ...string) (string, bool) {
	if _, err := exec.LookPath(name); err != nil {
		return "", false
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, name, args...).Output()
	return string(out), err == nil
}

func (d systemPkgDB) Owner(ctx context.Context, path string) string {
	if out, ok := d.run(ctx, "dpkg-query", "-S", path); ok {
		return parseDpkgOwner(out)
	}
	if out, ok := d.run(ctx, "rpm", "-qf", "--qf", "%{NAME}\n", path); ok {
		return parseRpmOwner(out)
	}
	return ""
}

func (d systemPkgDB) ChangedAt(ctx context.Context, pkg string) *time.Time {
	// dpkg rewrites <pkg>.list (or <pkg>:<arch>.list) on every install/upgrade.
	if matches, _ := filepath.Glob(filepath.Join(d.root, "/var/lib/dpkg/info", pkg+".list")); len(matches) > 0 {
		return modTime(matches[0])
	}
	if matches, _ := filepath.Glob(filepath.Join(d.root, "/var/lib/dpkg/info", pkg+":*.list")); len(matches) > 0 {
		return modTime(matches[0])
	}
	if out, ok := d.run(ctx, "rpm", "-q", "--qf", "%{INSTALLTIME}\n", pkg); ok {
		line, _, _ := strings.Cut(strings.TrimSpace(out), "\n")
		if sec, err := strconv.ParseInt(line, 10, 64); err == nil && sec > 0 {
			t := time.Unix(sec, 0).UTC()
			return &t
		}
	}
	return nil
}

func modTime(p string) *time.Time {
	fi, err := os.Stat(p)
	if err != nil {
		return nil
	}
	t := fi.ModTime().UTC().Truncate(time.Second)
	return &t
}

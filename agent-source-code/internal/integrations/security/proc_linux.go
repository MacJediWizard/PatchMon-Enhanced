//go:build linux

package security

import (
	"bufio"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"patchmon-agent/pkg/models"
)

// Limits that keep a report inside the server's bounds.
const (
	maxListeners = 2000
	maxConfigs   = 1000
	maxConfigLen = 16 << 20 // skip hashing files larger than 16 MiB
	maxHighFD    = 50
	// highFDFloor is the smallest open-file count reported. The server applies
	// its own threshold (default 100) for scoring.
	highFDFloor = 100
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

// pkgDB answers which package owns a file and when a package last changed.
type pkgDB interface {
	Owner(ctx context.Context, path string) string
	ChangedAt(ctx context.Context, pkg string) *time.Time
}

// procHost collects from a Linux-style /proc and /etc under root. root is
// "/" in production and a fixture directory in tests.
type procHost struct {
	root     string
	pkgs     pkgDB
	journal  journal
	stateDir string // where read positions are saved; "" keeps them in memory
	now      func() time.Time

	mu      sync.Mutex
	owners  map[string]string // exe or config path -> package ("" = none)
	configs map[string]Config // path -> last result, reused while the file is unchanged

	authMu  sync.Mutex
	authPos *authPos // nil until loaded from stateDir

	auditctl   func(context.Context) (string, error) // lists loaded audit rules; nil = unknown
	auditMu    sync.Mutex
	auditPos   *auditPos   // nil until loaded from stateDir
	auditBatch *auditBatch // this report's shared read of the audit log
}

func newProcHost(root string, pkgs pkgDB, j journal, stateDir string) *procHost {
	return &procHost{root: root, pkgs: pkgs, journal: j, stateDir: stateDir, now: time.Now,
		owners: map[string]string{}, configs: map[string]Config{}}
}

func (h *procHost) path(p string) string { return filepath.Join(h.root, p) }

// Collect implements Host.
func (h *procHost) Collect(ctx context.Context, check string, env Env) Result {
	switch check {
	case Auth:
		return h.auth(ctx, env)
	case Privesc, FileAccess, TmpExec:
		return h.audit(ctx, check, env)
	case Listeners:
		ls, err := h.listeners(ctx)
		if err != nil {
			return Result{Status: StatusError, Reason: err.Error()}
		}
		return Result{Status: StatusOK, Data: ls, Hashed: true}
	case Configs:
		cs, err := h.configsCheck(ctx)
		if err != nil {
			return Result{Status: StatusError, Reason: err.Error()}
		}
		return Result{Status: StatusOK, Data: cs, Hashed: true}
	case Processes:
		ps, err := h.processes()
		if err != nil {
			return Result{Status: StatusError, Reason: err.Error()}
		}
		return Result{Status: StatusOK, Data: ps}
	default:
		return unsupported("not available in this agent version")
	}
}

// System implements Host.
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

	seen := map[string]bool{}
	out := make([]Listener, 0, len(socks))
	for _, s := range socks {
		l := Listener{Proto: s.proto, Addr: s.addr, Port: s.port}
		if pid, ok := owner[s.inode]; ok {
			l.Proc = h.comm(pid)
			if exe, err := os.Readlink(h.path("/proc/" + pid + "/exe")); err == nil {
				l.Pkg = h.owner(ctx, strings.TrimSuffix(exe, " (deleted)"))
			}
		}
		k := l.Proto + "|" + l.Addr + "|" + strconv.Itoa(l.Port) + "|" + l.Proc
		if seen[k] {
			continue
		}
		seen[k] = true
		out = append(out, l)
	}
	slices.SortFunc(out, func(a, b Listener) int {
		return cmp.Or(cmp.Compare(a.Proto, b.Proto), cmp.Compare(a.Port, b.Port),
			cmp.Compare(a.Addr, b.Addr), cmp.Compare(a.Proc, b.Proc), cmp.Compare(a.Pkg, b.Pkg))
	})
	if len(out) > maxListeners {
		out = out[:maxListeners]
	}
	return out, nil
}

func (h *procHost) comm(pid string) string {
	b, err := os.ReadFile(h.path("/proc/" + pid + "/comm"))
	if err != nil {
		return ""
	}
	return cleanString(strings.TrimSpace(string(b)))
}

// owner returns the package owning path, cached for the agent's lifetime.
func (h *procHost) owner(ctx context.Context, path string) string {
	if h.pkgs == nil || path == "" {
		return ""
	}
	h.mu.Lock()
	pkg, ok := h.owners[path]
	h.mu.Unlock()
	if ok {
		return pkg
	}
	pkg = cleanString(h.pkgs.Owner(ctx, path))
	h.mu.Lock()
	h.owners[path] = pkg
	h.mu.Unlock()
	return pkg
}

func (h *procHost) configsCheck(ctx context.Context) ([]Config, error) {
	var paths []string
	for _, g := range configGlobs {
		matches, err := filepath.Glob(h.path(g))
		if err != nil {
			continue
		}
		for _, m := range matches {
			rel, err := filepath.Rel(h.root, m)
			if err != nil {
				continue
			}
			paths = append(paths, "/"+filepath.ToSlash(rel))
		}
	}
	slices.Sort(paths)
	paths = slices.Compact(paths)

	out := make([]Config, 0, len(paths))
	current := make(map[string]Config, len(paths))
	for _, p := range paths {
		if len(out) == maxConfigs {
			break
		}
		fi, err := os.Lstat(h.path(p))
		if err != nil || !fi.Mode().IsRegular() || fi.Size() > maxConfigLen {
			continue
		}
		sum, err := fileSHA256(h.path(p))
		if err != nil {
			continue
		}
		c := Config{Path: p, SHA256: sum, Mode: fmt.Sprintf("%04o", unixMode(fi.Mode())), Owner: fileOwner(fi)}
		h.mu.Lock()
		prev, had := h.configs[p]
		h.mu.Unlock()
		if had && prev.SHA256 == sum {
			c.Pkg, c.PkgChangedAt = prev.Pkg, prev.PkgChangedAt
		} else {
			// Content changed (or first look): ask the package manager whether a
			// package update explains it.
			c.Pkg = h.owner(ctx, p)
			if c.Pkg != "" && h.pkgs != nil {
				c.PkgChangedAt = h.pkgs.ChangedAt(ctx, c.Pkg)
			}
		}
		current[p] = c
		out = append(out, c)
	}
	h.mu.Lock()
	h.configs = current
	h.mu.Unlock()
	return out, nil
}

func (h *procHost) processes() (*ProcessStats, error) {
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
	slices.SortFunc(ps.HighFD, func(a, b HighFD) int {
		return cmp.Or(cmp.Compare(b.FDs, a.FDs), cmp.Compare(a.Name, b.Name))
	})
	if len(ps.HighFD) > maxHighFD {
		ps.HighFD = ps.HighFD[:maxHighFD]
	}
	return ps, nil
}

func fileSHA256(p string) (string, error) {
	f, err := os.Open(p)
	if err != nil {
		return "", err
	}
	defer func() { _ = f.Close() }()
	h := sha256.New()
	if _, err := io.Copy(h, io.LimitReader(f, maxConfigLen)); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// unixMode converts a Go FileMode to the classic octal permission bits.
func unixMode(m os.FileMode) uint32 {
	v := uint32(m.Perm())
	if m&os.ModeSetuid != 0 {
		v |= 0o4000
	}
	if m&os.ModeSetgid != 0 {
		v |= 0o2000
	}
	if m&os.ModeSticky != 0 {
		v |= 0o1000
	}
	return v
}

// cleanString drops NUL bytes and caps length to the server's 4096 limit.
func cleanString(s string) string {
	s = strings.ReplaceAll(s, "\x00", "")
	if len(s) > 4096 {
		s = s[:4096]
	}
	return s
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

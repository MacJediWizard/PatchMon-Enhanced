//go:build linux

package security

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"maps"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"patchmon-agent/pkg/models"
)

// configGlobs are the files watched for changes: accounts, sudo, SSH,
// PAM, mounts, name resolution, login environment, scheduled jobs and the
// main configs of common services. Only hashes, modes, owners and times are
// sent (plus a redacted diff for files on diffAllowGlobs).
var configGlobs = []string{
	"/etc/passwd", "/etc/shadow", "/etc/group", "/etc/gshadow",
	"/etc/sudoers", "/etc/sudoers.d/*",
	"/etc/ssh/sshd_config", "/etc/ssh/sshd_config.d/*",
	"/etc/ssh/ssh_config", "/etc/ssh/ssh_config.d/*",
	"/etc/hosts", "/etc/resolv.conf", "/etc/ld.so.preload", "/etc/fstab",
	"/etc/environment", "/etc/profile", "/etc/security/limits.conf",
	"/etc/crontab", "/etc/cron.d/*", "/var/spool/cron/crontabs/*", "/var/spool/cron/*",
	"/etc/pam.d/*",
	"/etc/nginx/nginx.conf", "/etc/nginx/conf.d/*", "/etc/nginx/sites-enabled/*",
	"/etc/apache2/apache2.conf", "/etc/httpd/conf/httpd.conf",
	"/etc/mysql/my.cnf", "/etc/mysql/conf.d/*", "/etc/my.cnf", "/etc/my.cnf.d/*",
	"/etc/postgresql/*/*/postgresql.conf", "/etc/postgresql/*/*/pg_hba.conf",
	"/var/lib/pgsql/data/postgresql.conf", "/var/lib/pgsql/data/pg_hba.conf",
	"/etc/redis/redis.conf", "/etc/redis.conf",
	"/etc/docker/daemon.json",
}

func (h *procHost) System() *models.SecuritySystem {
	s := &models.SecuritySystem{}
	if b, err := os.ReadFile(h.path("/proc/sys/kernel/osrelease")); err == nil {
		s.Kernel = strings.TrimSpace(string(b))
	}
	if v, ok := h.uptime(); ok {
		s.UptimeS = int64(v)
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
	// inode -> pid. systemd (pid 1) holds every socket-activated listener
	// too; the daemon it hands the socket to is preferred when one runs, so
	// ssh.socket on port 22 is credited to sshd and its package.
	owner := map[string]string{}
	settled := 0 // inodes owned by a process other than pid 1
	pids, err := h.pids()
	if err != nil {
		return nil, err
	}
	for _, pid := range pids {
		if settled == len(want) {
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
				if cur, seen := owner[inode]; !seen || cur == "1" {
					owner[inode] = pid
					if pid != "1" {
						settled++
					}
				}
			}
		}
	}

	out := make([]Listener, 0, len(socks))
	libs := map[string][]string{} // pid -> library packages, read once per scan
	for _, s := range socks {
		l := Listener{Proto: s.proto, Addr: s.addr, Port: s.port}
		if pid, ok := owner[s.inode]; ok {
			l.Proc = h.comm(pid)
			if exe, err := os.Readlink(h.path("/proc/" + pid + "/exe")); err == nil {
				l.Pkg = h.owner(ctx, strings.TrimSuffix(exe, " (deleted)"))
			}
			ls, seen := libs[pid]
			if !seen {
				ls = h.libPkgs(ctx, pid, l.Pkg)
				libs[pid] = ls
			}
			l.LibPkgs = ls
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

// clockTicks is USER_HZ, the unit of the stat starttime field. It is 100 on
// every architecture the agent ships for.
const clockTicks = 100

// uptime returns seconds since boot from /proc/uptime.
func (h *procHost) uptime() (float64, bool) {
	b, err := os.ReadFile(h.path("/proc/uptime"))
	if err != nil {
		return 0, false
	}
	f := strings.Fields(string(b))
	if len(f) == 0 {
		return 0, false
	}
	v, err := strconv.ParseFloat(f[0], 64)
	return v, err == nil
}

// statOf reads and parses /proc/<pid>/stat.
func (h *procHost) statOf(pid string) (procStat, bool) {
	b, err := os.ReadFile(h.path("/proc/" + pid + "/stat"))
	if err != nil {
		return procStat{}, false // exited
	}
	return parseProcStat(string(b))
}

// exeOf returns a process's executable path and whether it was deleted.
// It is "" when the link cannot be read (another user's process when the
// agent is not root).
func (h *procHost) exeOf(pid string) (string, bool) {
	exe, err := os.Readlink(h.path("/proc/" + pid + "/exe"))
	if err != nil {
		return "", false
	}
	exe, deleted := strings.CutSuffix(exe, " (deleted)")
	return exe, deleted
}

// userOf returns the account name of a process's real UID, or "".
func (h *procHost) userOf(pid string) string {
	b, err := os.ReadFile(h.path("/proc/" + pid + "/status"))
	if err != nil {
		return ""
	}
	id, err := strconv.ParseUint(parseStatusUID(string(b)), 10, 32)
	if err != nil {
		return ""
	}
	return uidName(uint32(id))
}

// ageS is how long ago a process started, from its stat starttime.
func ageS(st procStat, uptime float64) int64 {
	return max(int64(uptime-float64(st.start)/clockTicks), 0)
}

func (h *procHost) processes(_ context.Context, env Env) (*ProcessStats, error) {
	pids, err := h.pids()
	if err != nil {
		return nil, err
	}
	uptime, haveUptime := h.uptime()
	page := uint64(os.Getpagesize())
	ps := &ProcessStats{HighFD: []HighFD{}}
	diskWait := map[string]bool{}
	var cands []procCand
	for _, pid := range pids {
		st, ok := h.statOf(pid)
		if !ok {
			continue
		}
		ps.Total++
		ps.Threads += st.threads
		n, _ := strconv.ParseInt(pid, 10, 32)
		kernel := st.kernelThread(int32(n))
		c := procCand{pid: int32(n), ppid: st.ppid, threads: st.threads, state: st.state}
		if st.full {
			c.rss = uint64(max(st.rss, 0)) * page
			if st.start < math.MaxInt64 {
				c.start = int64(st.start) + 1 // 0 means unknown
			}
			if haveUptime {
				c.ageS = ageS(st, uptime)
			}
		}
		switch st.state {
		case "Z":
			ps.Zombies++
			if !kernel {
				c.flagged = true
				cands = append(cands, c)
			}
			continue
		case "D":
			diskWait[pid+":"+strconv.FormatUint(st.start, 10)] = true
		}
		if st.threads > highThreadFloor && !kernel {
			ht := HighThread{Comm: h.comm(pid), Threads: st.threads}
			if exe, _ := h.exeOf(pid); exe != "" {
				ht.Exe = cleanString(aliasHome(exe, env.Salt))
			}
			ps.HighThreads = append(ps.HighThreads, ht)
		}
		if st.full && !kernel {
			if haveUptime && time.Duration(ageS(st, uptime))*time.Second >= longRunningAge {
				ps.LongRunning++
			}
			if c.rss >= highMemFloor {
				exe, _ := h.exeOf(pid)
				hm := HighMem{Comm: h.comm(pid), RSSMB: rssMB(c.rss), Threads: st.threads}
				if exe != "" {
					hm.Exe = cleanString(aliasHome(exe, env.Salt))
				}
				if name := h.userOf(pid); name != "" && len(env.Salt) > 0 {
					hm.User = HashUser(env.Salt, name)
				}
				ps.HighMem = append(ps.HighMem, hm)
			}
		}
		fds, err := os.ReadDir(h.path("/proc/" + pid + "/fd"))
		if !kernel {
			if err == nil {
				c.fds = len(fds)
			}
			c.flagged = st.state == "D" || c.fds >= highFDFloor || c.rss >= highMemFloor || st.threads > highThreadFloor
			cands = append(cands, c)
		}
		if err != nil || len(fds) < highFDFloor {
			continue
		}
		hf := HighFD{Name: h.comm(pid), FDs: len(fds), Threads: st.threads}
		if exe, err := os.Readlink(h.path("/proc/" + pid + "/exe")); err == nil && exe != "" {
			hf.Exe = cleanString(aliasHome(exe, env.Salt))
		}
		ps.HighFD = append(ps.HighFD, hf)
	}
	ps.HighFD = finishHighFD(ps.HighFD)
	ps.HighMem = finishHighMem(ps.HighMem)
	ps.HighThreads = finishHighThreads(ps.HighThreads)
	ps.Stuck = h.countStuck(diskWait)
	ps.List, ps.ListTruncated = h.procList(cands, env)
	return ps, nil
}

// procList picks the process list and reads the name, executable and user of
// the chosen processes only. The executable keeps the kernel's " (deleted)"
// suffix, like the high_fd list. A process that exited since its stat was
// read is sent with what is left.
func (h *procHost) procList(cands []procCand, env Env) ([]ProcEntry, bool) {
	chosen, truncated := selectProcList(cands, maxProcList)
	out := make([]ProcEntry, 0, len(chosen))
	for _, c := range chosen {
		pid := strconv.Itoa(int(c.pid))
		e := c.entry()
		e.Comm = listComm(h.comm(pid))
		if exe, err := os.Readlink(h.path("/proc/" + pid + "/exe")); err == nil && exe != "" {
			e.Exe = listExe(exe, env.Salt)
		}
		e.User = listUser(env.Salt, h.userOf(pid))
		out = append(out, e)
	}
	return out, truncated
}

// processTree reads every user-space process's parent, name and executable
// from /proc and applies the pattern table. cmdline and environ are never
// opened.
func (h *procHost) processTree(_ context.Context, env Env) (*ProcessTreeStats, error) {
	pids, err := h.pids()
	if err != nil {
		return nil, err
	}
	uptime, haveUptime := h.uptime()
	nodes := make(map[int32]procNode, len(pids))
	for _, pid := range pids {
		st, ok := h.statOf(pid)
		if !ok || st.state == "Z" {
			continue
		}
		n, err := strconv.ParseInt(pid, 10, 32)
		if err != nil || st.kernelThread(int32(n)) {
			continue
		}
		node := procNode{PID: int32(n), PPID: st.ppid, Comm: h.comm(pid)}
		node.Exe, node.Deleted = h.exeOf(pid)
		if st.full {
			if st.start < math.MaxInt64 {
				node.Start = int64(st.start) + 1 // 0 means unknown
			}
			if haveUptime {
				node.AgeS = ageS(st, uptime)
			}
		}
		nodes[node.PID] = node
	}
	user := func(n procNode) string { return h.userOf(strconv.Itoa(int(n.PID))) }
	hash := func(n procNode) string {
		// The /proc link opens the running file even after it was deleted.
		return fileSHA256Max(h.path("/proc/"+strconv.Itoa(int(n.PID))+"/exe"), maxExeHash)
	}
	return classify(nodes, env, user, hash, false), nil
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
	cmd := exec.CommandContext(ctx, name, args...)
	// A killed command's children can hold its output open: stop waiting
	// for them soon after.
	cmd.WaitDelay = time.Second
	out, err := cmd.Output()
	return string(out), err == nil
}

func (d systemPkgDB) Owner(ctx context.Context, path string) string {
	if out, ok := d.run(ctx, "dpkg-query", "-S", path); ok {
		return parseDpkgOwner(out)
	}
	if _, err := exec.LookPath("dpkg-query"); err == nil {
		// dpkg lists no owner for a file a package script made with ucf
		// (sshd_config); ucf's registry names the package.
		if pkg := d.ucfOwner(path); pkg != "" {
			return pkg
		}
	}
	if out, ok := d.run(ctx, "rpm", "-qf", "--qf", "%{NAME}\n", path); ok {
		return parseRpmOwner(out)
	}
	return ""
}

// Owners implements batchOwner: one dpkg-query or rpm run for many paths.
// Both exit non-zero when some path has no owner, which is not an error.
func (d systemPkgDB) Owners(ctx context.Context, paths []string) (map[string]string, error) {
	if _, err := exec.LookPath("dpkg-query"); err == nil {
		out, err := exec.CommandContext(ctx, "dpkg-query", append([]string{"-S"}, paths...)...).Output()
		if err := ownerRunErr(ctx, err, false); err != nil {
			return nil, err
		}
		return parseDpkgOwners(string(out), paths), nil
	}
	if _, err := exec.LookPath("rpm"); err == nil {
		out, err := exec.CommandContext(ctx, "rpm", append([]string{"-qf", "--qf", "%{NAME}\n"}, paths...)...).Output()
		if err := ownerRunErr(ctx, err, true); err != nil {
			return nil, err
		}
		if m, ok := parseRpmOwners(string(out), paths); ok {
			return m, nil
		}
		// A file with two owners, or one that is gone, breaks the one line
		// per path order: ask one at a time.
		m := make(map[string]string, len(paths))
		for _, p := range paths {
			pkg := d.Owner(ctx, p)
			if ctx.Err() != nil {
				return m, nil
			}
			m[p] = pkg
		}
		return m, nil
	}
	m := make(map[string]string, len(paths))
	for _, p := range paths {
		m[p] = "" // no package manager: nothing is owned
	}
	return m, nil
}

// ownerRunErr is the error of an owner lookup run: none for a clean exit or
// a "some paths are not owned" exit, the context error after a timeout.
// dpkg-query exits 1 for that; rpm exits with the number of such paths
// (anyExit).
func ownerRunErr(ctx context.Context, err error, anyExit bool) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	var ee *exec.ExitError
	if err == nil || (errors.As(err, &ee) && (ee.ExitCode() == 1 || (anyExit && ee.ExitCode() > 1))) {
		return nil
	}
	return err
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

// Limits on the shared objects read from one process's maps.
const (
	maxMapPaths = 256 // distinct .so paths looked up per process
	maxLibPkgs  = 32  // packages sent per listener
)

// libPkgs returns the sorted packages owning shared objects that a process
// maps, through the cached owner lookup, leaving out own (the package of the
// executable itself). It is nil when the maps file cannot be read (another
// user's process when the agent is not root).
func (h *procHost) libPkgs(ctx context.Context, pid, own string) []string {
	if h.pkgs == nil {
		return nil
	}
	b, err := os.ReadFile(h.path("/proc/" + pid + "/maps"))
	if err != nil {
		return nil
	}
	pkgs := map[string]bool{}
	for _, p := range parseMapsLibs(string(b), maxMapPaths) {
		if pkg := h.owner(ctx, p); pkg != "" && pkg != own {
			pkgs[pkg] = true
		}
	}
	out := slices.Sorted(maps.Keys(pkgs))
	if len(out) > maxLibPkgs {
		// Keep the core libraries nearly every program uses, then the rest
		// by name, so a cut never drops openssl or zlib for its spelling.
		slices.SortStableFunc(out, func(a, b string) int {
			switch ca, cb := coreLibPkg(a), coreLibPkg(b); {
			case ca && !cb:
				return -1
			case cb && !ca:
				return 1
			}
			return 0
		})
		out = out[:maxLibPkgs]
		slices.Sort(out)
	}
	return out
}

// coreLibPkg reports whether pkg is a library nearly every program uses.
// It matches the server's IsCoreLibrary list (dpkg and rpm names).
func coreLibPkg(pkg string) bool {
	switch pkg {
	case "openssl", "openssl-libs", "glibc", "libc6", "libnss3", "nss", "systemd-libs", "libsystemd0":
		return true
	}
	for _, p := range []string{"libssl", "zlib", "libcurl", "libgnutls", "gnutls"} {
		if strings.HasPrefix(pkg, p) {
			return true
		}
	}
	return false
}

// parseMapsLibs returns the distinct shared-object paths in a
// /proc/PID/maps file, in first-seen order, at most limit of them.
func parseMapsLibs(s string, limit int) []string {
	seen := map[string]bool{}
	var out []string
	for line := range strings.Lines(s) {
		i := strings.IndexByte(line, '/')
		if i < 0 {
			continue // anonymous, [heap], [stack], [vdso]
		}
		p := strings.TrimSuffix(strings.TrimRight(line[i:], "\n"), " (deleted)")
		base := filepath.Base(p)
		if !strings.HasSuffix(base, ".so") && !strings.Contains(base, ".so.") {
			continue
		}
		if seen[p] {
			continue
		}
		if len(out) >= limit {
			break
		}
		seen[p] = true
		out = append(out, p)
	}
	return out
}

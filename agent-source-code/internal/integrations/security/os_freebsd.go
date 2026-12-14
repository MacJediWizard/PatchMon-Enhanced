//go:build freebsd

package security

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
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

// unsupportedChecks: every other check runs on FreeBSD. The audit checks
// read the BSM trail (audit_freebsd.go).
var unsupportedChecks = map[string]string{
	SystemdUnits: "FreeBSD does not use systemd",
	MACDenials:   "SELinux and AppArmor are Linux only",
}

// setuidSystemRoots are checked every report, before setuidWritableRoots so
// junk in a world-writable folder cannot use up the report first.
var setuidSystemRoots = []setuidRoot{
	{"/bin", 1}, {"/sbin", 1}, {"/usr/bin", 1}, {"/usr/sbin", 1},
	{"/usr/local/bin", 1}, {"/usr/local/sbin", 1},
	{"/usr/libexec", 3}, {"/usr/local/libexec", 3}, {"/usr/local/lib", 3},
}

var setuidWritableRoots = []setuidRoot{{"/tmp", 4}, {"/var/tmp", 4}}

// configGlobs are the files watched for changes. FreeBSD keeps password
// hashes in master.passwd and ports software (sudo, doas) under /usr/local.
var configGlobs = []string{
	"/etc/master.passwd", "/etc/passwd", "/etc/group",
	"/usr/local/etc/sudoers", "/usr/local/etc/sudoers.d/*", "/usr/local/etc/doas.conf",
	"/etc/ssh/sshd_config", "/etc/ssh/sshd_config.d/*",
	"/etc/ssh/ssh_config", "/etc/ssh/ssh_config.d/*",
	"/etc/hosts", "/etc/resolv.conf", "/etc/fstab", "/etc/profile",
	"/etc/crontab", "/etc/cron.d/*", "/usr/local/etc/cron.d/*", "/var/cron/tabs/*",
	"/etc/pam.d/*",
	"/etc/login.conf", "/etc/rc.conf",
	"/usr/local/etc/nginx/nginx.conf", "/usr/local/etc/nginx/conf.d/*", "/usr/local/etc/nginx/sites-enabled/*",
	"/usr/local/etc/apache24/httpd.conf",
	"/usr/local/etc/mysql/my.cnf", "/usr/local/etc/mysql/conf.d/*",
	"/var/db/postgres/data*/postgresql.conf", "/var/db/postgres/data*/pg_hba.conf",
	"/usr/local/etc/redis.conf",
}

// pkgBin is pkg(8) itself. /usr/sbin/pkg is only a bootstrap stub that offers
// to download pkg, so it is never run.
const pkgBin = "/usr/local/sbin/pkg"

// NewHost returns the collector for this operating system. stateDir is where
// log read positions are saved between agent restarts. SSH logins come from
// /var/log/auth.log; FreeBSD has no journald.
func NewHost(stateDir string) Host {
	return newProcHost("/", freebsdPkgDB{}, nil, stateDir)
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

// FreeBSD process flags (sys/proc.h). The run states are in freebsd_parse.go.
const (
	pSystem   = 0x200 // P_SYSTEM: system process
	pKproc    = 0x4   // P_KPROC: kernel process
	tdfSintr  = 0x8   // TDF_SINTR: the sleep can be interrupted
	exeMaxLen = 4096
)

// kproc is one process from kern.proc.proc.
type kproc struct {
	pid, ppid int32
	uid       uint32
	comm      string
	stat      int64
	flag      int64
	tdflags   int64
	startMS   int64 // wall-clock start, milliseconds since the epoch
	rss       uint64
	threads   int
}

func (k kproc) kernel() bool   { return k.flag&(pSystem|pKproc) != 0 }
func (k kproc) zombie() bool   { return k.stat == sZomb }
func (k kproc) diskWait() bool { return k.stat == sSleep && k.tdflags&tdfSintr == 0 }
func (k kproc) key() string    { return strconv.Itoa(int(k.pid)) + ":" + strconv.FormatInt(k.startMS, 10) }
func (k kproc) state() string  { return freebsdProcState(k.stat, k.diskWait()) }
func (k kproc) ageS(now time.Time) int64 {
	if k.startMS <= 0 {
		return 0
	}
	return max((now.UnixMilli()-k.startMS)/1000, 0)
}

// listProcs reads every process in one kern.proc.proc call. gopsutil's
// per-process name lookup is avoided: it reads the command line for long
// names, which the agent never sends or reads.
func listProcs() ([]kproc, error) {
	b, err := unix.SysctlRaw("kern.proc.proc", 0)
	if err != nil {
		return nil, fmt.Errorf("list processes: %w", err)
	}
	return parseKinfoProcs(b, os.Getpagesize())
}

// parseKinfoProcs decodes a kern.proc.proc buffer of kinfo_proc records.
func parseKinfoProcs(b []byte, page int) ([]kproc, error) {
	size := binary.Size(process.KinfoProc{})
	if len(b) == 0 {
		return nil, nil
	}
	if len(b) < 4 || int(int32(binary.LittleEndian.Uint32(b))) != size {
		return nil, fmt.Errorf("list processes: unexpected kinfo_proc size")
	}
	if len(b)%size != 0 {
		return nil, fmt.Errorf("list processes: truncated kinfo_proc list (%d bytes)", len(b))
	}
	out := make([]kproc, 0, len(b)/size)
	for off := 0; off+size <= len(b); off += size {
		var k process.KinfoProc
		if err := binary.Read(bytes.NewReader(b[off:off+size]), binary.LittleEndian, &k); err != nil {
			return nil, fmt.Errorf("list processes: %w", err)
		}
		comm := make([]byte, 0, len(k.Comm))
		for _, c := range k.Comm {
			if c == 0 {
				break
			}
			comm = append(comm, byte(c))
		}
		out = append(out, kproc{
			pid: k.Pid, ppid: k.Ppid, uid: k.Ruid, comm: cleanString(string(comm)),
			stat: int64(k.Stat), flag: int64(k.Flag), tdflags: int64(k.Tdflags),
			startMS: int64(k.Start.Sec)*1000 + int64(k.Start.Usec)/1000,
			rss:     uint64(max(int64(k.Rssize), 0)) * uint64(page),
			threads: int(max(k.Numthreads, 0)),
		})
	}
	return out, nil
}

// exePath returns a process's executable from kern.proc.pathname, or "".
func exePath(pid int32) string {
	b, err := unix.SysctlRaw("kern.proc.pathname", int(pid))
	if err != nil || len(b) > exeMaxLen {
		return ""
	}
	return string(bytes.TrimRight(b, "\x00"))
}

func (h *procHost) processes(_ context.Context, env Env) (*ProcessStats, error) {
	procs, err := listProcs()
	if err != nil {
		return nil, err
	}
	now := h.now()
	ps := &ProcessStats{HighFD: []HighFD{}}
	diskWait := map[string]bool{}
	var cands []procCand
	for _, k := range procs {
		ps.Total++
		ps.Threads += k.threads
		listed := !k.kernel() && k.pid > 0
		c := procCand{pid: k.pid, ppid: k.ppid, start: k.startMS, ageS: k.ageS(now), rss: k.rss, threads: k.threads, state: k.state()}
		if k.zombie() {
			ps.Zombies++
			if listed {
				c.flagged = true
				cands = append(cands, c)
			}
			continue
		}
		if !k.kernel() {
			// Kernel threads idle in uninterruptible sleep ("DL" in ps) by design.
			if k.diskWait() {
				diskWait[k.key()] = true
			}
			if time.Duration(k.ageS(now))*time.Second >= longRunningAge {
				ps.LongRunning++
			}
			if k.threads > highThreadFloor {
				ht := HighThread{Comm: k.comm, Threads: k.threads}
				if exe := exePath(k.pid); exe != "" {
					ht.Exe = cleanString(aliasHome(exe, env.Salt))
				}
				ps.HighThreads = append(ps.HighThreads, ht)
			}
			if k.rss >= highMemFloor {
				hm := HighMem{Comm: k.comm, RSSMB: rssMB(k.rss), Threads: k.threads}
				if exe := exePath(k.pid); exe != "" {
					hm.Exe = cleanString(aliasHome(exe, env.Salt))
				}
				if len(env.Salt) > 0 {
					hm.User = HashUser(env.Salt, uidName(k.uid))
				}
				ps.HighMem = append(ps.HighMem, hm)
			}
		}
		n, ok := openFiles(k.pid)
		if listed {
			if ok {
				c.fds = n
			}
			c.flagged = k.diskWait() || c.fds >= highFDFloor || k.rss >= highMemFloor || k.threads > highThreadFloor
			cands = append(cands, c)
		}
		if !ok || n < highFDFloor {
			continue
		}
		ps.HighFD = append(ps.HighFD, HighFD{Name: k.comm, FDs: n, Threads: k.threads})
	}
	ps.HighFD = finishHighFD(ps.HighFD)
	ps.HighMem = finishHighMem(ps.HighMem)
	ps.HighThreads = finishHighThreads(ps.HighThreads)
	ps.Stuck = h.countStuck(diskWait)
	ps.List, ps.ListTruncated = procList(procs, cands, env)
	return ps, nil
}

// procList picks the process list and reads the executable of the chosen
// processes only; names and users come from the kern.proc.proc records.
func procList(procs []kproc, cands []procCand, env Env) ([]ProcEntry, bool) {
	chosen, truncated := selectProcList(cands, maxProcList)
	byPID := make(map[int32]kproc, len(procs))
	for _, k := range procs {
		byPID[k.pid] = k
	}
	out := make([]ProcEntry, 0, len(chosen))
	for _, c := range chosen {
		k := byPID[c.pid]
		e := c.entry()
		e.Comm = listComm(k.comm)
		if exe := exePath(k.pid); exe != "" {
			e.Exe = listExe(exe, env.Salt)
		}
		e.User = listUser(env.Salt, uidName(k.uid))
		out = append(out, e)
	}
	return out, truncated
}

// processTree applies the pattern table to every user-space process.
func (h *procHost) processTree(_ context.Context, env Env) (*ProcessTreeStats, error) {
	procs, err := listProcs()
	if err != nil {
		return nil, err
	}
	now := h.now()
	nodes := make(map[int32]procNode, len(procs))
	uids := make(map[int32]uint32, len(procs))
	for _, k := range procs {
		if k.zombie() || k.kernel() || k.pid <= 0 {
			continue
		}
		nodes[k.pid] = procNode{PID: k.pid, PPID: k.ppid, Comm: k.comm, Exe: exePath(k.pid),
			Start: k.startMS, AgeS: k.ageS(now)}
		uids[k.pid] = k.uid
	}
	user := func(n procNode) string { return uidName(uids[n.PID]) }
	hash := func(n procNode) string { return fileSHA256Max(n.Exe, maxExeHash) }
	return classify(nodes, env, user, hash, false), nil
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

// Owners implements batchOwner with one `pkg which` run for many paths. It
// exits non-zero when some path is not in the database, which is not an
// error.
func (freebsdPkgDB) Owners(ctx context.Context, paths []string) (map[string]string, error) {
	if _, err := os.Stat(pkgBin); err != nil {
		m := make(map[string]string, len(paths))
		for _, p := range paths {
			m[p] = ""
		}
		return m, nil
	}
	out, err := exec.CommandContext(ctx, pkgBin, append([]string{"which"}, paths...)...).Output()
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	var ee *exec.ExitError
	if err != nil && !errors.As(err, &ee) {
		return nil, err
	}
	return parsePkgWhich(string(out), paths), nil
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

//go:build windows

package security

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"syscall"
	"time"
	"unsafe"

	"github.com/shirou/gopsutil/v4/net"
	"github.com/shirou/gopsutil/v4/process"
	"golang.org/x/sys/windows"

	"patchmon-agent/pkg/models"
)

const (
	reasonNoAuditWindows = "needs Linux auditd; not available on Windows"

	// windowsHandleFloor is the smallest handle count reported. Windows
	// processes hold far more handles than Unix processes hold files: a
	// normal service has hundreds to a few thousand, so only an unusually
	// large count is worth a look.
	windowsHandleFloor = 10000
)

// unsupportedChecks: the audit checks have no Windows source.
var unsupportedChecks = map[string]string{
	Privesc:       reasonNoAuditWindows,
	FileAccess:    reasonNoAuditWindows,
	TmpExec:       reasonNoAuditWindows,
	SSHKeys:       "SSH authorized keys are not checked on Windows",
	SystemdUnits:  "systemd units are not checked on Windows",
	KernelModules: "kernel modules are not checked on Windows",
	Setuid:        "setuid files do not exist on Windows",
	MACDenials:    "SELinux and AppArmor are Linux only",
}

// windowsHost collects listeners from the TCP and UDP tables, process
// handle counts, the hosts file's hash, and logons from the Security log.
type windowsHost struct {
	hostsFile string
	auth      *winAuth
}

// NewHost returns the collector for this operating system. stateDir is
// where the logon reader's position is saved.
func NewHost(stateDir string) Host {
	root := os.Getenv("SystemRoot")
	if root == "" {
		root = `C:\Windows`
	}
	return windowsHost{hostsFile: filepath.Join(root, "System32", "drivers", "etc", "hosts"), auth: newWinAuth(stateDir)}
}

func (w windowsHost) Collect(ctx context.Context, check string, env Env) Result {
	if reason, ok := unsupportedChecks[check]; ok {
		return unsupported(reason)
	}
	var (
		data   any
		hashed bool
		err    error
	)
	switch check {
	case Auth:
		return w.auth.collect(ctx, env)
	case Listeners:
		data, err = w.listeners(ctx)
		hashed = true
	case Configs:
		data, err = w.configs()
		hashed = true
	case Processes:
		data, err = w.processes(ctx, env)
	case ProcessTree:
		data, err = w.processTree(ctx, env)
	case Connections:
		return w.connections(ctx, env)
	default:
		return unsupported("not available in this agent version")
	}
	if err != nil {
		return Result{Status: StatusError, Reason: err.Error()}
	}
	return Result{Status: StatusOK, Data: data, Hashed: hashed}
}

func (windowsHost) System() *models.SecuritySystem {
	// Windows has no load average.
	return gopsutilSystem(false)
}

func (windowsHost) listeners(ctx context.Context) ([]Listener, error) {
	conns, err := net.ConnectionsWithContext(ctx, "inet")
	if err != nil {
		return nil, fmt.Errorf("read the connection tables: %w", err)
	}
	if len(conns) == 0 {
		// Windows always has listening sockets (RPC on 135 at least), so an
		// empty table means it could not be read.
		return nil, errors.New("the TCP and UDP connection tables could not be read")
	}
	names := map[int32]string{}
	ls := make([]Listener, 0, len(conns))
	for _, c := range conns {
		var proto string
		switch {
		case c.Type == syscall.SOCK_STREAM && c.Status == "LISTEN":
			proto = "tcp"
		case c.Type == syscall.SOCK_DGRAM:
			proto = "udp"
		default:
			continue
		}
		if c.Laddr.Port == 0 || c.Laddr.Port > 65535 {
			continue
		}
		addr := c.Laddr.IP
		if a, err := netip.ParseAddr(addr); err == nil {
			addr = a.Unmap().String()
		}
		l := Listener{Proto: proto, Addr: addr, Port: int(c.Laddr.Port)}
		if c.Pid > 0 {
			name, ok := names[c.Pid]
			if !ok {
				if p, err := process.NewProcessWithContext(ctx, c.Pid); err == nil {
					name, _ = p.NameWithContext(ctx)
				}
				name = cleanString(name)
				names[c.Pid] = name
			}
			l.Proc = name
		}
		ls = append(ls, l)
	}
	return finishListeners(ls), nil
}

// configs hashes the hosts file. Its path is sent with forward slashes
// ("C:/Windows/System32/drivers/etc/hosts"); Windows has no Unix mode or
// owner to report.
func (w windowsHost) configs() ([]Config, error) {
	fi, err := os.Stat(w.hostsFile)
	if errors.Is(err, os.ErrNotExist) {
		return []Config{}, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read the hosts file: %w", err)
	}
	if !fi.Mode().IsRegular() || fi.Size() > maxConfigLen {
		return []Config{}, nil
	}
	sum, err := fileSHA256(w.hostsFile)
	if err != nil {
		return nil, fmt.Errorf("read the hosts file: %w", err)
	}
	return []Config{{Path: filepath.ToSlash(w.hostsFile), SHA256: sum}}, nil
}

// systemPID reports the idle process (0) and the kernel's System process (4).
func systemPID(pid int32) bool { return pid == 0 || pid == 4 }

// ageS is the seconds since a process started, from its creation time in
// milliseconds since the epoch.
func ageS(createMS int64, now time.Time) int64 {
	if createMS <= 0 {
		return 0
	}
	return max((now.UnixMilli()-createMS)/1000, 0)
}

func (windowsHost) processes(ctx context.Context, env Env) (*ProcessStats, error) {
	procs, err := process.ProcessesWithContext(ctx)
	if err != nil {
		return nil, fmt.Errorf("list processes: %w", err)
	}
	now := time.Now()
	ps := &ProcessStats{Total: len(procs), HighFD: []HighFD{}}
	snap := procSnapshot()
	for _, sp := range snap {
		ps.Threads += sp.threads
	}
	cands := make([]procCand, 0, len(procs))
	byPID := make(map[int32]*process.Process, len(procs))
	for _, p := range procs {
		if systemPID(p.Pid) {
			continue
		}
		sp := snap[uint32(p.Pid)]
		nt := sp.threads
		c := procCand{pid: p.Pid, ppid: int32(sp.ppid), threads: nt}
		if nt > highThreadFloor {
			name, _ := p.NameWithContext(ctx)
			ht := HighThread{Comm: cleanString(name), Threads: nt}
			if exe, err := p.ExeWithContext(ctx); err == nil && exe != "" {
				ht.Exe = cleanString(aliasHome(slashPath(exe, true), env.Salt))
			}
			ps.HighThreads = append(ps.HighThreads, ht)
		}
		if created, err := p.CreateTimeWithContext(ctx); err == nil {
			c.start, c.ageS = created, ageS(created, now)
			if time.Duration(c.ageS)*time.Second >= longRunningAge {
				ps.LongRunning++
			}
		}
		if mi, err := p.MemoryInfoWithContext(ctx); err == nil && mi != nil {
			c.rss = mi.RSS
			if mi.RSS >= highMemFloor {
				name, _ := p.NameWithContext(ctx)
				hm := HighMem{Comm: cleanString(name), RSSMB: rssMB(mi.RSS), Threads: nt}
				if exe, err := p.ExeWithContext(ctx); err == nil && exe != "" {
					hm.Exe = cleanString(aliasHome(slashPath(exe, true), env.Salt))
				}
				if len(env.Salt) > 0 {
					if u, err := p.UsernameWithContext(ctx); err == nil && u != "" {
						hm.User = HashUser(env.Salt, u)
					}
				}
				ps.HighMem = append(ps.HighMem, hm)
			}
		}
		n, err := p.NumFDsWithContext(ctx)
		if err == nil {
			c.fds = int(n)
		}
		c.flagged = c.fds >= windowsHandleFloor || c.rss >= highMemFloor || nt > highThreadFloor
		cands = append(cands, c)
		byPID[p.Pid] = p
		if err != nil || n < windowsHandleFloor {
			continue
		}
		name, _ := p.NameWithContext(ctx)
		ps.HighFD = append(ps.HighFD, HighFD{Name: cleanString(name), FDs: int(n), Threads: nt})
	}
	ps.HighFD = finishHighFD(ps.HighFD)
	ps.HighMem = finishHighMem(ps.HighMem)
	ps.HighThreads = finishHighThreads(ps.HighThreads)
	ps.List, ps.ListTruncated = procList(ctx, byPID, cands, env)
	return ps, nil
}

// procList picks the process list and reads the image name, executable and
// user of the chosen processes only: the executable and user lookups open
// each process and its token, which is slow. Windows has no run state.
func procList(ctx context.Context, byPID map[int32]*process.Process, cands []procCand, env Env) ([]ProcEntry, bool) {
	chosen, truncated := selectProcList(cands, maxProcList)
	out := make([]ProcEntry, 0, len(chosen))
	for _, c := range chosen {
		p := byPID[c.pid]
		e := c.entry()
		if name, err := p.NameWithContext(ctx); err == nil {
			e.Comm = listComm(name)
		}
		if exe, err := p.ExeWithContext(ctx); err == nil && exe != "" {
			e.Exe = listExe(slashPath(exe, true), env.Salt)
		}
		if len(env.Salt) > 0 {
			if u, err := p.UsernameWithContext(ctx); err == nil {
				e.User = listUser(env.Salt, u)
			}
		}
		out = append(out, e)
	}
	return out, truncated
}

// snapProc is one process in a toolhelp snapshot.
type snapProc struct {
	threads int
	ppid    uint32
}

// procSnapshot maps each process ID to its thread count and parent from one
// toolhelp snapshot (gopsutil takes a snapshot per process). It is nil when
// the snapshot fails, so threads are then left out and every listed process
// shows without a parent.
func procSnapshot() map[uint32]snapProc {
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return nil
	}
	defer func() { _ = windows.CloseHandle(snap) }()
	out := map[uint32]snapProc{}
	var e windows.ProcessEntry32
	e.Size = uint32(unsafe.Sizeof(e))
	for err = windows.Process32First(snap, &e); err == nil; err = windows.Process32Next(snap, &e) {
		out[e.ProcessID] = snapProc{threads: int(e.Threads), ppid: e.ParentProcessID}
	}
	return out
}

// processTree applies the pattern table to every process. Image names come
// from the process snapshot; command lines are never read.
func (windowsHost) processTree(ctx context.Context, env Env) (*ProcessTreeStats, error) {
	procs, err := process.ProcessesWithContext(ctx)
	if err != nil {
		return nil, fmt.Errorf("list processes: %w", err)
	}
	now := time.Now()
	nodes := make(map[int32]procNode, len(procs))
	byPID := make(map[int32]*process.Process, len(procs))
	for _, p := range procs {
		if systemPID(p.Pid) {
			continue
		}
		name, err := p.NameWithContext(ctx)
		if err != nil {
			continue // exited
		}
		n := procNode{PID: p.Pid, Comm: name}
		if ppid, err := p.PpidWithContext(ctx); err == nil {
			n.PPID = ppid
		}
		if exe, err := p.ExeWithContext(ctx); err == nil {
			n.Exe = exe
		}
		if created, err := p.CreateTimeWithContext(ctx); err == nil {
			n.Start = created
			n.AgeS = ageS(created, now)
		}
		nodes[p.Pid] = n
		byPID[p.Pid] = p
	}
	user := func(n procNode) string {
		u, err := byPID[n.PID].UsernameWithContext(ctx)
		if err != nil {
			return ""
		}
		return u
	}
	hash := func(n procNode) string { return fileSHA256Max(n.Exe, maxExeHash) }
	return classify(nodes, env, user, hash, true), nil
}

// fileSHA256 is the sha256 of the first maxConfigLen bytes of p.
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

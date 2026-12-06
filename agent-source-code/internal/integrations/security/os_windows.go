//go:build windows

package security

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"syscall"

	"github.com/shirou/gopsutil/v4/net"
	"github.com/shirou/gopsutil/v4/process"

	"patchmon-agent/pkg/models"
)

const (
	reasonNoAuthWindows  = "reading Windows logon events is not supported yet"
	reasonNoAuditWindows = "needs Linux auditd; not available on Windows"

	// windowsHandleFloor is the smallest handle count reported. Windows
	// processes hold far more handles than Unix processes hold files: a
	// normal service has hundreds to a few thousand, so only an unusually
	// large count is worth a look.
	windowsHandleFloor = 10000
)

// unsupportedChecks: SSH logins and the audit checks have no Windows source.
var unsupportedChecks = map[string]string{
	Auth:       reasonNoAuthWindows,
	Privesc:    reasonNoAuditWindows,
	FileAccess: reasonNoAuditWindows,
	TmpExec:    reasonNoAuditWindows,
}

// windowsHost collects listeners from the TCP and UDP tables, process
// handle counts, and the hosts file's hash.
type windowsHost struct {
	hostsFile string
}

// NewHost returns the collector for this operating system.
func NewHost(string) Host {
	root := os.Getenv("SystemRoot")
	if root == "" {
		root = `C:\Windows`
	}
	return windowsHost{hostsFile: filepath.Join(root, "System32", "drivers", "etc", "hosts")}
}

func (w windowsHost) Collect(ctx context.Context, check string, _ Env) Result {
	if reason, ok := unsupportedChecks[check]; ok {
		return unsupported(reason)
	}
	var (
		data   any
		hashed bool
		err    error
	)
	switch check {
	case Listeners:
		data, err = w.listeners(ctx)
		hashed = true
	case Configs:
		data, err = w.configs()
		hashed = true
	case Processes:
		data, err = w.processes(ctx)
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

func (windowsHost) processes(ctx context.Context) (*ProcessStats, error) {
	procs, err := process.ProcessesWithContext(ctx)
	if err != nil {
		return nil, fmt.Errorf("list processes: %w", err)
	}
	ps := &ProcessStats{Total: len(procs), HighFD: []HighFD{}}
	for _, p := range procs {
		if p.Pid == 0 || p.Pid == 4 {
			continue // the idle process and the kernel's System process
		}
		n, err := p.NumFDsWithContext(ctx)
		if err != nil || n < windowsHandleFloor {
			continue
		}
		name, _ := p.NameWithContext(ctx)
		ps.HighFD = append(ps.HighFD, HighFD{Name: cleanString(name), FDs: int(n)})
	}
	ps.HighFD = finishHighFD(ps.HighFD)
	return ps, nil
}

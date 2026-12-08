//go:build windows

package security

import (
	"context"
	"errors"
	"fmt"
	"syscall"

	"github.com/shirou/gopsutil/v4/net"
	"github.com/shirou/gopsutil/v4/process"
)

// connections reports established TCP connections with the program that
// holds each one, from the TCP tables. Program names are image names
// ("chrome.exe"); paths use forward slashes.
func (windowsHost) connections(ctx context.Context, env Env) Result {
	cs, err := collectConnections(ctx, env)
	if err != nil {
		return Result{Status: StatusError, Reason: err.Error()}
	}
	return Result{Status: StatusOK, Data: cs, Hashed: true}
}

func collectConnections(ctx context.Context, env Env) (*ConnectionStats, error) {
	conns, err := net.ConnectionsWithContext(ctx, "tcp")
	if err != nil {
		return nil, fmt.Errorf("read the TCP tables: %w", err)
	}
	if len(conns) == 0 {
		// Windows always listens on TCP 135 (RPC), so an empty table means
		// it could not be read.
		return nil, errors.New("the TCP connection tables could not be read")
	}
	type prog struct{ comm, exe string }
	progs := map[int32]prog{}
	listening := map[int]bool{}
	rows := make([]connRow, 0, len(conns))
	for _, c := range conns {
		if c.Type != syscall.SOCK_STREAM {
			continue
		}
		switch c.Status {
		case "LISTEN":
			if c.Laddr.Port > 0 && c.Laddr.Port <= 65535 {
				listening[int(c.Laddr.Port)] = true
			}
			continue
		case "ESTABLISHED":
		default:
			continue
		}
		r := connRow{LAddr: c.Laddr.IP, LPort: int(c.Laddr.Port), RAddr: c.Raddr.IP, RPort: int(c.Raddr.Port)}
		if c.Pid > 0 && !systemPID(c.Pid) {
			p, ok := progs[c.Pid]
			if !ok {
				if proc, err := process.NewProcessWithContext(ctx, c.Pid); err == nil {
					p.comm, _ = proc.NameWithContext(ctx)
					if exe, err := proc.ExeWithContext(ctx); err == nil && exe != "" {
						p.exe = aliasHome(slashPath(exe, true), env.Salt)
					}
				}
				progs[c.Pid] = p
			}
			r.Comm, r.Exe = p.comm, p.exe
		}
		rows = append(rows, r)
	}
	return buildConnections(rows, listening), nil
}

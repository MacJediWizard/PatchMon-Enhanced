//go:build linux

package security

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"os"
	"strings"
)

// tcpEstablished is TCP state ESTABLISHED in /proc/net/tcp{,6}.
const tcpEstablished = "01"

// tcpSock is one established connection read from /proc/net.
type tcpSock struct {
	laddr, raddr string
	lport, rport int
	inode        string
}

// parseTCPConns reads one /proc/net/tcp or tcp6 file. It returns the
// established connections and the ports of listening sockets.
func parseTCPConns(r io.Reader) ([]tcpSock, []int, error) {
	var conns []tcpSock
	var listen []int
	sc := bufio.NewScanner(r)
	first := true
	for sc.Scan() {
		if first { // header line
			first = false
			continue
		}
		f := strings.Fields(sc.Text())
		if len(f) < 10 {
			continue
		}
		local, remote, state, inode := f[1], f[2], f[3], f[9]
		switch state {
		case tcpListen:
			if _, port, err := parseHexAddr(local); err == nil && port > 0 {
				listen = append(listen, port)
			}
		case tcpEstablished:
			laddr, lport, err := parseHexAddr(local)
			if err != nil {
				continue
			}
			raddr, rport, err := parseHexAddr(remote)
			if err != nil || rport == 0 {
				continue
			}
			conns = append(conns, tcpSock{laddr: laddr, raddr: raddr, lport: lport, rport: rport, inode: inode})
		}
	}
	return conns, listen, sc.Err()
}

// connections reports established TCP connections with the program that
// holds each one. Other users' sockets are attributed only when the agent
// runs as root; the rest are sent without a program.
func (h *procHost) connections(ctx context.Context, env Env) Result {
	cs, err := h.collectConnections(ctx, env)
	if err != nil {
		return Result{Status: StatusError, Reason: err.Error()}
	}
	return Result{Status: StatusOK, Data: cs, Hashed: true}
}

func (h *procHost) collectConnections(ctx context.Context, env Env) (*ConnectionStats, error) {
	var socks []tcpSock
	listening := map[int]bool{}
	found := false
	for _, file := range []string{"tcp", "tcp6"} {
		fh, err := os.Open(h.path("/proc/net/" + file))
		if err != nil {
			continue // IPv6 may be disabled
		}
		s, ls, err := parseTCPConns(fh)
		_ = fh.Close()
		if err != nil {
			return nil, fmt.Errorf("read /proc/net/%s: %w", file, err)
		}
		found = true
		socks = append(socks, s...)
		for _, p := range ls {
			listening[p] = true
		}
	}
	if !found {
		return nil, fmt.Errorf("/proc/net is not readable")
	}

	owner := h.socketOwners(socks)
	type prog struct{ comm, exe, pkg string }
	progs := map[string]prog{}
	rows := make([]connRow, 0, len(socks))
	for _, s := range socks {
		r := connRow{LAddr: s.laddr, LPort: s.lport, RAddr: s.raddr, RPort: s.rport}
		if pid, ok := owner[s.inode]; ok {
			p, seen := progs[pid]
			if !seen {
				p.comm = h.comm(pid)
				if exe, _ := h.exeOf(pid); exe != "" {
					p.exe = aliasHome(exe, env.Salt)
					p.pkg = h.owner(ctx, exe)
				}
				progs[pid] = p
			}
			r.Comm, r.Exe, r.Pkg = p.comm, p.exe, p.pkg
		}
		rows = append(rows, r)
	}
	return buildConnections(rows, listening), nil
}

// socketOwners maps the sockets' inodes to the first process holding each.
func (h *procHost) socketOwners(socks []tcpSock) map[string]string {
	want := make(map[string]bool, len(socks))
	for _, s := range socks {
		if s.inode != "0" {
			want[s.inode] = true
		}
	}
	owner := make(map[string]string, len(want))
	if len(want) == 0 {
		return owner
	}
	pids, err := h.pids()
	if err != nil {
		return owner
	}
	for _, pid := range pids {
		if len(owner) == len(want) {
			break
		}
		fds, err := os.ReadDir(h.path("/proc/" + pid + "/fd"))
		if err != nil {
			continue // exited, or another user's process without root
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
	return owner
}

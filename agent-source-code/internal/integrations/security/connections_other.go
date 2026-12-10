package security

// Helpers for the connections check shared by the Linux, FreeBSD and Windows
// collectors. They have no build tag and take plain values, so their tests
// run on every CI platform (like freebsd_parse.go).

import (
	"bufio"
	"cmp"
	"io"
	"net/netip"
	"slices"
	"strconv"
	"strings"
)

// maxPeers caps the connections check's peer list (the server's limit).
const maxPeers = 200

// connRow is one established TCP connection before grouping. Comm is the
// owning program's name and Exe its path with home-directory names already
// replaced; both are "" when the owner is unknown.
type connRow struct {
	LAddr, RAddr string
	LPort, RPort int
	Comm, Exe    string
	Pkg          string // package owning Exe; "" when unknown
}

// peerKey groups connections. Outbound connections are grouped by program,
// remote address and remote port. Connections to a port this host listens
// on are grouped by local port instead: their remote ports are random, and
// grouping by them would fill the list with one entry per client.
type peerKey struct {
	proto, raddr string
	port         int
	inbound      bool
	comm, exe    string
}

// buildConnections turns established connections into the check's payload.
// listening holds the host's listening TCP ports. Loopback and unspecified
// peers, connections to the host's own address and rows without a remote
// port are left out. Outbound groups come first, so the cap drops inbound
// clients before outbound destinations; within each, the busiest come first.
func buildConnections(rows []connRow, listening map[int]bool) *ConnectionStats {
	out := &ConnectionStats{Peers: []ConnectionPeer{}}
	groups := map[peerKey]*ConnectionPeer{}
	for _, r := range rows {
		ra, err := netip.ParseAddr(r.RAddr)
		if err != nil || r.RPort < 1 || r.RPort > 65535 || r.LPort < 0 || r.LPort > 65535 {
			continue
		}
		ra = ra.Unmap().WithZone("")
		if ra.IsLoopback() || ra.IsUnspecified() {
			continue
		}
		if la, err := netip.ParseAddr(r.LAddr); err == nil && la.Unmap().WithZone("") == ra {
			continue // a connection to the host itself
		}
		proto := "tcp"
		if ra.Is6() {
			proto = "tcp6"
		}
		out.Total++
		k := peerKey{proto: proto, raddr: ra.String(), port: r.RPort, comm: cleanString(r.Comm), exe: cleanString(r.Exe)}
		if r.LPort > 0 && listening[r.LPort] {
			k.inbound, k.port = true, r.LPort
		}
		p := groups[k]
		if p == nil {
			p = &ConnectionPeer{Proto: proto, RAddr: k.raddr, RPort: r.RPort, LPort: r.LPort, Comm: k.comm, Exe: k.exe, Pkg: cleanString(r.Pkg)}
			groups[k] = p
		}
		p.Count++
		// Keep the lowest varying port so the payload, and its hash, does
		// not depend on the order rows were read.
		if k.inbound {
			p.RPort = min(p.RPort, r.RPort)
		} else {
			p.LPort = min(p.LPort, r.LPort)
		}
	}
	type group struct {
		inbound bool
		peer    ConnectionPeer
	}
	all := make([]group, 0, len(groups))
	for k, p := range groups {
		all = append(all, group{k.inbound, *p})
	}
	slices.SortFunc(all, func(a, b group) int {
		if a.inbound != b.inbound {
			if a.inbound {
				return 1
			}
			return -1
		}
		x, y := a.peer, b.peer
		return cmp.Or(cmp.Compare(y.Count, x.Count), cmp.Compare(x.Comm, y.Comm), cmp.Compare(x.RAddr, y.RAddr),
			cmp.Compare(x.RPort, y.RPort), cmp.Compare(x.LPort, y.LPort), cmp.Compare(x.Exe, y.Exe), cmp.Compare(x.Proto, y.Proto))
	})
	if len(all) > maxPeers {
		all, out.Truncated = all[:maxPeers], true
	}
	for _, g := range all {
		out.Peers = append(out.Peers, g.peer)
	}
	return out
}

// sockstatConn is one TCP socket from FreeBSD's sockstat -c -l.
type sockstatConn struct {
	row    connRow
	pid    int // 0 when no process holds the socket
	listen bool
}

// parseSockstatConns reads `sockstat -46 -c -l -P tcp [-s]` output:
//
//	USER  COMMAND  PID  FD  PROTO  LOCAL ADDRESS    FOREIGN ADDRESS  [STATE]
//	root  sshd     812  4   tcp4   *:22             *:*              LISTEN
//	www   nginx    901  9   tcp4   10.0.0.5:443     10.0.0.9:51234   ESTABLISHED
//
// The command may contain spaces, so fields are read from the right. With
// -s the last column is the TCP state (it has no ':'); only ESTABLISHED
// connections and LISTEN sockets are kept then. Without it, a socket with
// no foreign port is listening and any other is taken as connected. The
// same socket held by several processes is listed once.
func parseSockstatConns(r io.Reader) ([]sockstatConn, error) {
	var out []sockstatConn
	seen := map[string]bool{}
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) < 7 || f[0] == "USER" {
			continue
		}
		state := ""
		if last := f[len(f)-1]; !strings.Contains(last, ":") {
			state, f = last, f[:len(f)-1]
			if len(f) < 7 {
				continue
			}
		}
		n := len(f)
		foreign, local, protoCol, pidCol := f[n-1], f[n-2], f[n-3], f[n-5]
		if !strings.HasPrefix(protoCol, "tcp") {
			continue
		}
		v4 := strings.HasSuffix(protoCol, "4")
		laddr, lport, ok := sockstatAddr(local, v4)
		if !ok {
			continue
		}
		c := sockstatConn{row: connRow{LAddr: laddr, LPort: lport}}
		raddr, rport, connected := sockstatAddr(foreign, v4)
		switch {
		case state == "LISTEN" || (state == "" && !connected):
			c.listen = true
		case !connected || (state != "" && state != "ESTABLISHED"):
			continue
		default:
			c.row.RAddr, c.row.RPort = raddr, rport
		}
		key := protoCol + " " + local + " " + foreign
		if seen[key] {
			continue
		}
		seen[key] = true
		if pid, err := strconv.Atoi(pidCol); err == nil && pid > 0 {
			c.pid = pid
			c.row.Comm = cleanString(strings.Join(f[1:n-5], " "))
		}
		out = append(out, c)
	}
	return out, sc.Err()
}

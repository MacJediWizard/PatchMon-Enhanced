package security

// Parsers for FreeBSD tool output. They have no build tag so their tests run
// on every CI platform.

import (
	"bufio"
	"encoding/binary"
	"io"
	"net/netip"
	"strconv"
	"strings"
)

// FreeBSD process run states (p_stat in sys/proc.h). SIDL (1, being
// created by fork) has no letter.
const (
	sRun   = 2 // SRUN
	sSleep = 3 // SSLEEP
	sStop  = 4 // SSTOP
	sZomb  = 5 // SZOMB
	sWait  = 6 // SWAIT: an interrupt thread waiting for work
	sLock  = 7 // SLOCK: blocked on a lock
)

// freebsdProcState is the ps(1) letter for a run state: D for a sleep that
// cannot be interrupted (disk wait), S for any other sleep.
func freebsdProcState(stat int64, diskWait bool) string {
	switch stat {
	case sRun:
		return "R"
	case sSleep:
		if diskWait {
			return "D"
		}
		return "S"
	case sStop:
		return "T"
	case sZomb:
		return "Z"
	case sWait:
		return "W"
	case sLock:
		return "L"
	}
	return ""
}

// sockstatRow is one listening socket from FreeBSD's sockstat -l.
type sockstatRow struct {
	listener Listener
	pid      int // 0 when no process holds the socket
}

// parseSockstat reads `sockstat -46 -l -P tcp,udp` output:
//
//	USER  COMMAND  PID  FD  PROTO  LOCAL ADDRESS  FOREIGN ADDRESS
//	root  sshd     812  4   tcp4   *:22           *:*
//
// The command name may contain spaces, so fields are read from both ends.
// A socket no process holds shows "?" for user, command, pid and fd.
func parseSockstat(r io.Reader) ([]sockstatRow, error) {
	var out []sockstatRow
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) < 7 || f[0] == "USER" {
			continue
		}
		n := len(f)
		local, protoCol, pidCol := f[n-2], f[n-3], f[n-5]
		command := strings.Join(f[1:n-5], " ")
		var proto string
		switch {
		case strings.HasPrefix(protoCol, "tcp"):
			proto = "tcp"
		case strings.HasPrefix(protoCol, "udp"):
			proto = "udp"
		default:
			continue
		}
		addr, port, ok := sockstatAddr(local, strings.HasSuffix(protoCol, "4"))
		if !ok {
			continue
		}
		row := sockstatRow{listener: Listener{Proto: proto, Addr: addr, Port: port}}
		if pid, err := strconv.Atoi(pidCol); err == nil && pid > 0 {
			row.pid = pid
			row.listener.Proc = cleanString(command)
		}
		out = append(out, row)
	}
	return out, sc.Err()
}

// sockstatAddr splits "addr:port". sockstat prints "*" for the wildcard
// address, and IPv6 addresses with or without brackets.
func sockstatAddr(s string, v4 bool) (string, int, bool) {
	i := strings.LastIndexByte(s, ':')
	if i < 0 {
		return "", 0, false
	}
	port, err := strconv.Atoi(s[i+1:])
	if err != nil || port <= 0 || port > 65535 {
		return "", 0, false // "*": not bound to a port
	}
	host := strings.TrimSuffix(strings.TrimPrefix(s[:i], "["), "]")
	if host == "*" {
		if v4 {
			return "0.0.0.0", port, true
		}
		return "::", port, true
	}
	if j := strings.IndexByte(host, '%'); j >= 0 {
		host = host[:j] // fe80::1%em0
	}
	a, err := netip.ParseAddr(host)
	if err != nil {
		return "", 0, false
	}
	return a.Unmap().String(), port, true
}

// pkgName turns `pkg which -q` output ("openssh-portable-9.9.p1,1") into the
// package name. pkg versions never contain a hyphen, so the name is
// everything before the last one.
func pkgName(s string) string {
	s = strings.TrimSpace(s)
	i := strings.LastIndexByte(s, '-')
	if i <= 0 || i == len(s)-1 || strings.ContainsAny(s, " \t\r\n") {
		return ""
	}
	return cleanString(s[:i])
}

// parsePkgWhich reads `pkg which p1 p2 ...` output: "<path> was installed by
// package <name-version>" or "<path> was not found in the database". Paths
// with neither line are left out, so the caller treats them as unknown.
func parsePkgWhich(out string, paths []string) map[string]string {
	asked := make(map[string]bool, len(paths))
	for _, p := range paths {
		asked[p] = true
	}
	m := make(map[string]string, len(paths))
	for line := range strings.SplitSeq(out, "\n") {
		line = strings.TrimSpace(line)
		if p, pkg, ok := strings.Cut(line, " was installed by package "); ok && asked[p] {
			m[p] = pkgName(pkg)
		} else if p, ok := strings.CutSuffix(line, " was not found in the database"); ok && asked[p] {
			m[p] = ""
		}
	}
	return m
}

// countKinfoFiles counts the real file descriptors in a packed array of
// FreeBSD struct kinfo_file records. Each record starts with its own size
// (kf_structsize) and holds kf_fd at byte 8; the cwd, root, jail, text and
// similar entries have a negative kf_fd and are not counted. A malformed
// buffer gives false.
func countKinfoFiles(b []byte, order binary.ByteOrder) (int, bool) {
	n := 0
	for len(b) > 0 {
		if len(b) < 12 {
			return 0, false
		}
		size := int(int32(order.Uint32(b)))
		if size < 12 || size > len(b) {
			return 0, false
		}
		if int32(order.Uint32(b[8:])) >= 0 {
			n++
		}
		b = b[size:]
	}
	return n, true
}

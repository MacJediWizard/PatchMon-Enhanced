//go:build linux

package security

// Parsers for Linux /proc files. They take readers and plain strings so the
// tests can run on any OS against fixture text.

import (
	"bufio"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
)

// socket is a listening socket read from /proc/net before its owner is known.
type socket struct {
	proto string
	addr  string
	port  int
	inode string
}

// TCP state LISTEN and UDP state "unconnected" (TCP_CLOSE) in /proc/net.
const (
	tcpListen = "0A"
	udpClose  = "07"
)

// parseNetFile reads one /proc/net/{tcp,tcp6,udp,udp6} file. proto is
// "tcp" or "udp"; IPv6 files use the same proto because the server keys
// listeners by proto and port only.
func parseNetFile(r io.Reader, proto string) ([]socket, error) {
	var out []socket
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
		switch proto {
		case "tcp":
			if state != tcpListen {
				continue
			}
		case "udp":
			// An unconnected UDP socket has no remote port.
			if state != udpClose || !strings.HasSuffix(remote, ":0000") {
				continue
			}
		}
		if inode == "0" {
			continue
		}
		addr, port, err := parseHexAddr(local)
		if err != nil || port == 0 {
			continue
		}
		out = append(out, socket{proto: proto, addr: addr, port: port, inode: inode})
	}
	return out, sc.Err()
}

// parseHexAddr decodes "0100007F:0035" (IPv4) or the 32-hex-digit IPv6 form.
// /proc/net prints each 32-bit word in host byte order (little-endian on
// every architecture the agent ships for).
func parseHexAddr(s string) (string, int, error) {
	host, portHex, ok := strings.Cut(s, ":")
	if !ok {
		return "", 0, fmt.Errorf("bad address %q", s)
	}
	port, err := strconv.ParseUint(portHex, 16, 16)
	if err != nil {
		return "", 0, err
	}
	raw, err := hex.DecodeString(host)
	if err != nil || (len(raw) != 4 && len(raw) != 16) {
		return "", 0, fmt.Errorf("bad address %q", s)
	}
	ip := make(net.IP, len(raw))
	for i := 0; i < len(raw); i += 4 {
		ip[i], ip[i+1], ip[i+2], ip[i+3] = raw[i+3], raw[i+2], raw[i+1], raw[i]
	}
	if v4 := ip.To4(); v4 != nil && len(raw) == 16 {
		ip = v4 // ::ffff:a.b.c.d
	}
	return ip.String(), int(port), nil
}

// socketInode returns the inode from a /proc/<pid>/fd link like "socket:[1234]".
func socketInode(link string) (string, bool) {
	rest, ok := strings.CutPrefix(link, "socket:[")
	if !ok {
		return "", false
	}
	inode, ok := strings.CutSuffix(rest, "]")
	return inode, ok && inode != ""
}

// procStat is the part of /proc/<pid>/stat the agent uses.
type procStat struct {
	state string
	ppid  int32
	flags uint64
	start uint64 // clock ticks after boot
	rss   int64  // resident pages
	// threads is num_threads (0 when the line is too short to have it).
	threads int
	// full is set when the line reached the rss field, so ppid, flags,
	// start and rss are all valid.
	full bool
}

// pfKthread is PF_KTHREAD in the stat flags field: a kernel thread.
const pfKthread = 0x00200000

// parseProcStat reads /proc/<pid>/stat. The command name is in parentheses
// and may itself contain spaces or ')', so fields are counted from the last
// ')': state is the first, ppid the second, flags the seventh, num_threads
// the eighteenth, starttime the twentieth and rss the twenty-second. ok is
// false when there is no state.
func parseProcStat(stat string) (procStat, bool) {
	i := strings.LastIndexByte(stat, ')')
	if i < 0 {
		return procStat{}, false
	}
	f := strings.Fields(stat[i+1:])
	if len(f) == 0 {
		return procStat{}, false
	}
	ps := procStat{state: f[0]}
	if len(f) > 1 {
		if v, err := strconv.ParseInt(f[1], 10, 32); err == nil {
			ps.ppid = int32(v)
		}
	}
	if len(f) > 17 {
		if v, err := strconv.Atoi(f[17]); err == nil && v > 0 {
			ps.threads = v
		}
	}
	if len(f) > 21 {
		flags, e1 := strconv.ParseUint(f[6], 10, 64)
		start, e2 := strconv.ParseUint(f[19], 10, 64)
		rss, e3 := strconv.ParseInt(f[21], 10, 64)
		if e1 == nil && e2 == nil && e3 == nil {
			ps.flags, ps.start, ps.rss, ps.full = flags, start, rss, true
		}
	}
	return ps, true
}

// kernelThread reports whether the stat line belongs to a kernel thread:
// PF_KTHREAD when the flags were read, else kthreadd (PID 2) or its child.
func (s procStat) kernelThread(pid int32) bool {
	if s.full {
		return s.flags&pfKthread != 0
	}
	return pid == 2 || s.ppid == 2
}

// procState returns the state letter from /proc/<pid>/stat.
func procState(stat string) string {
	s, _ := parseProcStat(stat)
	return s.state
}

// parseStatusUID returns the real UID from /proc/<pid>/status, the first
// value of its "Uid:" line.
func parseStatusUID(status string) string {
	for line := range strings.Lines(status) {
		rest, ok := strings.CutPrefix(line, "Uid:")
		if !ok {
			continue
		}
		if f := strings.Fields(rest); len(f) > 0 {
			return f[0]
		}
		return ""
	}
	return ""
}

// parseDpkgOwner reads `dpkg-query -S <path>` output, "pkg[:arch]: /path".
// Diversions and multiple owners ("a, b: /path") return the first package.
func parseDpkgOwner(out string) string {
	line, _, _ := strings.Cut(strings.TrimSpace(out), "\n")
	if strings.HasPrefix(line, "diversion by") {
		return ""
	}
	pkgs, _, ok := strings.Cut(line, ": ")
	if !ok {
		return ""
	}
	first, _, _ := strings.Cut(pkgs, ",")
	name, _, _ := strings.Cut(strings.TrimSpace(first), ":")
	return name
}

// parseDpkgOwners reads `dpkg-query -S p1 p2 ...` output. Every asked path
// is answered: "" for one with no line (dpkg printed "no path found" for it
// on stderr). Diversion lines are skipped.
func parseDpkgOwners(out string, paths []string) map[string]string {
	m := make(map[string]string, len(paths))
	for _, p := range paths {
		m[p] = ""
	}
	for line := range strings.SplitSeq(out, "\n") {
		if strings.HasPrefix(line, "diversion by") {
			continue
		}
		pkgs, p, ok := strings.Cut(strings.TrimSpace(line), ": ")
		if !ok {
			continue
		}
		if cur, asked := m[p]; !asked || cur != "" {
			continue
		}
		first, _, _ := strings.Cut(pkgs, ",")
		name, _, _ := strings.Cut(strings.TrimSpace(first), ":")
		m[p] = name
	}
	return m
}

// parseRpmOwners reads `rpm -qf --qf '%{NAME}\n' p1 p2 ...` output, one line
// per path in order. ok is false when the line count does not match (a
// file with two owners, or an error line), so the caller asks per path.
func parseRpmOwners(out string, paths []string) (map[string]string, bool) {
	lines := strings.Split(strings.TrimRight(out, "\n"), "\n")
	if out == "" || len(lines) != len(paths) {
		return nil, false
	}
	m := make(map[string]string, len(paths))
	for i, p := range paths {
		m[p] = parseRpmOwner(lines[i])
	}
	return m, true
}

// parseRpmOwner reads `rpm -qf --qf '%{NAME}\n' <path>` output.
func parseRpmOwner(out string) string {
	line, _, _ := strings.Cut(strings.TrimSpace(out), "\n")
	if line == "" || strings.Contains(line, " ") { // "file ... is not owned by any package"
		return ""
	}
	return line
}

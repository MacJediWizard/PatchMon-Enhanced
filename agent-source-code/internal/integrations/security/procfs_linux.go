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

// procState returns the state letter from /proc/<pid>/stat. The command name
// is in parentheses and may itself contain spaces or ')', so the state is the
// first field after the last ')'.
func procState(stat string) string {
	i := strings.LastIndexByte(stat, ')')
	if i < 0 {
		return ""
	}
	f := strings.Fields(stat[i+1:])
	if len(f) == 0 {
		return ""
	}
	return f[0]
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

// parseRpmOwner reads `rpm -qf --qf '%{NAME}\n' <path>` output.
func parseRpmOwner(out string) string {
	line, _, _ := strings.Cut(strings.TrimSpace(out), "\n")
	if line == "" || strings.Contains(line, " ") { // "file ... is not owned by any package"
		return ""
	}
	return line
}

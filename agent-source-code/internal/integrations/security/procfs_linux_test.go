//go:build linux

package security

import (
	"strings"
	"testing"
)

const tcpFixture = `  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1111 1 0000000000000000 100 0 0 10 0
   1: 0100007F:0CEA 00000000:0000 0A 00000000:00000000 00:00000000 00000000   999        0 2222 1 0000000000000000 100 0 0 10 0
   2: 0F02000A:0016 0202000A:D1C2 01 00000000:00000000 02:000AE6B5 00000000     0        0 3333 4 0000000000000000 20 4 29 10 -1
   3: 00000000:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 0 1 0000000000000000 100 0 0 10 0
`

const tcp6Fixture = `  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000000000000000000000000000:0016 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 4444 1 0000000000000000 100 0 0 10 0
   1: 00000000000000000000000001000000:0277 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 5555 1 0000000000000000 100 0 0 10 0
   2: 0000000000000000FFFF00000100007F:1A0B 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 6666 1 0000000000000000 100 0 0 10 0
`

const udpFixture = `   sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops
  100: 3500007F:0035 00000000:0000 07 00000000:00000000 00:00000000 00000000   101        0 7777 2 0000000000000000 0
  101: 0F02000A:8C4E 08080808:0035 01 00000000:00000000 00:00000000 00000000     0        0 8888 2 0000000000000000 0
`

func TestParseNetFileTCP(t *testing.T) {
	got, err := parseNetFile(strings.NewReader(tcpFixture), "tcp")
	if err != nil {
		t.Fatal(err)
	}
	want := []socket{
		{"tcp", "0.0.0.0", 22, "1111"},
		{"tcp", "127.0.0.1", 3306, "2222"},
	}
	if len(got) != len(want) {
		t.Fatalf("got %+v, want %+v (established and inode-0 rows must be skipped)", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("row %d: got %+v, want %+v", i, got[i], want[i])
		}
	}
}

func TestParseNetFileTCP6(t *testing.T) {
	got, err := parseNetFile(strings.NewReader(tcp6Fixture), "tcp")
	if err != nil {
		t.Fatal(err)
	}
	want := []socket{
		{"tcp", "::", 22, "4444"},
		{"tcp", "::1", 631, "5555"},
		{"tcp", "127.0.0.1", 6667, "6666"}, // v4-mapped prints as IPv4
	}
	if len(got) != len(want) {
		t.Fatalf("got %+v, want %+v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("row %d: got %+v, want %+v", i, got[i], want[i])
		}
	}
}

func TestParseNetFileUDP(t *testing.T) {
	got, err := parseNetFile(strings.NewReader(udpFixture), "udp")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0] != (socket{"udp", "127.0.0.53", 53, "7777"}) {
		t.Fatalf("got %+v; only the unconnected socket is a listener", got)
	}
}

func TestParseHexAddrRejectsGarbage(t *testing.T) {
	for _, in := range []string{"", "0100007F", "XYZ:0016", "0100007F:ZZZZ", "01007F:0016"} {
		if _, _, err := parseHexAddr(in); err == nil {
			t.Errorf("parseHexAddr(%q) succeeded", in)
		}
	}
}

func TestSocketInode(t *testing.T) {
	cases := map[string]string{"socket:[1234]": "1234", "pipe:[1]": "", "socket:[]": "", "/dev/null": ""}
	for in, want := range cases {
		got, ok := socketInode(in)
		if got != want || ok != (want != "") {
			t.Errorf("socketInode(%q) = %q,%v", in, got, ok)
		}
	}
}

func TestProcState(t *testing.T) {
	cases := map[string]string{
		"1 (systemd) S 0 1 1":          "S",
		"42 (my (odd) proc) Z 1 42 42": "Z",
		"7 (a b) R 1":                  "R",
		"garbage":                      "",
		"9 (x)":                        "",
	}
	for in, want := range cases {
		if got := procState(in); got != want {
			t.Errorf("procState(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestParseDpkgOwner(t *testing.T) {
	cases := map[string]string{
		"openssh-server: /usr/sbin/sshd\n":                 "openssh-server",
		"libc6:amd64: /lib/x86_64-linux-gnu/libc.so.6\n":   "libc6",
		"base-files, base-passwd: /etc\n":                  "base-files",
		"diversion by dash from: /bin/sh\ndash: /bin/sh\n": "",
		"": "",
	}
	for in, want := range cases {
		if got := parseDpkgOwner(in); got != want {
			t.Errorf("parseDpkgOwner(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestParseRpmOwner(t *testing.T) {
	cases := map[string]string{
		"openssh-server\n": "openssh-server",
		"file /etc/shadow is not owned by any package\n": "",
		"": "",
	}
	for in, want := range cases {
		if got := parseRpmOwner(in); got != want {
			t.Errorf("parseRpmOwner(%q) = %q, want %q", in, got, want)
		}
	}
}

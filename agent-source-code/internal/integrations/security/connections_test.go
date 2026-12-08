package security

import (
	"fmt"
	"reflect"
	"strings"
	"testing"
)

func TestBuildConnections(t *testing.T) {
	rows := []connRow{
		// Two outbound connections from curl to the same destination.
		{LAddr: "10.0.0.5", LPort: 40002, RAddr: "93.184.216.34", RPort: 443, Comm: "curl", Exe: "/usr/bin/curl"},
		{LAddr: "10.0.0.5", LPort: 40001, RAddr: "93.184.216.34", RPort: 443, Comm: "curl", Exe: "/usr/bin/curl"},
		// Clients of the local SSH server: one group per client address.
		{LAddr: "10.0.0.5", LPort: 22, RAddr: "203.0.113.9", RPort: 51000, Comm: "sshd", Exe: "/usr/sbin/sshd"},
		{LAddr: "10.0.0.5", LPort: 22, RAddr: "203.0.113.9", RPort: 50999, Comm: "sshd", Exe: "/usr/sbin/sshd"},
		// IPv6, and an IPv4-mapped peer reported as tcp.
		{LAddr: "2001:db8::5", LPort: 50000, RAddr: "2001:db8::1", RPort: 8443, Comm: "app"},
		{LAddr: "::ffff:10.0.0.5", LPort: 50001, RAddr: "::ffff:198.51.100.7", RPort: 5432},
		// Left out: loopback, unspecified, the host itself, no remote port, garbage.
		{LAddr: "127.0.0.1", LPort: 40000, RAddr: "127.0.0.1", RPort: 6379, Comm: "redis-cli"},
		{LAddr: "::1", LPort: 40000, RAddr: "::1", RPort: 6379},
		{LAddr: "0.0.0.0", LPort: 40000, RAddr: "0.0.0.0", RPort: 1},
		{LAddr: "10.0.0.5", LPort: 40000, RAddr: "10.0.0.5", RPort: 8080},
		{LAddr: "10.0.0.5", LPort: 40000, RAddr: "10.0.0.9", RPort: 0},
		{LAddr: "10.0.0.5", LPort: 40000, RAddr: "not-an-ip", RPort: 80},
	}
	got := buildConnections(rows, map[int]bool{22: true})
	want := &ConnectionStats{Total: 6, Peers: []ConnectionPeer{
		{Proto: "tcp", RAddr: "93.184.216.34", RPort: 443, LPort: 40001, Comm: "curl", Exe: "/usr/bin/curl", Count: 2},
		{Proto: "tcp", RAddr: "198.51.100.7", RPort: 5432, LPort: 50001, Count: 1},
		{Proto: "tcp6", RAddr: "2001:db8::1", RPort: 8443, LPort: 50000, Comm: "app", Count: 1},
		{Proto: "tcp", RAddr: "203.0.113.9", RPort: 50999, LPort: 22, Comm: "sshd", Exe: "/usr/sbin/sshd", Count: 2},
	}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got  %+v\nwant %+v", got, want)
	}

	// The order rows arrive in does not change the payload (it is hashed).
	rev := make([]connRow, len(rows))
	for i, r := range rows {
		rev[len(rows)-1-i] = r
	}
	if again := buildConnections(rev, map[int]bool{22: true}); !reflect.DeepEqual(again, want) {
		t.Fatalf("reversed input changed the result: %+v", again)
	}
}

func TestBuildConnectionsEmptyAndCap(t *testing.T) {
	if got := buildConnections(nil, nil); got.Peers == nil || len(got.Peers) != 0 || got.Total != 0 || got.Truncated {
		t.Fatalf("empty: %+v", got)
	}
	var rows []connRow
	// Inbound clients are cut before outbound destinations.
	for i := range maxPeers {
		rows = append(rows, connRow{LAddr: "10.0.0.5", LPort: 443, RAddr: fmt.Sprintf("203.0.%d.%d", i/250, i%250+1), RPort: 50000, Comm: "nginx"})
	}
	for i := range 10 {
		rows = append(rows, connRow{LAddr: "10.0.0.5", LPort: 40000 + i, RAddr: "192.0.2.1", RPort: 1000 + i, Comm: "agent"})
	}
	got := buildConnections(rows, map[int]bool{443: true})
	if !got.Truncated || len(got.Peers) != maxPeers || got.Total != maxPeers+10 {
		t.Fatalf("cap: truncated=%v peers=%d total=%d", got.Truncated, len(got.Peers), got.Total)
	}
	for i := range 10 {
		if p := got.Peers[i]; p.Comm != "agent" || p.RPort != 1000+i {
			t.Fatalf("peer %d = %+v, want the outbound agent connections first", i, p)
		}
	}
}

func TestParseSockstatConns(t *testing.T) {
	in := `USER     COMMAND    PID   FD  PROTO  LOCAL ADDRESS         FOREIGN ADDRESS       PATH STATE   CONN STATE
root     sshd         812 4   tcp4   *:22                  *:*                                LISTEN
root     sshd         812 5   tcp6   *:22                  *:*                                LISTEN
root     sshd        1201 6   tcp4   10.0.0.5:22           203.0.113.9:51000                  ESTABLISHED
alice    sshd        1203 6   tcp4   10.0.0.5:22           203.0.113.9:51000                  ESTABLISHED
www      my daemon    901 9   tcp6   [2001:db8::5]:443     [2001:db8::1]:50123                ESTABLISHED
www      nginx        902 9   tcp4   10.0.0.5:44000        198.51.100.7:5432                  TIME_WAIT
?        ?          ?     ?   tcp4   10.0.0.5:2049         10.0.0.9:700                       ESTABLISHED
root     ntpd         600 21  udp4   *:123                 *:*
garbage
`
	got, err := parseSockstatConns(strings.NewReader(in))
	if err != nil {
		t.Fatal(err)
	}
	want := []sockstatConn{
		{row: connRow{LAddr: "0.0.0.0", LPort: 22, Comm: "sshd"}, pid: 812, listen: true},
		{row: connRow{LAddr: "::", LPort: 22, Comm: "sshd"}, pid: 812, listen: true},
		{row: connRow{LAddr: "10.0.0.5", LPort: 22, RAddr: "203.0.113.9", RPort: 51000, Comm: "sshd"}, pid: 1201},
		{row: connRow{LAddr: "2001:db8::5", LPort: 443, RAddr: "2001:db8::1", RPort: 50123, Comm: "my daemon"}, pid: 901},
		{row: connRow{LAddr: "10.0.0.5", LPort: 2049, RAddr: "10.0.0.9", RPort: 700}},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got  %+v\nwant %+v", got, want)
	}
}

func TestParseSockstatConnsWithoutState(t *testing.T) {
	// sockstat without -s: a socket with a foreign port is connected.
	in := `USER     COMMAND    PID   FD  PROTO  LOCAL ADDRESS         FOREIGN ADDRESS
root     sshd         812 4   tcp4   *:22                  *:*
root     sshd        1201 6   tcp4   10.0.0.5:22           203.0.113.9:51000
`
	got, err := parseSockstatConns(strings.NewReader(in))
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || !got[0].listen || got[1].listen || got[1].row.RPort != 51000 || got[1].pid != 1201 {
		t.Fatalf("got %+v", got)
	}
}

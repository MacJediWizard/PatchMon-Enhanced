//go:build linux

package security

import (
	"context"
	"reflect"
	"strings"
	"testing"
)

func TestParseTCPConns(t *testing.T) {
	conns, listen, err := parseTCPConns(strings.NewReader(tcpFixture))
	if err != nil {
		t.Fatal(err)
	}
	if want := []int{22, 3306, 8080}; !reflect.DeepEqual(listen, want) {
		t.Errorf("listening ports = %v, want %v", listen, want)
	}
	want := []tcpSock{{laddr: "10.0.2.15", lport: 22, raddr: "10.0.2.2", rport: 53698, inode: "3333"}}
	if !reflect.DeepEqual(conns, want) {
		t.Errorf("connections = %+v, want %+v", conns, want)
	}
}

func TestProcHostConnections(t *testing.T) {
	root := treeRoot(t, []fakeProc{
		{pid: 100, ppid: 1, comm: "sshd", state: "S", start: 1, exe: "/usr/sbin/sshd", uid: "0"},
		{pid: 200, ppid: 1, comm: "curl", state: "S", start: 1, exe: "/home/alice/bin/curl", uid: "1000"},
	})
	write(t, root, "/proc/net/tcp", `  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1111 1 0000000000000000 100 0 0 10 0
   1: 0F02000A:0016 0900710B:C738 01 00000000:00000000 02:000AE6B5 00000000     0        0 3333 4 0000000000000000 20 4 29 10 -1
   2: 0F02000A:9C40 22D8B85D:01BB 01 00000000:00000000 02:000AE6B5 00000000  1000        0 4444 4 0000000000000000 20 4 29 10 -1
   3: 0100007F:9C41 0100007F:18EB 01 00000000:00000000 02:000AE6B5 00000000  1000        0 5555 4 0000000000000000 20 4 29 10 -1
   4: 0F02000A:9C42 0A00000A:0050 01 00000000:00000000 02:000AE6B5 00000000  1000        0 6666 4 0000000000000000 20 4 29 10 -1
`, 0o444)
	link(t, root, "/proc/100/fd/3", "socket:[1111]")
	link(t, root, "/proc/100/fd/4", "socket:[3333]")
	link(t, root, "/proc/200/fd/5", "socket:[4444]")
	link(t, root, "/proc/200/fd/6", "/dev/null")
	h := newProcHost(root, nil, nil, "")
	salt := []byte("s")
	r := h.Collect(context.Background(), Connections, Env{Salt: salt})
	if r.Status != StatusOK || !r.Hashed {
		t.Fatalf("got %s %q hashed=%v", r.Status, r.Reason, r.Hashed)
	}
	want := &ConnectionStats{Total: 3, Peers: []ConnectionPeer{
		{Proto: "tcp", RAddr: "10.0.0.10", RPort: 80, LPort: 40002, Count: 1}, // inode not held by a visible process
		{Proto: "tcp", RAddr: "93.184.216.34", RPort: 443, LPort: 40000, Comm: "curl", Exe: aliasHome("/home/alice/bin/curl", salt), Count: 1},
		{Proto: "tcp", RAddr: "11.113.0.9", RPort: 51000, LPort: 22, Comm: "sshd", Exe: "/usr/sbin/sshd", Count: 1},
	}}
	if got := r.Data.(*ConnectionStats); !reflect.DeepEqual(got, want) {
		t.Fatalf("got  %+v\nwant %+v", got, want)
	}
	if strings.Contains(want.Peers[1].Exe, "alice") {
		t.Errorf("home directory name sent: %q", want.Peers[1].Exe)
	}
}

func TestConnectionPeerCarriesPkg(t *testing.T) {
	root := treeRoot(t, []fakeProc{
		{pid: 200, ppid: 1, comm: "curl", state: "S", start: 1, exe: "/usr/bin/curl", uid: "0"},
		{pid: 300, ppid: 1, comm: "tool", state: "S", start: 1, exe: "/opt/tool", uid: "0"},
	})
	write(t, root, "/proc/net/tcp", `  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 0F02000A:9C40 22D8B85D:01BB 01 00000000:00000000 02:000AE6B5 00000000     0        0 4444 4 0000000000000000 20 4 29 10 -1
   1: 0F02000A:9C41 22D8B85D:01BB 01 00000000:00000000 02:000AE6B5 00000000     0        0 4445 4 0000000000000000 20 4 29 10 -1
   2: 0F02000A:9C42 22D8B85D:0050 01 00000000:00000000 02:000AE6B5 00000000     0        0 5555 4 0000000000000000 20 4 29 10 -1
`, 0o444)
	link(t, root, "/proc/200/fd/5", "socket:[4444]")
	link(t, root, "/proc/200/fd/6", "socket:[4445]")
	link(t, root, "/proc/300/fd/5", "socket:[5555]")
	db := &fakePkgDB{owners: map[string]string{"/usr/bin/curl": "curl"}}
	h := newProcHost(root, db, nil, "")
	r := h.Collect(context.Background(), Connections, Env{Salt: []byte("s")})
	if r.Status != StatusOK {
		t.Fatalf("got %s %q", r.Status, r.Reason)
	}
	want := []ConnectionPeer{
		{Proto: "tcp", RAddr: "93.184.216.34", RPort: 443, LPort: 40000, Comm: "curl", Exe: "/usr/bin/curl", Pkg: "curl", Count: 2},
		{Proto: "tcp", RAddr: "93.184.216.34", RPort: 80, LPort: 40002, Comm: "tool", Exe: "/opt/tool", Count: 1}, // no package owns it
	}
	if got := r.Data.(*ConnectionStats).Peers; !reflect.DeepEqual(got, want) {
		t.Fatalf("got  %+v\nwant %+v", got, want)
	}
	// The owner of each program is looked up once and cached.
	calls := db.ownerCalls
	if calls != 2 {
		t.Errorf("owner lookups = %d, want 2", calls)
	}
	h.Collect(context.Background(), Connections, Env{Salt: []byte("s")})
	if db.ownerCalls != calls {
		t.Errorf("owner lookups repeated: %d -> %d", calls, db.ownerCalls)
	}
}

func TestProcHostConnectionsNoProc(t *testing.T) {
	h := newProcHost(t.TempDir(), nil, nil, "")
	if r := h.Collect(context.Background(), Connections, Env{}); r.Status != StatusError || r.Reason == "" {
		t.Fatalf("got %s %q, want an error", r.Status, r.Reason)
	}
}

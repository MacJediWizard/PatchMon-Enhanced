package security

import (
	"encoding/binary"
	"reflect"
	"strings"
	"testing"
)

func TestParseSockstat(t *testing.T) {
	in := `USER     COMMAND    PID   FD  PROTO  LOCAL ADDRESS         FOREIGN ADDRESS
root     sshd         812 4   tcp6   *:22                  *:*
root     sshd         812 5   tcp4   *:22                  *:*
root     sendmail     700 3   tcp4   127.0.0.1:25          *:*
unbound  unbound      650 3   udp6   ::1:53                *:*
unbound  unbound      650 4   udp4   [::ffff:127.0.0.1]:53 *:*
www      my daemon    901 6   tcp46  *:8080                *:*
root     ntpd         600 21  udp6   fe80::1%lo0:123       *:*
root     syslogd      500 6   udp4   *:*                   *:*
?        ?          ?     ?  tcp4   *:2049                *:*
root     sctpd        400 3   sctp4  *:9899                *:*
garbage
`
	rows, err := parseSockstat(strings.NewReader(in))
	if err != nil {
		t.Fatal(err)
	}
	want := []sockstatRow{
		{Listener{Proto: "tcp", Addr: "::", Port: 22, Proc: "sshd"}, 812},
		{Listener{Proto: "tcp", Addr: "0.0.0.0", Port: 22, Proc: "sshd"}, 812},
		{Listener{Proto: "tcp", Addr: "127.0.0.1", Port: 25, Proc: "sendmail"}, 700},
		{Listener{Proto: "udp", Addr: "::1", Port: 53, Proc: "unbound"}, 650},
		{Listener{Proto: "udp", Addr: "127.0.0.1", Port: 53, Proc: "unbound"}, 650},
		{Listener{Proto: "tcp", Addr: "::", Port: 8080, Proc: "my daemon"}, 901},
		{Listener{Proto: "udp", Addr: "fe80::1", Port: 123, Proc: "ntpd"}, 600},
		{Listener{Proto: "tcp", Addr: "0.0.0.0", Port: 2049}, 0},
	}
	if len(rows) != len(want) {
		t.Fatalf("got %d rows %+v, want %d", len(rows), rows, len(want))
	}
	for i := range want {
		if !reflect.DeepEqual(rows[i], want[i]) {
			t.Errorf("row %d: %+v, want %+v", i, rows[i], want[i])
		}
	}
}

func TestPkgName(t *testing.T) {
	for in, want := range map[string]string{
		"bash-5.2.37": "bash", "py311-requests-2.32.3_1": "py311-requests", "openssh-portable-9.9.p1,1": "openssh-portable",
		"FreeBSD-ssh-15.0": "FreeBSD-ssh", "": "", "noversion": "", "bad\nname-1": "",
	} {
		if got := pkgName(in); got != want {
			t.Errorf("pkgName(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestCountKinfoFiles(t *testing.T) {
	rec := func(size int, fd int32) []byte {
		b := make([]byte, size)
		binary.LittleEndian.PutUint32(b, uint32(size))
		binary.LittleEndian.PutUint32(b[8:], uint32(fd))
		return b
	}
	var buf []byte
	for _, r := range []struct {
		size int
		fd   int32
	}{{24, -5}, {24, -1}, {16, -2}, {40, 0}, {32, 1}, {48, 2}, {24, 1022}} {
		buf = append(buf, rec(r.size, r.fd)...)
	}
	if n, ok := countKinfoFiles(buf, binary.LittleEndian); !ok || n != 4 {
		t.Fatalf("got %d %v, want 4", n, ok)
	}
	if n, ok := countKinfoFiles(nil, binary.LittleEndian); !ok || n != 0 {
		t.Fatalf("empty: %d %v", n, ok)
	}
	for name, bad := range map[string][]byte{
		"short":    buf[:30],
		"zero":     make([]byte, 16),
		"tail":     append(rec(16, 0), 1, 2, 3),
		"oversize": append(rec(16, 0)[:0:0], rec(64, 0)[:20]...),
	} {
		if _, ok := countKinfoFiles(bad, binary.LittleEndian); ok {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestParsePkgWhich(t *testing.T) {
	out := "/usr/local/bin/sudo was installed by package sudo-1.9.15p5\n" +
		"/usr/local/bin/mine was not found in the database\n" +
		"/etc/unasked was installed by package base-1\n"
	got := parsePkgWhich(out, []string{"/usr/local/bin/sudo", "/usr/local/bin/mine", "/usr/local/bin/silent"})
	want := map[string]string{"/usr/local/bin/sudo": "sudo", "/usr/local/bin/mine": ""}
	if len(got) != len(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	for p, pkg := range want {
		if v, ok := got[p]; !ok || v != pkg {
			t.Errorf("%s = %q (%v), want %q", p, v, ok, pkg)
		}
	}
}

func TestFreeBSDProcState(t *testing.T) {
	for _, c := range []struct {
		stat int64
		disk bool
		want string
	}{
		{1, false, ""}, {sRun, false, "R"}, {sSleep, false, "S"}, {sSleep, true, "D"},
		{sStop, false, "T"}, {sZomb, false, "Z"}, {sWait, false, "W"}, {sLock, false, "L"}, {99, false, ""},
	} {
		if got := freebsdProcState(c.stat, c.disk); got != c.want {
			t.Errorf("freebsdProcState(%d, %v) = %q, want %q", c.stat, c.disk, got, c.want)
		}
	}
}

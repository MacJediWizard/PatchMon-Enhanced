//go:build linux

package security

import (
	"encoding/json"
	"reflect"
	"strconv"
	"strings"
	"testing"
)

// macFixture holds SELinux and AppArmor denials as auditd writes them, as
// the kernel journal carries them, and lines that are not denials.
const macFixture = `type=AVC msg=audit(1700000000.100:200): apparmor="DENIED" operation="open" class="file" profile="/usr/sbin/cupsd" name="/home/alice/secret.txt" pid=1234 comm="cupsd" requested_mask="r" denied_mask="r" fsuid=0 ouid=1000
type=SYSCALL msg=audit(1700000000.100:200): arch=c000003e syscall=257 success=no exit=-13 a0=ffffff9c items=1 ppid=1 pid=1234 auid=4294967295 uid=0 gid=0 euid=0 comm="cupsd" exe="/usr/sbin/cupsd" subj=/usr/sbin/cupsd key=(null)
type=PROCTITLE msg=audit(1700000000.100:200): proctitle=2F7573722F7362696E2F6375707364002D6C
type=AVC msg=audit(1700000000.200:201): apparmor="DENIED" operation="open" class="file" profile="/usr/sbin/cupsd" name="/home/alice/secret.txt" pid=1234 comm="cupsd" requested_mask="r" denied_mask="r" fsuid=0 ouid=1000
type=SYSCALL msg=audit(1700000000.200:201): arch=c000003e syscall=257 success=no exit=-13 comm="cupsd" exe="/usr/sbin/cupsd" key=(null)
type=APPARMOR_DENIED msg=audit(1700000001.000:202): apparmor="DENIED" operation="mkdir" profile="/usr/bin/evince" name="/home/bob/.cache/x/" pid=77 comm=6576696E6365 requested_mask="c" denied_mask="c" fsuid=1000 ouid=1000
type=EOE msg=audit(1700000001.000:202):
type=AVC msg=audit(1700000002.000:300): avc:  denied  { read write } for  pid=555 comm="httpd" path="/var/www/html/index.html" dev="dm-0" ino=123 scontext=system_u:system_r:httpd_t:s0 tcontext=unconfined_u:object_r:user_home_t:s0 tclass=file permissive=0
type=SYSCALL msg=audit(1700000002.000:300): arch=c000003e syscall=257 success=no exit=-13 comm="httpd" exe="/usr/sbin/httpd" subj=system_u:system_r:httpd_t:s0 key=(null)
type=AVC msg=audit(1700000003.000:301): avc:  denied  { search } for  pid=556 comm="httpd" name="alice" dev="dm-0" ino=5 scontext=system_u:system_r:httpd_t:s0 tcontext=unconfined_u:object_r:user_home_dir_t:s0 tclass=dir permissive=0
type=SYSCALL msg=audit(1700000003.000:301): arch=c000003e syscall=4 success=no exit=-13 comm="httpd" exe="/home/alice/bin/httpd" key=(null)
type=USER_AVC msg=audit(1700000004.000:302): pid=1 uid=0 auid=4294967295 ses=4294967295 subj=system_u:system_r:init_t:s0 msg='avc:  denied  { status } for auid=n/a uid=0 gid=0 cmdline="" scontext=system_u:system_r:foo_t:s0 tcontext=system_u:system_r:init_t:s0 tclass=system exe="/usr/lib/systemd/systemd" sauid=0 hostname=? addr=? terminal=?'
type=USER_AVC msg=audit(1700000005.000:303): pid=800 uid=103 auid=4294967295 ses=4294967295 subj=unconfined msg='apparmor="DENIED" operation="dbus_method_call"  bus="system" path="/org/freedesktop/hostname1" interface="org.freedesktop.DBus.Properties" member="GetAll" mask="send" name=":1.2" pid=1234 label="snap.foo.bar" peer_pid=1 peer_label="unconfined"  exe="/usr/bin/dbus-daemon" sauid=103 hostname=? addr=? terminal=?'
type=AVC msg=audit(1700000006.000:304): apparmor="ALLOWED" operation="open" profile="/usr/bin/x" name="/etc/hosts" pid=1 comm="x" requested_mask="r" denied_mask="r"
type=AVC msg=audit(1700000006.000:305): avc:  granted  { setenforce } for  pid=1 comm="setenforce" scontext=a:b:c_t:s0 tcontext=a:b:d_t:s0 tclass=security
type=SYSCALL msg=audit(1700000006.000:306): arch=c000003e syscall=59 success=yes exit=0 comm="ls" exe="/usr/bin/ls" key=(null)
`

// journalFixture is the same kind of denial as the kernel logs it when
// auditd is not running: no SYSCALL record follows.
const journalFixture = `audit: type=1400 audit(1700000010.000:400): apparmor="DENIED" operation="capable" class="cap" profile="snap.foo.bar" pid=99 comm="foo" capability=12  capname="net_admin"
audit: type=1400 audit(1700000011.000:401): apparmor="DENIED" operation="create" class="net" profile="/usr/sbin/ntpd" pid=98 comm="ntpd" family="inet6" sock_type="dgram" protocol=17 requested_mask="create" denied_mask="create"
audit: type=1400 audit(1700000012.000:402): apparmor="DENIED" operation="signal" class="signal" profile="/usr/bin/man" pid=97 comm="man" requested_mask="send" denied_mask="send" signal=term peer="unconfined"
some unrelated kernel message
`

func tallyLines(salt []byte, text string) *macTally {
	t := newMACTally(salt)
	for line := range strings.Lines(text) {
		t.line(strings.TrimSuffix(line, "\n"))
	}
	return t
}

func TestMACTallyAuditLog(t *testing.T) {
	salt := []byte("salt")
	got := tallyLines(salt, macFixture).stats(lsmAppArmor, "enforcing")
	alice, bob := HashUser(salt, "alice"), HashUser(salt, "bob")
	want := MACDenialStats{LSM: lsmAppArmor, Mode: "enforcing", Total: 7, Denials: []MACDenial{
		{LSM: lsmAppArmor, Profile: "/usr/sbin/cupsd", Op: "open", Class: "file", Denied: "r", Comm: "cupsd",
			Exe: "/usr/sbin/cupsd", Target: "/home/" + alice + "/secret.txt", Count: 2},
		{LSM: lsmAppArmor, Profile: "/usr/bin/evince", Op: "mkdir", Class: "file", Denied: "c", Comm: "evince",
			Target: "/home/" + bob + "/.cache/x/", Count: 1},
		{LSM: lsmAppArmor, Profile: "snap.foo.bar", Op: "dbus_method_call", Class: "dbus", Denied: "send",
			Exe: "/usr/bin/dbus-daemon", Target: "unconfined", Count: 1},
		{LSM: lsmSELinux, Profile: "foo_t", Op: "status", Class: "system", Denied: "status",
			Exe: "/usr/lib/systemd/systemd", Target: "init_t", Count: 1},
		{LSM: lsmSELinux, Profile: "httpd_t", Op: "read write", Class: "file", Denied: "read write", Comm: "httpd",
			Exe: "/usr/sbin/httpd", Target: "/var/www/html/index.html", Count: 1},
		{LSM: lsmSELinux, Profile: "httpd_t", Op: "search", Class: "dir", Denied: "search", Comm: "httpd",
			Exe: "/home/" + alice + "/bin/httpd", Target: "user_home_dir_t", Count: 1},
	}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got  %+v\nwant %+v", got, want)
	}
	b, _ := json.Marshal(got)
	for _, name := range []string{"alice", "bob"} {
		if strings.Contains(string(b), name) {
			t.Errorf("user name %q in payload: %s", name, b)
		}
	}
}

func TestMACTallyJournal(t *testing.T) {
	got := tallyLines(nil, journalFixture).stats(lsmAppArmor, "complain")
	want := MACDenialStats{LSM: lsmAppArmor, Mode: "complain", Total: 3, Denials: []MACDenial{
		{LSM: lsmAppArmor, Profile: "/usr/bin/man", Op: "signal", Class: "signal", Denied: "send", Comm: "man", Target: "unconfined", Count: 1},
		{LSM: lsmAppArmor, Profile: "/usr/sbin/ntpd", Op: "create", Class: "net", Denied: "create", Comm: "ntpd", Target: "inet6 dgram", Count: 1},
		{LSM: lsmAppArmor, Profile: "snap.foo.bar", Op: "capable", Class: "cap", Denied: "net_admin", Comm: "foo", Target: "net_admin", Count: 1},
	}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got  %+v\nwant %+v", got, want)
	}
}

func TestMACTallyNoSaltAliasesHome(t *testing.T) {
	got := tallyLines(nil, macFixture).stats(lsmAppArmor, "enforcing")
	b, _ := json.Marshal(got)
	if strings.Contains(string(b), "alice") || !strings.Contains(string(b), "/home/~/secret.txt") {
		t.Errorf("home not aliased: %s", b)
	}
}

func TestMACTallyTruncates(t *testing.T) {
	m := newMACTally(nil)
	for i := range macGroupLimit + 10 {
		// One denial per profile; profile 0 is denied three times.
		n := 1
		if i == 0 {
			n = 3
		}
		for range n {
			m.line(`audit: type=1400 audit(1.0:` + strconv.Itoa(i) + `): apparmor="DENIED" operation="open" class="file" profile="p` +
				strconv.Itoa(1000+i) + `" name="/etc/x" comm="c" denied_mask="r"`)
		}
	}
	got := m.stats(lsmAppArmor, "enforcing")
	if got.Total != macGroupLimit+12 || len(got.Denials) != macGroupLimit || !got.Truncated {
		t.Fatalf("total %d groups %d truncated %v", got.Total, len(got.Denials), got.Truncated)
	}
	if got.Denials[0].Profile != "p1000" || got.Denials[0].Count != 3 {
		t.Errorf("most frequent not first: %+v", got.Denials[0])
	}
}

func TestMACTallyEmpty(t *testing.T) {
	got := newMACTally(nil).stats(lsmNone, "")
	b, _ := json.Marshal(got)
	if string(b) != `{"lsm":"none","mode":"","total":0,"denials":[],"truncated":false}` {
		t.Errorf("%s", b)
	}
}

func TestMACTallyPendingBounded(t *testing.T) {
	m := newMACTally(nil)
	for i := range macPendingLimit * 3 {
		m.line(`type=AVC msg=audit(1.0:` + strconv.Itoa(i) + `): apparmor="DENIED" operation="open" profile="p" name="/etc/x" comm="c" denied_mask="r"`)
		if len(m.pending) > macPendingLimit {
			t.Fatalf("pending grew to %d", len(m.pending))
		}
	}
	if got := m.stats(lsmAppArmor, ""); got.Total != macPendingLimit*3 || len(got.Denials) != 1 || got.Denials[0].Count != macPendingLimit*3 {
		t.Errorf("%+v", got)
	}
}

func TestAuditSerial(t *testing.T) {
	for in, want := range map[string]string{
		"type=AVC msg=audit(1700000000.100:200): x": "200",
		"audit: type=1400 audit(1.5:7): x":          "7",
		"audit(1.5): x":                             "",
		"audit(1.5:x7): x":                          "",
		"no serial":                                 "",
	} {
		if got := auditSerial(in); got != want {
			t.Errorf("auditSerial(%q) = %q, want %q", in, got, want)
		}
	}
}

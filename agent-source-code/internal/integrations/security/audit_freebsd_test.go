//go:build freebsd

package security

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

// BSM token builders for tests. All integers are big-endian.

func be16(b []byte, v int) []byte    { return binary.BigEndian.AppendUint16(b, uint16(v)) }
func be32(b []byte, v uint32) []byte { return binary.BigEndian.AppendUint32(b, v) }

func tokPath(p string) []byte {
	b := be16([]byte{0x23}, len(p)+1)
	return append(append(b, p...), 0)
}

// tokSubject32: auid, euid, egid, ruid, rgid, pid, sid, port, IPv4 address.
func tokSubject32(auid, ruid, pid uint32) []byte {
	b := []byte{0x24}
	for _, v := range []uint32{auid, ruid, 0, ruid, 0, pid, pid, 0, 0} {
		b = be32(b, v)
	}
	return b
}

// tokSubject32Ex: the same IDs and port, an address type and an IPv6
// address.
func tokSubject32Ex(auid, ruid, pid uint32) []byte {
	b := []byte{0x7a}
	for _, v := range []uint32{auid, ruid, 0, ruid, 0, pid, pid, 0, 16} {
		b = be32(b, v)
	}
	return append(b, make([]byte, 16)...)
}

func tokReturn32(status byte) []byte { return be32([]byte{0x27, status}, 0) }

func tokArgs(args ...string) []byte {
	b := be32([]byte{0x3c}, uint32(len(args)))
	for _, a := range args {
		b = append(append(b, a...), 0)
	}
	return b
}

func tokAttr32() []byte { return append([]byte{0x3e}, make([]byte, 28)...) }

func tokText(s string) []byte {
	b := be16([]byte{0x28}, len(s)+1)
	return append(append(b, s...), 0)
}

func tokData(items ...uint32) []byte {
	b := []byte{0x21, 0, 2, byte(len(items))} // print format, 4-byte units, count
	for _, v := range items {
		b = be32(b, v)
	}
	return b
}

func tokFile(name string) []byte {
	b := be32(be32([]byte{0x11}, 1777636800), 0)
	b = be16(b, len(name)+1)
	return append(append(b, name...), 0)
}

// bsmRec builds a record with a header32 (hdr 0x14) or header64_ex (0x79)
// header, the tokens, and a trailer.
func bsmRec(hdr byte, event uint16, toks ...[]byte) []byte {
	var h []byte
	switch hdr {
	case 0x14:
		h = be32(be32(be16(be16([]byte{0x14, 0, 0, 0, 0, 11}, int(event)), 0), 1777636800), 0)
	case 0x79:
		h = be16(be16([]byte{0x79, 0, 0, 0, 0, 11}, int(event)), 0)
		h = be32(be32(h, 4), 0x0a000005) // IPv4 host address
		h = binary.BigEndian.AppendUint64(binary.BigEndian.AppendUint64(h, 1777636800), 0)
	}
	body := bytes.Join(toks, nil)
	total := len(h) + len(body) + 7
	binary.BigEndian.PutUint32(h[1:5], uint32(total))
	rec := append(h, body...)
	return be32(be16(append(rec, 0x13), 0xb105), uint32(total))
}

// runRec is an execve record: successful when status is 0.
func runRec(prog string, auid, ruid, pid uint32, status byte, args ...string) []byte {
	return bsmRec(0x14, aueExecve, tokArgs(args...), tokPath(prog), tokAttr32(), tokSubject32(auid, ruid, pid), tokReturn32(status))
}

const (
	evOpenRead  = 72
	evOpenWrite = 75
	evRename    = 42
	evChmod     = 10
	evFchmodW   = 999 // in fm and fw: a write
)

const testAuditEvent = `# audit_event fixture
7:AUE_EXEC:exec:pc,ex
23:AUE_EXECVE:execve:pc,ex
42:AUE_RENAME:rename:fc,fd
72:AUE_OPEN_R:open - read:fr
75:AUE_OPEN_W:open - write:fw
10:AUE_CHMOD:chmod(2):fm
999:AUE_TEST_FMFW:test:fm,fw
bogus line
`

func TestParseAuditControl(t *testing.T) {
	ctl := parseAuditControl(strings.NewReader("#\ndir:/var/audit/x/\ndir:/second\nflags:lo,+ex, -fw ,^fm\nnaflags:lo\npolicy:cnt\n"))
	if ctl.dir != "/var/audit/x" {
		t.Errorf("dir = %q", ctl.dir)
	}
	if !ctl.covers(Privesc) || !ctl.covers(TmpExec) || ctl.covers(FileAccess) {
		t.Errorf("covers wrong for flags %v", ctl.flags)
	}
	if c := parseAuditControl(strings.NewReader("flags:all\n")); c.dir != bsmDefaultDir || !c.covers(FileAccess) || !c.covers(Privesc) {
		t.Errorf("flags:all: %+v", c)
	}
	if c := parseAuditControl(strings.NewReader("flags:lo,aa\n")); c.covers(Privesc) || c.covers(FileAccess) {
		t.Errorf("default flags cover the checks: %+v", c)
	}
	// naflags covers processes without a login (daemons).
	if c := parseAuditControl(strings.NewReader("flags:lo\nnaflags:lo,ex,fm\n")); !c.covers(Privesc) || !c.covers(FileAccess) {
		t.Errorf("naflags ignored: %+v", c)
	}
}

func TestParseEventClasses(t *testing.T) {
	got := parseEventClasses(strings.NewReader(testAuditEvent))
	want := map[uint16]string{evRename: OpWrite, evOpenWrite: OpWrite, evChmod: OpAttr, evFchmodW: OpWrite}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}

func TestParseBSMRecord(t *testing.T) {
	rec := runRec("/usr/local/bin/sudo", 1001, 1001, 300, 0, "sudo", "-S", "hunter2")
	if n, _ := bsmRecordLen(rec); n != len(rec) {
		t.Fatalf("record length %d, want %d", n, len(rec))
	}
	r, ok := parseBSMRecord(rec)
	want := bsmRecord{event: aueExecve, paths: []string{"/usr/local/bin/sudo"}, subject: true, auid: 1001, ruid: 1001, pid: 300, returned: true, success: true}
	if !ok || !reflect.DeepEqual(r, want) {
		t.Fatalf("got %+v %v, want %+v", r, ok, want)
	}

	// header64_ex with text, arbitrary data and an extended subject.
	rec = bsmRec(0x79, aueExecve, tokText("note"), tokData(1, 2), tokPath("/usr/bin/su"), tokSubject32Ex(bsmUnsetAUID, 0, 7), tokReturn32(1))
	r, ok = parseBSMRecord(rec)
	if !ok || len(r.paths) != 1 || r.paths[0] != "/usr/bin/su" || !r.subject || r.auid != bsmUnsetAUID || r.pid != 7 || !r.returned || r.success {
		t.Fatalf("header64_ex: %+v %v", r, ok)
	}

	// An unknown token ends the walk; what came before it is kept.
	rec = bsmRec(0x14, evOpenWrite, tokPath("/etc/passwd"), []byte{0xee, 1, 2, 3}, tokSubject32(0, 0, 1))
	if r, ok = parseBSMRecord(rec); !ok || len(r.paths) != 1 || r.subject {
		t.Fatalf("unknown token: %+v %v", r, ok)
	}

	// A token whose length runs past the record.
	rec = bsmRec(0x14, evOpenWrite, tokSubject32(0, 0, 1), []byte{0x23, 0xff, 0xff, 'x'})
	if r, ok = parseBSMRecord(rec); !ok || !r.subject || len(r.paths) != 0 {
		t.Fatalf("cut token: %+v %v", r, ok)
	}

	if _, ok := parseBSMRecord(tokFile("x")); ok {
		t.Fatal("a file token parsed as a record")
	}
}

func TestBSMRecordLen(t *testing.T) {
	rec := runRec("/bin/sh", 0, 0, 1, 0)
	if n, need := bsmRecordLen(rec[:3]); n != 0 || need != 5 {
		t.Errorf("short header: %d %d", n, need)
	}
	if n, need := bsmRecordLen(rec[:10]); n != 0 || need != len(rec) {
		t.Errorf("partial record: %d %d", n, need)
	}
	f := tokFile("20260501120000.not_terminated")
	if n, _ := bsmRecordLen(f); n != len(f) {
		t.Errorf("file token: %d, want %d", n, len(f))
	}
	if n, _ := bsmRecordLen([]byte{0x42, 0, 0}); n != -1 {
		t.Errorf("garbage: %d", n)
	}
	if n, _ := bsmRecordLen([]byte{0x14, 0xff, 0xff, 0xff, 0xff}); n != -1 {
		t.Errorf("huge length: %d", n)
	}
}

func TestScanBSM(t *testing.T) {
	a := runRec("/bin/sh", 0, 0, 1, 0)
	b := runRec("/bin/ls", 0, 0, 2, 0)
	trail := append(append(tokFile("x"), a...), b...)
	count := func(data []byte, off, budget int64, current bool) (int, int64, bool) {
		n := 0
		next, stop, err := scanBSM(bytes.NewReader(data), int64(len(data)), off, &budget, current, func([]byte) { n++ })
		if err != nil {
			t.Fatal(err)
		}
		return n, next, stop
	}
	if n, next, stop := count(trail, 0, 1<<20, true); n != 3 || next != int64(len(trail)) || stop {
		t.Errorf("whole: %d %d %v", n, next, stop)
	}
	// A record auditd is still writing: the current trail resumes at its
	// start; a rotated trail is skipped to its end.
	cut := trail[:len(trail)-5]
	if n, next, stop := count(cut, 0, 1<<20, true); n != 2 || next != int64(len(trail)-len(b)) || !stop {
		t.Errorf("partial current: %d %d %v", n, next, stop)
	}
	if n, next, stop := count(cut, 0, 1<<20, false); n != 2 || next != int64(len(cut)) || stop {
		t.Errorf("partial rotated: %d %d %v", n, next, stop)
	}
	// The budget stops at a record boundary.
	if n, next, stop := count(trail, 0, int64(len(trail)-1), true); n != 2 || next != int64(len(trail)-len(b)) || !stop {
		t.Errorf("budget: %d %d %v", n, next, stop)
	}
	// Bytes that are not a record: the rest of the file is skipped.
	bad := append(append([]byte{}, trail[:len(trail)-len(b)]...), 0x42, 1, 2, 3)
	if n, next, stop := count(bad, 0, 1<<20, true); n != 2 || next != int64(len(bad)) || stop {
		t.Errorf("garbage: %d %d %v", n, next, stop)
	}
	// Resuming in the middle.
	off := int64(len(trail) - len(b))
	if n, next, _ := count(trail, off, 1<<20, true); n != 1 || next != int64(len(trail)) {
		t.Errorf("resume: %d %d", n, next)
	}
}

// bsmFixture is a host root with FreeBSD audit configured and an empty
// current trail.
type bsmFixture struct {
	t    *testing.T
	root string
	h    *procHost
	now  time.Time
	cur  string // current trail's name
}

func newBSMFixture(t *testing.T, flags string) *bsmFixture {
	t.Helper()
	root := t.TempDir()
	f := &bsmFixture{t: t, root: root, now: time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)}
	f.write("/etc/security/audit_control", "dir:/var/audit\nflags:"+flags+"\nnaflags:lo\npolicy:cnt\n")
	f.write("/etc/security/audit_event", testAuditEvent)
	f.newTrail("20260501120000.not_terminated")
	f.h = newProcHost(root, nil, nil, t.TempDir())
	f.h.now = func() time.Time { return f.now }
	f.h.bsmRunning = func() bool { return true }
	return f
}

func (f *bsmFixture) write(p, content string) {
	f.t.Helper()
	full := filepath.Join(f.root, p)
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		f.t.Fatal(err)
	}
	if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
		f.t.Fatal(err)
	}
}

// newTrail starts a trail and points "current" at it, as auditd does.
func (f *bsmFixture) newTrail(name string) {
	f.t.Helper()
	f.write("/var/audit/"+name, string(tokFile(name)))
	cur := filepath.Join(f.root, "var/audit/current")
	_ = os.Remove(cur)
	if err := os.Symlink("/var/audit/"+name, cur); err != nil {
		f.t.Fatal(err)
	}
	f.cur = name
}

func (f *bsmFixture) appendTrail(name string, recs ...[]byte) {
	f.t.Helper()
	fh, err := os.OpenFile(filepath.Join(f.root, "var/audit", name), os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		f.t.Fatal(err)
	}
	defer func() { _ = fh.Close() }()
	if _, err := fh.Write(bytes.Join(recs, nil)); err != nil {
		f.t.Fatal(err)
	}
}

// report runs the three audit checks like one agent report and, when
// commit is set, commits them after all three ran, as the agent does once
// the server accepted the report.
func (f *bsmFixture) report(commit bool) map[string]Result {
	f.t.Helper()
	out := map[string]Result{}
	for _, c := range []string{Privesc, FileAccess, TmpExec} {
		out[c] = f.h.Collect(context.Background(), c, Env{Salt: []byte("salt")})
	}
	if commit {
		for _, r := range out {
			if r.Commit == nil {
				continue
			}
			if err := r.Commit(); err != nil {
				f.t.Fatal(err)
			}
		}
	}
	return out
}

// userHash is the pseudonym the tally sends for uid.
func userHash(salt []byte, uid uint32) string {
	if n := uidName(uid); n != "" {
		return HashUser(salt, n)
	}
	return ""
}

func TestBSMAuditChecks(t *testing.T) {
	f := newBSMFixture(t, "lo,ex,fw,fm")
	salt := []byte("salt")

	// First run: ok and empty; reading starts at the trail's end.
	f.appendTrail(f.cur, runRec("/usr/local/bin/sudo", 1001, 1001, 1, 0))
	res := f.report(true)
	for c, r := range res {
		if r.Status != StatusOK || r.Commit == nil {
			t.Fatalf("first run %s: %s %q", c, r.Status, r.Reason)
		}
	}
	if p := res[Privesc].Data.(PrivescStats); p.Count != 0 {
		t.Fatalf("first run counted old events: %+v", p)
	}

	f.write("/tmp/x.sh", "#!/bin/sh\necho hi\n")
	if err := os.Symlink(filepath.Join(f.root, "etc/security/audit_control"), filepath.Join(f.root, "tmp/link")); err != nil {
		t.Fatal(err)
	}
	f.appendTrail(f.cur,
		runRec("/usr/local/bin/sudo", 1001, 1001, 300, 0, "sudo", "-S", "hunter2"),
		runRec("/usr/local/bin/sudo", 1001, 1001, 301, 1), // failed: not counted
		bsmRec(0x79, aueExecve, tokPath("/usr/bin/su"), tokSubject32Ex(1001, 1001, 302), tokReturn32(0)),
		runRec("/tmp/x.sh", bsmUnsetAUID, 0, 303, 0, "x.sh", "--token=hunter2"),
		runRec("/tmp/link", 1001, 1001, 304, 0),
		runRec("/usr/bin/vi", 0, 0, 400, 0),
		bsmRec(0x14, evOpenWrite, tokPath("/etc/master.passwd"), tokAttr32(), tokSubject32(0, 0, 400), tokReturn32(0)),
		bsmRec(0x14, evRename, tokPath("/etc/pwd.tmp"), tokPath("/etc/master.passwd"), tokSubject32(0, 0, 400), tokReturn32(0)),
		bsmRec(0x14, evOpenRead, tokPath("/etc/master.passwd"), tokSubject32(0, 0, 400), tokReturn32(0)), // a read: not counted
		bsmRec(0x14, evOpenWrite, tokPath("/etc/hosts"), tokSubject32(0, 0, 400), tokReturn32(0)),        // not watched
		bsmRec(0x14, evOpenWrite, tokPath("/root/.ssh/authorized_keys"), tokSubject32(1001, 1001, 400), tokReturn32(1)),
		bsmRec(0x14, evOpenWrite, []byte{0xee}, tokPath("/etc/passwd")),                                          // unknown token first: no subject
		bsmRec(0x14, evChmod, tokPath("/etc/master.passwd"), tokSubject32(0, 0, 400), tokReturn32(0)),            // a watched file's mode: attr
		bsmRec(0x14, evChmod, tokPath("/usr/local/bin/tool"), tokSubject32(1001, 1001, 400), tokReturn32(0)),     // a perm change
		bsmRec(0x14, evChmod, tokPath("/usr/local/bin/tool"), tokSubject32(0, 0, 400), tokReturn32(0)),           // no login user: left out
		bsmRec(0x14, evChmod, tokPath("/usr/local/bin/tool"), tokSubject32(1001, 1001, 400), tokReturn32(1)),     // failed: left out
		bsmRec(0x14, evOpenWrite, tokPath("/usr/local/bin/tool"), tokSubject32(1001, 1001, 400), tokReturn32(0)), // a write: not a perm change
	)
	f.now = f.now.Add(5 * time.Minute)
	check := func(res map[string]Result) {
		t.Helper()
		if p := res[Privesc].Data.(PrivescStats); p != (PrivescStats{Count: 2, Sudo: 1, Su: 1}) {
			t.Errorf("privesc = %+v, want 2", p)
		}
		wantHits := []FileHit{
			{Path: "/etc/master.passwd", Exe: "/usr/bin/vi", User: userHash(salt, 0), Op: OpWrite, Count: 2},
			{Path: "/etc/master.passwd", Exe: "/usr/bin/vi", User: userHash(salt, 0), Op: OpAttr, Count: 1},
			{Path: "/root/.ssh/authorized_keys", Exe: "/usr/bin/vi", User: userHash(salt, 1001), Op: OpWrite, Count: 1},
		}
		if got := res[FileAccess].Data.(FileAccessStats).Hits; !reflect.DeepEqual(got, wantHits) {
			t.Errorf("file hits:\n got  %+v\n want %+v", got, wantHits)
		}
		wantPerm := []PermChange{{Path: "/usr/local/bin/tool", Exe: "/usr/bin/vi", User: userHash(salt, 1001), Op: OpAttr, Count: 1}}
		if got := res[FileAccess].Data.(FileAccessStats).PermChanges; !reflect.DeepEqual(got, wantPerm) {
			t.Errorf("perm changes:\n got  %+v\n want %+v", got, wantPerm)
		}
		sum := sha256.Sum256([]byte("#!/bin/sh\necho hi\n"))
		wantExecs := []TmpExecHit{
			{Path: "/tmp/link", User: userHash(salt, 1001)}, // a symlink is never followed for hashing
			{Path: "/tmp/x.sh", SHA256: hex.EncodeToString(sum[:]), User: userHash(salt, 0)},
		}
		if got := res[TmpExec].Data.(TmpExecStats).Execs; !reflect.DeepEqual(got, wantExecs) {
			t.Errorf("tmp execs:\n got  %+v\n want %+v", got, wantExecs)
		}
		for c, r := range res {
			if r.Status != StatusOK {
				t.Errorf("%s: %s %q", c, r.Status, r.Reason)
			}
			b, _ := json.Marshal(r.Data)
			if bytes.Contains(b, []byte("hunter2")) {
				t.Errorf("%s payload carries program arguments: %s", c, b)
			}
		}
	}
	check(f.report(false))
	// Not committed: the next report reads the same events again.
	check(f.report(true))
	if p := f.report(false)[Privesc].Data.(PrivescStats); p.Count != 0 {
		t.Fatalf("committed events counted again: %+v", p)
	}

	// Rotation: the rest of the renamed trail and the new one are read.
	old := f.cur
	f.appendTrail(old, runRec("/usr/local/bin/doas", 1001, 1001, 500, 0))
	if err := os.Rename(filepath.Join(f.root, "var/audit", old), filepath.Join(f.root, "var/audit/20260501120000.20260501130000")); err != nil {
		t.Fatal(err)
	}
	f.newTrail("20260501130000.not_terminated")
	f.appendTrail(f.cur, runRec("/usr/bin/su", 1001, 1001, 501, 0))
	if p := f.report(true)[Privesc].Data.(PrivescStats); p.Count != 2 {
		t.Fatalf("after rotation: %+v, want 2", p)
	}

	// A record auditd is still writing is read once it is complete.
	rec := runRec("/usr/local/bin/sudo", 1001, 1001, 600, 0)
	f.appendTrail(f.cur, rec[:20])
	if p := f.report(true)[Privesc].Data.(PrivescStats); p.Count != 0 {
		t.Fatalf("partial record counted: %+v", p)
	}
	f.appendTrail(f.cur, rec[20:])
	if p := f.report(true)[Privesc].Data.(PrivescStats); p.Count != 1 {
		t.Fatalf("completed record: %+v, want 1", p)
	}

	// After a long pause reading restarts at the end.
	f.appendTrail(f.cur, runRec("/usr/local/bin/sudo", 1001, 1001, 700, 0))
	f.now = f.now.Add(3 * time.Hour)
	if p := f.report(true)[Privesc].Data.(PrivescStats); p.Count != 0 {
		t.Fatalf("stale position resumed: %+v", p)
	}
}

func TestBSMAuditUnavailable(t *testing.T) {
	// auditd not running.
	f := newBSMFixture(t, "lo,ex,fw,fm")
	f.h.bsmRunning = func() bool { return false }
	if r := f.h.Collect(context.Background(), Privesc, Env{}); r.Status != StatusUnavailable || !strings.Contains(r.Reason, "not running") || r.Data != nil {
		t.Errorf("not running: %s %q", r.Status, r.Reason)
	}

	// Classes not enabled: the reason carries the audit_control change.
	f = newBSMFixture(t, "lo,aa")
	for _, c := range []string{Privesc, FileAccess, TmpExec} {
		r := f.h.Collect(context.Background(), c, Env{})
		if r.Status != StatusUnavailable || !strings.Contains(r.Reason, "flags:lo,ex,fw,fm") {
			t.Errorf("%s without classes: %s %q", c, r.Status, r.Reason)
		}
	}
	// ...unless records were found anyway (classes set per user in
	// audit_user).
	f.report(true)
	f.appendTrail(f.cur, runRec("/usr/bin/su", 1001, 1001, 9, 0))
	if r := f.h.Collect(context.Background(), Privesc, Env{}); r.Status != StatusOK || r.Data.(PrivescStats).Count != 1 {
		t.Errorf("records despite flags: %s %q %+v", r.Status, r.Reason, r.Data)
	}

	// No audit_control: audit is not installed.
	f = newBSMFixture(t, "lo,ex")
	if err := os.Remove(filepath.Join(f.root, "etc/security/audit_control")); err != nil {
		t.Fatal(err)
	}
	if err := os.RemoveAll(filepath.Join(f.root, "var/audit")); err != nil {
		t.Fatal(err)
	}
	if r := f.h.Collect(context.Background(), TmpExec, Env{}); r.Status != StatusUnavailable || !strings.Contains(r.Reason, "not installed") {
		t.Errorf("no audit_control: %s %q", r.Status, r.Reason)
	}

	// Running, but no trail: an error.
	f = newBSMFixture(t, "lo,ex")
	if err := os.RemoveAll(filepath.Join(f.root, "var/audit")); err != nil {
		t.Fatal(err)
	}
	if r := f.h.Collect(context.Background(), Privesc, Env{}); r.Status != StatusError || r.Reason == "" {
		t.Errorf("no trail: %s %q", r.Status, r.Reason)
	}
}

func TestTrailName(t *testing.T) {
	for name, want := range map[string]bool{
		"20260501120000.not_terminated": true,
		"20260501120000.20260501130000": true,
		"20260501120000.crash_recovery": true,
		"current":                       false,
		"2026050112000x.not_terminated": false,
		"20260501120000":                false,
	} {
		if got := trailName(name); got != want {
			t.Errorf("trailName(%q) = %v", name, got)
		}
	}
}

// TestFreeBSDLiveAudit runs against the host's own auditd. It needs root
// and PM_LIVE_BSM=1, with audit_control flags covering lo,ex,fw,fm and
// auditd running; it changes /etc/ssh/sshd_config's mtime and runs su.
func TestFreeBSDLiveAudit(t *testing.T) {
	if os.Getenv("PM_LIVE_BSM") != "1" || os.Geteuid() != 0 {
		t.Skip("needs root and PM_LIVE_BSM=1")
	}
	h := NewHost(t.TempDir())
	env := Env{Salt: []byte("salt")}
	collect := func() map[string]Result {
		out := map[string]Result{}
		for _, c := range []string{Privesc, FileAccess, TmpExec} {
			out[c] = h.Collect(context.Background(), c, env)
		}
		return out
	}
	for c, r := range collect() {
		if r.Status != StatusOK {
			t.Fatalf("%s before: %s %q", c, r.Status, r.Reason)
		}
		if err := r.Commit(); err != nil {
			t.Fatal(err)
		}
	}

	// A program copied to /tmp. (A script run through its #! line is
	// recorded by BSM under its interpreter's path, not its own.)
	prog := "/tmp/pmtest-live"
	body, err := os.ReadFile("/usr/bin/true")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(prog, body, 0o755); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.Remove(prog) }()
	for _, args := range [][]string{{"/usr/bin/su", "-m", "root", "-c", "/usr/bin/true"}, {prog}} {
		if out, err := runProgram(args...); err != nil {
			t.Fatalf("%v: %v %s", args, err, out)
		}
	}
	f, err := os.OpenFile("/etc/ssh/sshd_config", os.O_WRONLY|os.O_APPEND, 0)
	if err != nil {
		t.Fatal(err)
	}
	_ = f.Close()

	sum := sha256.Sum256(body)
	wantExec := TmpExecHit{Path: prog, SHA256: hex.EncodeToString(sum[:]), User: HashUser(env.Salt, "root")}
	var res map[string]Result
	for range 30 { // the kernel writes the trail asynchronously
		time.Sleep(time.Second)
		res = collect()
		p, _ := res[Privesc].Data.(PrivescStats)
		fa, _ := res[FileAccess].Data.(FileAccessStats)
		te, _ := res[TmpExec].Data.(TmpExecStats)
		hit := false
		for _, x := range fa.Hits {
			hit = hit || (x.Path == "/etc/ssh/sshd_config" && x.User == HashUser(env.Salt, "root"))
		}
		ran := false
		for _, x := range te.Execs {
			ran = ran || x == wantExec
		}
		if p.Count >= 1 && hit && ran {
			for c, r := range res {
				b, _ := json.Marshal(r.Data)
				t.Logf("%s: %s", c, b)
			}
			return
		}
	}
	for c, r := range res {
		b, _ := json.Marshal(r.Data)
		t.Logf("%s: %s %q %s", c, r.Status, r.Reason, b)
	}
	t.Fatal("the live audit events were not all found")
}

// TestFreeBSDLiveConnections collects the host's TCP connections from
// sockstat with one outbound connection open.
func TestFreeBSDLiveConnections(t *testing.T) {
	if os.Getenv("PM_LIVE_BSM") != "1" {
		t.Skip("needs PM_LIVE_BSM=1")
	}
	conn, dialErr := net.DialTimeout("tcp", "pkg.freebsd.org:80", 10*time.Second)
	if conn != nil {
		defer func() { _ = conn.Close() }()
	}
	r := NewHost(t.TempDir()).Collect(context.Background(), Connections, Env{Salt: []byte("salt")})
	if r.Status != StatusOK || !r.Hashed {
		t.Fatalf("%s %q", r.Status, r.Reason)
	}
	cs := r.Data.(*ConnectionStats)
	b, _ := json.Marshal(cs)
	t.Logf("connections: %s", b)
	if dialErr != nil {
		t.Logf("no outbound connection (%v); only the payload shape is checked", dialErr)
		return
	}
	ra, _, _ := net.SplitHostPort(conn.RemoteAddr().String())
	for _, p := range cs.Peers {
		if p.RAddr == ra && p.RPort == 80 && p.Exe != "" {
			return
		}
	}
	t.Fatalf("the open connection to %s:80 is missing", ra)
}

// runProgram runs a program for the live test and returns its output.
func runProgram(args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	return exec.CommandContext(ctx, args[0], args[1:]...).CombinedOutput()
}

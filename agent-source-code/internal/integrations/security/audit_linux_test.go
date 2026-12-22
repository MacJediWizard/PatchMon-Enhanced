//go:build linux

package security

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"syscall"
	"testing"
	"time"
)

// rec is one audit record: its type and the text after "msg=audit(...): ".
type rec struct{ typ, body string }

// auditEv renders an audit event as audit.log lines, ending with EOE.
func auditEv(serial int, recs ...rec) string {
	return auditLines(serial, append(recs, rec{"EOE", ""})...)
}

// auditLines renders records without adding EOE.
func auditLines(serial int, recs ...rec) string {
	var b strings.Builder
	for _, r := range recs {
		fmt.Fprintf(&b, "type=%s msg=audit(1733400000.%03d:%d): %s\n", r.typ, serial%1000, serial, r.body)
	}
	return b.String()
}

func hexOf(s string) string { return strings.ToUpper(hex.EncodeToString([]byte(s))) }

const (
	secretArg  = "hunter2-secret-arg"
	scriptBody = "#!/bin/sh\necho hi\n"
)

// auditFixture covers every event shape the parser must understand, plus
// events it must ignore. Expected results are in TestAuditTally.
func auditFixture() string {
	return auditEv(101, // sudo by alice, enriched log with names after \x1d
		rec{"SYSCALL", `arch=c000003e syscall=59 success=yes exit=0 items=2 ppid=1 pid=500 auid=1000 uid=1000 euid=0 comm="sudo" exe="/usr/bin/sudo" key="pm_priv"` + "\x1d" + `ARCH=x86_64 SYSCALL=execve AUID="alice" UID="alice" EUID="root"`},
		rec{"EXECVE", `argc=3 a0="sudo" a1="-p" a2="` + secretArg + `"`},
		rec{"CWD", `cwd="/home/alice"`},
		rec{"PATH", `item=0 name="/usr/bin/sudo" inode=1 dev=08:01 mode=0104755 nametype=NORMAL`},
		rec{"PROCTITLE", `proctitle=` + hexOf("sudo -p "+secretArg)},
	) + auditEv(102, // failed su: counts for the status, not the payload
		rec{"SYSCALL", `arch=c000003e syscall=59 success=no exit=-13 auid=1000 uid=1000 exe="/usr/bin/su" key="pm_priv"`},
		rec{"PATH", `item=0 name="/usr/bin/su" nametype=NORMAL`},
	) + auditEv(103, // vipw replacing /etc/shadow as root
		rec{"SYSCALL", `arch=c000003e syscall=82 success=yes exit=0 auid=0 uid=0 exe="/usr/sbin/vipw" key="pm_file"`},
		rec{"CWD", `cwd="/root"`},
		rec{"PATH", `item=0 name="/etc/" nametype=PARENT`},
		rec{"PATH", `item=1 name="/etc/" nametype=PARENT`},
		rec{"PATH", `item=2 name="/etc/shadow+" nametype=DELETE`},
		rec{"PATH", `item=3 name="/etc/shadow" nametype=DELETE`},
	) + auditEv(104, // relative path, no login user: falls back to uid
		rec{"SYSCALL", `arch=c000003e syscall=257 success=yes exit=3 auid=4294967295 uid=0 exe="/usr/bin/bash" key="pm_file"`},
		rec{"CWD", `cwd="/etc"`},
		rec{"PATH", `item=0 name="passwd" nametype=NORMAL`},
	) + auditEv(105, // script run from /tmp: the script, not the shell
		rec{"SYSCALL", `arch=c000003e syscall=59 success=yes exit=0 auid=1000 uid=1000 exe="/usr/bin/dash" key="pm_tmpexec"` + "\x1d" + `AUID="alice" UID="alice"`},
		rec{"EXECVE", `argc=2 a0="/bin/sh" a1="` + secretArg + `"`},
		rec{"CWD", `cwd="/tmp/x"`},
		rec{"PATH", `item=0 name="./run.sh" nametype=NORMAL`},
		rec{"PATH", `item=1 name="/bin/sh" nametype=NORMAL`},
	) + strings.ReplaceAll(auditEv(106, // hex-encoded names, node= prefix, file already gone
		rec{"SYSCALL", `arch=c000003e syscall=59 success=yes exit=0 auid=0 uid=0 exe=` + hexOf("/tmp/my tool") + ` key="pm_tmpexec"`},
		rec{"CWD", `cwd="/"`},
		rec{"PATH", `item=0 name=` + hexOf("/tmp/my tool") + ` nametype=NORMAL`},
	), "type=", "node=web1 type=") + auditEv(107, // failed exec from /tmp
		rec{"SYSCALL", `arch=c000003e syscall=59 success=no exit=-13 auid=0 uid=0 exe="/tmp/denied" key="pm_tmpexec"`},
		rec{"PATH", `item=0 name="/tmp/denied" nametype=NORMAL`},
	) + auditEv(108, // someone else's key
		rec{"SYSCALL", `arch=c000003e syscall=59 success=yes exit=0 auid=0 uid=0 exe="/tmp/other" key="other"`},
		rec{"PATH", `item=0 name="/tmp/other" nametype=NORMAL`},
	) + auditEv(109, // several keys on one event (joined with \x01, so hex)
		rec{"SYSCALL", `arch=c000003e syscall=257 success=yes exit=3 auid=0 uid=0 exe="/usr/sbin/visudo" key=` + hexOf("other\x01pm_file")},
		rec{"CWD", `cwd="/"`},
		rec{"PATH", `item=0 name="/etc/sudoers.d/" nametype=PARENT`},
		rec{"PATH", `item=1 name="/etc/sudoers.d/admins" nametype=CREATE`},
	) + "garbage line\ntype=SYSCALL no message\n"
}

func scriptSum() string {
	s := sha256.Sum256([]byte(scriptBody))
	return hex.EncodeToString(s[:])
}

func wantFileHits() []FileHit {
	root := HashUser(testSalt, "root")
	return []FileHit{
		{Path: "/etc/passwd", Exe: "/usr/bin/bash", User: root, Op: OpWrite, Count: 1},
		{Path: "/etc/shadow", Exe: "/usr/sbin/vipw", User: root, Op: OpWrite, Count: 1},
		{Path: "/etc/sudoers.d/admins", Exe: "/usr/sbin/visudo", User: root, Op: OpWrite, Count: 1},
	}
}

func wantTmpExecs() []TmpExecHit {
	return []TmpExecHit{
		{Path: "/tmp/my tool", SHA256: "", User: HashUser(testSalt, "root")},
		{Path: "/tmp/x/run.sh", SHA256: scriptSum(), User: HashUser(testSalt, "alice")},
	}
}

func TestAuditTally(t *testing.T) {
	root := t.TempDir()
	write(t, root, "/tmp/x/run.sh", scriptBody, 0o755)
	h := newProcHost(root, nil, nil, "")
	tl := h.newAuditTally(testSalt)
	for i, l := range strings.Split(auditFixture(), "\n") {
		tl.line(l, int64(i), false)
	}
	if _, rewind := tl.finish(-1); rewind {
		t.Fatal("complete events must not rewind")
	}
	if got := tl.data(Privesc).(PrivescStats); got != (PrivescStats{Count: 1, Sudo: 1}) {
		t.Errorf("privesc = %+v, want 1 sudo (failed su not counted)", got)
	}
	if n := tl.count(AuditKeyPrivesc); n != 2 {
		t.Errorf("privesc events = %d, want 2", n)
	}
	if got := tl.data(FileAccess).(FileAccessStats).Hits; !reflect.DeepEqual(got, wantFileHits()) {
		t.Errorf("file hits\n got %+v\nwant %+v", got, wantFileHits())
	}
	if got := tl.data(TmpExec).(TmpExecStats).Execs; !reflect.DeepEqual(got, wantTmpExecs()) {
		t.Errorf("tmp execs\n got %+v\nwant %+v", got, wantTmpExecs())
	}
	for _, c := range []string{Privesc, FileAccess, TmpExec} {
		b, _ := json.Marshal(tl.data(c))
		for _, bad := range []string{secretArg, "alice", `"root"`, hexOf(secretArg)} {
			if strings.Contains(string(b), bad) {
				t.Errorf("%s payload leaks %q: %s", c, bad, b)
			}
		}
	}
}

func TestAuditTallyWithoutSaltLeavesUsersOut(t *testing.T) {
	tl := newProcHost(t.TempDir(), nil, nil, "").newAuditTally(nil)
	for i, l := range strings.Split(auditFixture(), "\n") {
		tl.line(l, int64(i), false)
	}
	tl.finish(-1)
	for _, h := range tl.data(FileAccess).(FileAccessStats).Hits {
		if h.User != "" {
			t.Errorf("hit with user and no salt: %+v", h)
		}
	}
	for _, x := range tl.data(TmpExec).(TmpExecStats).Execs {
		if x.User != "" {
			t.Errorf("exec with user and no salt: %+v", x)
		}
	}
}

func TestAuditFieldDecoding(t *testing.T) {
	f := auditFields(`a=1 exe="/usr/bin/x y" name=2F746D702F61 key=(null) bare cwd='/q'` + "\x1d" + `UID="bob" a=2`)
	for k, want := range map[string]string{"a": "1", "exe": "/usr/bin/x y", "name": "/tmp/a", "key": "", "cwd": "/q", "UID": "bob"} {
		if got := auditString(f[k]); got != want {
			t.Errorf("%s = %q, want %q", k, got, want)
		}
	}
	for _, tc := range []struct{ line, typ, serial, body string }{
		{"type=PATH msg=audit(1.002:77): item=0", "PATH", "77", "item=0"},
		{"node=h1 type=EOE msg=audit(1.002:78): ", "EOE", "78", ""},
	} {
		typ, serial, body, sec, ok := splitAuditLine(tc.line)
		if !ok || typ != tc.typ || serial != tc.serial || body != tc.body || sec != 1 {
			t.Errorf("%q -> %q %q %q %v", tc.line, typ, serial, body, ok)
		}
	}
	for _, bad := range []string{"", "type=PATH", "msg=audit(1:2): x", "type=X msg=audit(1): y"} {
		if _, _, _, _, ok := splitAuditLine(bad); ok {
			t.Errorf("%q parsed", bad)
		}
	}
}

// auditHost builds a procHost whose root holds auditd's log and a running
// auditd, with every PatchMon rule loaded.
func auditHost(t *testing.T) (h *procHost, root, log string) {
	t.Helper()
	root = t.TempDir()
	write(t, root, "/proc/50/comm", "auditd\n", 0o444)
	write(t, root, "/var/log/audit/audit.log", "", 0o600)
	write(t, root, "/proc/uptime", "1000.00 2000.00\n", 0o444)
	h = newProcHost(root, nil, nil, t.TempDir())
	h.auditctl = fakeAuditctl("-w /usr/bin/sudo -p x -k pm_priv\n-a always,exit -F path=/etc/passwd -F perm=wa -F key=pm_file\n-w /tmp -p x -k pm_tmpexec\n", nil)
	return h, root, filepath.Join(root, "var/log/audit/audit.log")
}

func fakeAuditctl(out string, err error) func(context.Context) (string, error) {
	return func(context.Context) (string, error) { return out, err }
}

// collectAudit runs check and fails unless it is ok.
func collectAudit(t *testing.T, h *procHost, check string) Result {
	t.Helper()
	r := h.Collect(context.Background(), check, Env{Salt: testSalt})
	if r.Status != StatusOK {
		t.Fatalf("%s: %+v", check, r)
	}
	return r
}

// collectAll runs the three audit checks as one report does and commits.
func collectAll(t *testing.T, h *procHost) (PrivescStats, FileAccessStats, TmpExecStats) {
	t.Helper()
	p := collectAudit(t, h, Privesc)
	f := collectAudit(t, h, FileAccess)
	x := collectAudit(t, h, TmpExec)
	for _, r := range []Result{p, f, x} {
		if err := r.Commit(); err != nil {
			t.Fatal(err)
		}
	}
	return p.Data.(PrivescStats), f.Data.(FileAccessStats), x.Data.(TmpExecStats)
}

func TestAuditCollectStartsAtEndThenReadsNewEvents(t *testing.T) {
	h, root, log := auditHost(t)
	write(t, root, "/tmp/x/run.sh", scriptBody, 0o755)
	appendFile(t, log, auditFixture()) // before the first run: skipped

	if p, f, x := collectAll(t, h); p.Count != 0 || len(f.Hits) != 0 || len(x.Execs) != 0 {
		t.Fatalf("first run read old events: %+v %+v %+v", p, f, x)
	}
	appendFile(t, log, auditFixture())
	p, f, x := collectAll(t, h)
	if p.Count != 1 || !reflect.DeepEqual(f.Hits, wantFileHits()) || !reflect.DeepEqual(x.Execs, wantTmpExecs()) {
		t.Fatalf("second run: %+v %+v %+v", p, f, x)
	}
	if p, f, x := collectAll(t, h); p.Count != 0 || len(f.Hits) != 0 || len(x.Execs) != 0 {
		t.Fatalf("events counted twice: %+v %+v %+v", p, f, x)
	}
}

func TestAuditCollectRereadsWhenReportNotAccepted(t *testing.T) {
	h, _, log := auditHost(t)
	collectAll(t, h)
	appendFile(t, log, auditFixture())
	if r := collectAudit(t, h, Privesc); r.Data.(PrivescStats).Count != 1 {
		t.Fatalf("first try: %+v", r)
	}
	// No commit: the send failed, so the next report reads the same events.
	if r := collectAudit(t, h, Privesc); r.Data.(PrivescStats).Count != 1 {
		t.Fatalf("retry: %+v", r)
	}
}

func TestAuditCollectPositionSurvivesRestart(t *testing.T) {
	h, _, log := auditHost(t)
	collectAll(t, h)
	appendFile(t, log, auditFixture())
	h2 := newProcHost(h.root, nil, nil, h.stateDir)
	h2.auditctl = h.auditctl
	if p, _, _ := collectAll(t, h2); p.Count != 1 {
		t.Fatalf("after restart privesc = %d, want 1", p.Count)
	}
}

func TestAuditCollectWaitsForIncompleteEvent(t *testing.T) {
	h, _, log := auditHost(t)
	collectAll(t, h)
	ev := auditEv(201,
		rec{"SYSCALL", `success=yes auid=0 uid=0 exe="/usr/bin/vi" key="pm_file"`},
		rec{"CWD", `cwd="/"`},
		rec{"PATH", `item=0 name="/etc/passwd" nametype=NORMAL`},
	)
	head := auditEv(200, rec{"SYSCALL", `success=yes auid=0 uid=0 exe="/usr/bin/sudo" key="pm_priv"`})
	parts := strings.SplitAfter(ev, "\n")
	appendFile(t, log, head+parts[0]+parts[1]) // SYSCALL and CWD so far

	p, f, _ := collectAll(t, h)
	if p.Count != 1 || len(f.Hits) != 0 {
		t.Fatalf("partial read: privesc %d hits %+v", p.Count, f.Hits)
	}
	appendFile(t, log, strings.Join(parts[2:], ""))
	p, f, _ = collectAll(t, h)
	want := []FileHit{{Path: "/etc/passwd", Exe: "/usr/bin/vi", User: HashUser(testSalt, "root"), Op: OpWrite, Count: 1}}
	if p.Count != 0 || !reflect.DeepEqual(f.Hits, want) {
		t.Fatalf("after completion: privesc %d hits %+v", p.Count, f.Hits)
	}
}

func TestAuditCollectCountsEventThatNeverCompletes(t *testing.T) {
	h, _, log := auditHost(t)
	collectAll(t, h)
	appendFile(t, log, auditLines(300,
		rec{"SYSCALL", `success=yes auid=0 uid=0 exe="/usr/bin/sudo" key="pm_priv"`},
		rec{"PATH", `item=0 name="/usr/bin/sudo" nametype=NORMAL`},
	))
	if p, _, _ := collectAll(t, h); p.Count != 0 {
		t.Fatalf("first read counted an incomplete event: %d", p.Count)
	}
	// Still no EOE: the read starts at the event, so it is counted as is.
	if p, _, _ := collectAll(t, h); p.Count != 1 {
		t.Fatalf("second read: privesc %d, want 1", p.Count)
	}
	if p, _, _ := collectAll(t, h); p.Count != 0 {
		t.Fatalf("third read: privesc %d, want 0", p.Count)
	}
}

// auditd writes no EOE records to audit.log (Ubuntu 24.04, auditd 3.1): an
// event ends with PROCTITLE. Every event in one read must count, not one per
// report.
func TestAuditCollectLogWithoutEOE(t *testing.T) {
	h, root, log := auditHost(t)
	write(t, root, "/tmp/x/run.sh", scriptBody, 0o755)
	collectAll(t, h)
	appendFile(t, log, auditLines(29322, // sudo, enriched names after \x1d
		rec{"SYSCALL", `arch=c000003e syscall=59 success=yes exit=0 items=2 auid=1000 uid=1000 euid=0 exe="/usr/bin/sudo" key="pm_priv"` + "\x1d" + `AUID="alice" UID="alice"`},
		rec{"EXECVE", `argc=3 a0="sudo" a1="-S" a2="` + secretArg + `"`},
		rec{"CWD", `cwd="/home/alice"`},
		rec{"PATH", `item=0 name="/usr/bin/sudo" nametype=NORMAL`},
		rec{"PROCTITLE", `proctitle=` + hexOf("sudo -S "+secretArg)},
	)+auditLines(29330, // touch of a sudoers.d file
		rec{"SYSCALL", `arch=c000003e syscall=280 success=yes exit=0 auid=0 uid=0 exe="/usr/bin/touch" key="pm_file"`},
		rec{"CWD", `cwd="/home/alice"`},
		rec{"PATH", `item=0 name="/etc/sudoers.d/README" nametype=NORMAL`},
		rec{"PROCTITLE", `proctitle=` + hexOf("touch /etc/sudoers.d/README")},
	)+auditLines(29331, // script run from /tmp
		rec{"SYSCALL", `arch=c000003e syscall=59 success=yes exit=0 auid=1000 uid=1000 exe="/usr/bin/dash" key="pm_tmpexec"` + "\x1d" + `AUID="alice" UID="alice"`},
		rec{"CWD", `cwd="/tmp/x"`},
		rec{"PATH", `item=0 name="./run.sh" nametype=NORMAL`},
		rec{"PATH", `item=1 name="/bin/sh" nametype=NORMAL`},
		rec{"PROCTITLE", `proctitle=` + hexOf("/bin/sh ./run.sh")},
	)+"type=USER_END msg=audit(1733400000.332:29332): pid=1 uid=0 auid=1000 msg='op=PAM:session_close'\n")

	p, f, x := collectAll(t, h)
	root0 := HashUser(testSalt, "root")
	wantF := []FileHit{{Path: "/etc/sudoers.d/README", Exe: "/usr/bin/touch", User: root0, Op: OpWrite, Count: 1}}
	wantX := []TmpExecHit{{Path: "/tmp/x/run.sh", SHA256: scriptSum(), User: HashUser(testSalt, "alice")}}
	if p.Count != 1 || !reflect.DeepEqual(f.Hits, wantF) || !reflect.DeepEqual(x.Execs, wantX) {
		t.Fatalf("privesc %d\nfile %+v\ntmp %+v", p.Count, f.Hits, x.Execs)
	}
	if p, f, x := collectAll(t, h); p.Count != 0 || len(f.Hits) != 0 || len(x.Execs) != 0 {
		t.Fatalf("events counted twice: %+v %+v %+v", p, f, x)
	}
}

func TestAuditCollectRotation(t *testing.T) {
	h, _, log := auditHost(t)
	collectAll(t, h)
	appendFile(t, log, auditEv(400, rec{"SYSCALL", `success=yes auid=0 uid=0 exe="/usr/bin/sudo" key="pm_priv"`}))
	if err := os.Rename(log, log+".1"); err != nil {
		t.Fatal(err)
	}
	appendFile(t, log, auditEv(401, rec{"SYSCALL", `success=yes auid=0 uid=0 exe="/usr/bin/su" key="pm_priv"`}))
	if p, _, _ := collectAll(t, h); p.Count != 2 {
		t.Fatalf("across rotation privesc = %d, want 2", p.Count)
	}
}

func TestAuditCollectStalePositionRestartsAtEnd(t *testing.T) {
	h, _, log := auditHost(t)
	collectAll(t, h)
	appendFile(t, log, auditFixture())
	now := time.Now().Add(3 * time.Hour)
	h.now = func() time.Time { return now }
	if p, _, _ := collectAll(t, h); p.Count != 0 {
		t.Fatalf("stale position read old events: %d", p.Count)
	}
}

func TestAuditLogPathFromConfig(t *testing.T) {
	h, root, _ := auditHost(t)
	write(t, root, auditConfFile, "# comment\nlog_format = ENRICHED\n log_file = /srv/audit/a.log \n", 0o640)
	write(t, root, "/srv/audit/a.log", "", 0o600)
	if got := h.auditLogPath(); got != "/srv/audit/a.log" {
		t.Fatalf("log path %q", got)
	}
	collectAll(t, h)
	appendFile(t, filepath.Join(root, "/srv/audit/a.log"), auditFixture())
	if p, _, _ := collectAll(t, h); p.Count != 1 {
		t.Fatalf("custom log privesc = %d, want 1", p.Count)
	}
	write(t, root, auditConfFile, "log_file = relative.log\n", 0o640)
	if got := h.auditLogPath(); got != auditDefaultLog {
		t.Fatalf("relative log_file accepted: %q", got)
	}
}

func TestAuditStatuses(t *testing.T) {
	ctx := context.Background()
	t.Run("not installed", func(t *testing.T) {
		h := newProcHost(t.TempDir(), nil, nil, "")
		r := h.Collect(ctx, Privesc, Env{})
		if r.Status != StatusUnavailable || !strings.Contains(r.Reason, "not installed") || r.Commit != nil {
			t.Fatalf("%+v", r)
		}
	})
	t.Run("not running", func(t *testing.T) {
		h, root, _ := auditHost(t)
		if err := os.RemoveAll(filepath.Join(root, "proc/50")); err != nil {
			t.Fatal(err)
		}
		r := h.Collect(ctx, FileAccess, Env{})
		if r.Status != StatusUnavailable || r.Reason != "auditd is not running" || r.Data != nil {
			t.Fatalf("%+v", r)
		}
	})
	t.Run("rules not loaded", func(t *testing.T) {
		h, _, _ := auditHost(t)
		h.auditctl = fakeAuditctl("-w /etc/hosts -p wa -k someone_else\n", nil)
		r := h.Collect(ctx, TmpExec, Env{})
		if r.Status != StatusUnavailable || !strings.Contains(r.Reason, "rules are not loaded") || r.Commit == nil {
			t.Fatalf("%+v", r)
		}
	})
	t.Run("rules cannot be listed", func(t *testing.T) {
		h, _, _ := auditHost(t)
		h.auditctl = fakeAuditctl("", errors.New("no auditctl"))
		if r := h.Collect(ctx, TmpExec, Env{}); r.Status != StatusOK {
			t.Fatalf("%+v", r)
		}
	})
	t.Run("events beat the rule listing", func(t *testing.T) {
		h, _, log := auditHost(t)
		collectAll(t, h)
		h.auditctl = fakeAuditctl("", nil)
		appendFile(t, log, auditFixture())
		r := h.Collect(ctx, Privesc, Env{})
		if r.Status != StatusOK || r.Data.(PrivescStats).Count != 1 {
			t.Fatalf("%+v", r)
		}
	})
	t.Run("running without a log", func(t *testing.T) {
		h, root, _ := auditHost(t)
		if err := os.Remove(filepath.Join(root, "var/log/audit/audit.log")); err != nil {
			t.Fatal(err)
		}
		if r := h.Collect(ctx, Privesc, Env{}); r.Status != StatusError {
			t.Fatalf("%+v", r)
		}
	})
}

func TestAuditOneReadPerReport(t *testing.T) {
	h, _, log := auditHost(t)
	calls := 0
	h.auditctl = func(context.Context) (string, error) { calls++; return "-k pm_priv -k pm_file -k pm_tmpexec", nil }
	collectAll(t, h)
	appendFile(t, log, auditFixture())
	calls = 0
	collectAll(t, h)
	if calls != 1 {
		t.Fatalf("auditctl ran %d times for one report, want 1", calls)
	}
}

func TestHashProgramStaysInTmp(t *testing.T) {
	root := t.TempDir()
	h := newProcHost(root, nil, nil, "")
	write(t, root, "/etc/shadow", "secret\n", 0o600)
	write(t, root, "/tmp/ok", scriptBody, 0o755)
	link(t, root, "/tmp/evil", filepath.Join(root, "etc/shadow"))
	link(t, root, "/tmp/dir", filepath.Join(root, "etc"))
	if err := syscall.Mkfifo(filepath.Join(root, "tmp/fifo"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := h.hashProgram("/tmp/ok"); got != scriptSum() {
		t.Errorf("regular file: %q", got)
	}
	for _, p := range []string{"/tmp/evil", "/tmp/dir/shadow", "/tmp/fifo", "/tmp/missing"} {
		if got := h.hashProgram(p); got != "" {
			t.Errorf("%s hashed: %q", p, got)
		}
	}
}

func TestAuditKeysLoaded(t *testing.T) {
	h := newProcHost(t.TempDir(), nil, nil, "")
	if _, known := h.auditKeysLoaded(context.Background()); known {
		t.Fatal("known without auditctl")
	}
	h.auditctl = fakeAuditctl("No rules\n", nil)
	if keys, known := h.auditKeysLoaded(context.Background()); !known || len(keys) != 0 {
		t.Fatalf("no rules: %v %v", keys, known)
	}
	h.auditctl = fakeAuditctl("-w /usr/bin/sudo -p x -k pm_priv\n-a always,exit -F arch=b64 -S execve -F dir=/tmp -F key=pm_tmpexec\n", nil)
	keys, _ := h.auditKeysLoaded(context.Background())
	if !keys[AuditKeyPrivesc] || !keys[AuditKeyTmpExec] || keys[AuditKeyFile] {
		t.Fatalf("keys %v", keys)
	}
}

// Version 2 rules: su has its own key, pm_file events say whether content
// or attributes changed, and pm_perm events become perm_changes.
func TestAuditTallyOpsPermAndSu(t *testing.T) {
	h := newProcHost(t.TempDir(), nil, nil, "")
	tl := h.newAuditTally(testSalt)
	tl.permTracked = true
	tl.rulesVersion = 2
	log := auditEv(401, // su, new key
		rec{"SYSCALL", `arch=c000003e syscall=59 success=yes auid=1000 uid=1000 exe="/usr/bin/su" key="pm_su"`},
		rec{"PATH", `item=0 name="/usr/bin/su" nametype=NORMAL`},
	) + auditEv(402, // su under version 1 rules: told apart by its path
		rec{"SYSCALL", `arch=c000003e syscall=59 success=yes auid=1000 uid=1000 exe="/usr/bin/su" key="pm_priv"`},
		rec{"PATH", `item=0 name="/usr/bin/su" nametype=NORMAL`},
	) + auditEv(403, // pkexec
		rec{"SYSCALL", `arch=c00000b7 syscall=221 success=yes auid=1000 uid=1000 exe="/usr/bin/pkexec" key="pm_priv"`},
		rec{"PATH", `item=0 name="/usr/bin/pkexec" nametype=NORMAL`},
	) + auditEv(404, // sudoedit counts as sudo
		rec{"SYSCALL", `arch=c000003e syscall=59 success=yes auid=1000 uid=1000 exe="/usr/bin/sudo" key="pm_priv"`},
		rec{"PATH", `item=0 name="/usr/bin/sudoedit" nametype=NORMAL`},
	) + auditEv(405, // failed su: not counted
		rec{"SYSCALL", `arch=c000003e syscall=59 success=no auid=1000 uid=1000 exe="/usr/bin/su" key="pm_su"`},
	) + auditEv(410, // chmod of /etc/shadow on x86_64: attr
		rec{"SYSCALL", `arch=c000003e syscall=90 success=yes auid=0 uid=0 exe="/usr/bin/chmod" key="pm_file"`},
		rec{"PATH", `item=0 name="/etc/shadow" nametype=NORMAL`},
	) + auditEv(411, // fchmodat on aarch64: attr
		rec{"SYSCALL", `arch=c00000b7 syscall=53 success=yes auid=0 uid=0 exe="/usr/bin/chmod" key="pm_file"`},
		rec{"PATH", `item=0 name="/etc/shadow" nametype=NORMAL`},
	) + auditEv(412, // openat on aarch64 (56): write
		rec{"SYSCALL", `arch=c00000b7 syscall=56 success=yes auid=0 uid=0 exe="/usr/bin/vi" key="pm_file"`},
		rec{"PATH", `item=0 name="/etc/shadow" nametype=NORMAL`},
	) + auditEv(413, // enriched name wins over the number
		rec{"SYSCALL", `arch=c000003e syscall=999 success=yes auid=0 uid=0 exe="/usr/bin/setfacl" key="pm_file"` + "\x1d" + `ARCH=x86_64 SYSCALL=setxattr AUID="unset" UID="root"`},
		rec{"PATH", `item=0 name="/etc/shadow" nametype=NORMAL`},
	) + auditEv(420, // chmod by alice, with a program in her home folder
		rec{"SYSCALL", `arch=c000003e syscall=268 success=yes auid=1000 uid=0 exe="/home/alice/bin/fix" key="pm_perm"` + "\x1d" + `AUID="alice" UID="root"`},
		rec{"CWD", `cwd="/usr/bin"`},
		rec{"PATH", `item=0 name="/usr/bin/" nametype=PARENT`},
		rec{"PATH", `item=1 name="tool" nametype=NORMAL`},
	) + auditEv(421, // the same again
		rec{"SYSCALL", `arch=c000003e syscall=268 success=yes auid=1000 uid=0 exe="/home/alice/bin/fix" key="pm_perm"` + "\x1d" + `AUID="alice" UID="root"`},
		rec{"PATH", `item=0 name="/usr/bin/tool" nametype=NORMAL`},
	) + auditEv(422, // fchown through a descriptor: no path, left out
		rec{"SYSCALL", `arch=c000003e syscall=93 success=yes auid=1000 uid=0 exe="/usr/bin/chown" key="pm_perm"`},
		rec{"PATH", `item=0 nametype=UNKNOWN`},
	) + auditEv(423, // failed: left out
		rec{"SYSCALL", `arch=c000003e syscall=90 success=no auid=1000 uid=1000 exe="/usr/bin/chmod" key="pm_perm"`},
		rec{"PATH", `item=0 name="/etc/hosts" nametype=NORMAL`},
	) + auditEv(424, // chmod through a link in a home folder (dir= matches the inode): no watched path, left out
		rec{"SYSCALL", `arch=c000003e syscall=90 success=yes auid=1000 uid=0 exe="/usr/bin/chmod" key="pm_perm"` + "\x1d" + `AUID="alice" UID="root"`},
		rec{"PATH", `item=0 name="/home/alice/link-to-etc-file" nametype=NORMAL`},
	) + auditEv(425, // pm_file write logged under a home-folder name: the fallback path is aliased
		rec{"SYSCALL", `arch=c000003e syscall=257 success=yes auid=0 uid=0 exe="/usr/bin/vi" key="pm_file"`},
		rec{"PATH", `item=0 name="/home/alice/shadow-link" nametype=NORMAL`},
	) + auditEv(426, // pm_file write by a program in a home folder: exe is aliased
		rec{"SYSCALL", `arch=c000003e syscall=257 success=yes auid=0 uid=0 exe="/home/alice/bin/edit" key="pm_file"`},
		rec{"PATH", `item=0 name="/etc/sudoers" nametype=NORMAL`},
	)
	for i, l := range strings.Split(log, "\n") {
		tl.line(l, int64(i), false)
	}
	tl.finish(-1)

	if got, want := tl.data(Privesc).(PrivescStats), (PrivescStats{Count: 4, Sudo: 1, Su: 2, Pkexec: 1, RulesVersion: 2}); got != want {
		t.Errorf("privesc %+v, want %+v", got, want)
	}
	fa := tl.data(FileAccess).(FileAccessStats)
	root := HashUser(testSalt, "root")
	wantHits := []FileHit{
		{Path: "/etc/shadow", Exe: "/usr/bin/chmod", User: root, Op: OpAttr, Count: 2},
		{Path: "/etc/shadow", Exe: "/usr/bin/setfacl", User: root, Op: OpAttr, Count: 1},
		{Path: "/etc/shadow", Exe: "/usr/bin/vi", User: root, Op: OpWrite, Count: 1},
		{Path: "/etc/sudoers", Exe: "/home/" + HashUser(testSalt, "alice") + "/bin/edit", User: root, Op: OpWrite, Count: 1},
		{Path: "/home/" + HashUser(testSalt, "alice") + "/shadow-link", Exe: "/usr/bin/vi", User: root, Op: OpWrite, Count: 1},
	}
	if !reflect.DeepEqual(fa.Hits, wantHits) {
		t.Errorf("hits\n got %+v\nwant %+v", fa.Hits, wantHits)
	}
	alice := HashUser(testSalt, "alice")
	wantPerm := []PermChange{{Path: "/usr/bin/tool", Exe: "/home/" + alice + "/bin/fix", User: alice, Op: OpAttr, Count: 2}}
	if !reflect.DeepEqual(fa.PermChanges, wantPerm) || fa.RulesVersion != 2 {
		t.Errorf("perm changes %+v (rules %d), want %+v", fa.PermChanges, fa.RulesVersion, wantPerm)
	}
	b, _ := json.Marshal(fa)
	if strings.Contains(string(b), "alice") {
		t.Errorf("payload names the user: %s", b)
	}

	// Version 1 rules record no pm_perm events: perm_changes is null, not [].
	tl.permTracked = false
	if b, _ := json.Marshal(tl.data(FileAccess)); !strings.Contains(string(b), `"perm_changes":null`) {
		t.Errorf("untracked perm changes: %s", b)
	}
}

func TestAuditRulesVersionReported(t *testing.T) {
	ctx := context.Background()
	v2 := "-w /usr/bin/sudo -p x -k pm_priv\n-w /usr/bin/su -p x -k pm_su\n-a always,exit -S all -F dir=/etc -F perm=a -F key=pm_perm\n"
	v3 := v2 + "-w /usr/bin/dpkg -p x -k pm_pkg\n"
	v4 := v3 + "-w /var/lib/dpkg -p wa -k pm_pkginfo\n"
	cases := []struct {
		name    string
		file    string // "" = no rules file
		loaded  string
		listErr bool
		want    int
		perm    bool
	}{
		{name: "current", file: AuditRules, loaded: v4, want: 4, perm: true},
		{name: "version 4 file, version 3 rules loaded", file: AuditRules, loaded: v3, want: 3, perm: true},
		{name: "version 4 file, version 2 rules loaded", file: AuditRules, loaded: v2, want: 2, perm: true},
		{name: "pm_pkginfo without the version 3 rules", loaded: v2 + "-w /var/lib/dpkg -p wa -k pm_pkginfo\n", want: 2, perm: true},
		{name: "old file", file: "-w /usr/bin/su -p x -k pm_priv\n", loaded: "-w /usr/bin/su -p x -k pm_priv\n", want: 1},
		{name: "new file not loaded yet", file: AuditRules, loaded: "-w /usr/bin/su -p x -k pm_priv\n", want: 1},
		{name: "rules loaded by hand", loaded: v4, want: 4, perm: true},
		{name: "version 3 rules loaded by hand", loaded: v3, want: 3, perm: true},
		{name: "version 2 rules loaded by hand", loaded: v2, want: 2, perm: true},
		{name: "nothing loaded", loaded: "No rules\n", want: 0},
		{name: "cannot list, new file", file: AuditRules, listErr: true, want: 4, perm: true},
		{name: "cannot list, no file", listErr: true, want: 0},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			h, root, _ := auditHost(t)
			if c.file != "" {
				write(t, root, AuditRulesFile, c.file, 0o640)
			}
			var err error
			if c.listErr {
				err = errors.New("no auditctl")
			}
			h.auditctl = fakeAuditctl(c.loaded, err)
			loaded, known := h.auditKeysLoaded(ctx)
			if got := h.auditRulesVersion(loaded, known); got != c.want {
				t.Fatalf("version %d, want %d", got, c.want)
			}
			b := h.auditRead(ctx, FileAccess, h.auditLogPath(), testSalt)
			if b.tally.rulesVersion != c.want || b.tally.permTracked != c.perm {
				t.Fatalf("tally version %d perm %v", b.tally.rulesVersion, b.tally.permTracked)
			}
		})
	}
}

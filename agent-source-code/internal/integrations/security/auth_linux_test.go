//go:build linux

package security

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"
)

var testSalt = []byte("0123456789abcdef0123456789abcdef")

// authLogFixture covers the sshd lines the parser must understand, plus
// lines it must ignore.
const authLogFixture = `Dec  5 10:00:01 web1 sshd[100]: Failed password for root from 203.0.113.9 port 50000 ssh2
Dec  5 10:00:02 web1 sshd[100]: Failed password for root from 203.0.113.9 port 50000 ssh2
Dec  5 10:00:03 web1 sshd[101]: Invalid user admin from 203.0.113.9 port 50001
Dec  5 10:00:04 web1 sshd[101]: Failed password for invalid user admin from 203.0.113.9 port 50001 ssh2
Dec  5 10:00:05 web1 sshd[101]: Connection closed by invalid user admin 203.0.113.9 port 50001 [preauth]
Dec  5 10:00:06 web1 sshd[102]: Invalid user oracle from 198.51.100.7 port 40000
Dec  5 10:00:07 web1 sshd[102]: Connection closed by invalid user oracle 198.51.100.7 port 40000 [preauth]
Dec  5 10:00:08 web1 sshd[103]: Connection closed by authenticating user root 198.51.100.7 port 40001 [preauth]
Dec  5 10:00:09 web1 sshd[104]: message repeated 3 times: [ Failed password for root from 203.0.113.9 port 50002 ssh2]
2026-12-05T10:00:10.123456+00:00 web1 sshd-session[105]: Accepted publickey for alice from 192.0.2.10 port 60000 ssh2: ED25519 SHA256:abc
Dec  5 10:00:11 web1 sshd[106]: Accepted password for bob from ::ffff:192.0.2.10 port 60001 ssh2
Dec  5 10:00:12 web1 sshd[107]: Failed password for root from attacker.example port 1 ssh2
Dec  5 10:00:13 web1 sudo[200]:    alice : TTY=pts/0 ; PWD=/home/alice ; USER=root ; COMMAND=/bin/ls
Dec  5 10:00:14 web1 sshd[100]: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=203.0.113.9  user=root
Dec  5 10:00:15 web1 CRON[300]: pam_unix(cron:session): session opened for user root(uid=0) by (uid=0)
`

func tallyOf(lines string) AuthStats {
	t := newAuthTally(testSalt)
	for _, l := range strings.Split(strings.TrimRight(lines, "\n"), "\n") {
		t.syslogLine(l)
	}
	t.flush()
	return t.stats()
}

func TestAuthTallyParsesSSHD(t *testing.T) {
	got := tallyOf(authLogFixture)
	// 203.0.113.9: 2 root + 1 admin (invalid user, counted once) + 3 repeated = 6
	// 198.51.100.7: oracle refused + root key-only gave up = 2
	// attacker.example: 1 (totals only)
	if got.Failures != 9 || got.Successes != 2 {
		t.Fatalf("totals = %d/%d, want 9/2", got.Failures, got.Successes)
	}
	want := []struct {
		ip     string
		f, s   int
		nUsers int
	}{
		{"203.0.113.9", 6, 0, 2},
		{"192.0.2.10", 0, 2, 2}, // ties sort by IP
		{"198.51.100.7", 2, 0, 2},
	}
	if len(got.BySource) != len(want) {
		t.Fatalf("sources = %+v", got.BySource)
	}
	for i, w := range want {
		s := got.BySource[i]
		if s.IP != w.ip || s.Failures != w.f || s.Successes != w.s || len(s.Users) != w.nUsers {
			t.Errorf("source %d = %+v, want %+v", i, s, w)
		}
	}
	if u := got.BySource[0].Users; u[0] != min(HashUser(testSalt, "root"), HashUser(testSalt, "admin")) {
		t.Errorf("users = %v", u)
	}
}

func TestAuthPayloadHasNoRawUsernames(t *testing.T) {
	b, _ := json.Marshal(tallyOf(authLogFixture))
	for _, name := range []string{"root", "admin", "oracle", "alice", "bob"} {
		if strings.Contains(string(b), `"`+name+`"`) {
			t.Errorf("payload leaks %q: %s", name, b)
		}
	}
	if !regexp.MustCompile(`"user_[0-9a-f]{8}"`).Match(b) {
		t.Errorf("no hashed users in %s", b)
	}
}

func TestHashUserIsStablePerSalt(t *testing.T) {
	a := HashUser(testSalt, "root")
	if a != HashUser(testSalt, "root") {
		t.Error("same salt and name must give the same pseudonym")
	}
	if a == HashUser([]byte("another salt"), "root") {
		t.Error("a new salt must change the pseudonym")
	}
	if a == HashUser(testSalt, "Root") {
		t.Error("names are case-sensitive")
	}
	if !regexp.MustCompile(`^user_[0-9a-f]{8}$`).MatchString(a) {
		t.Errorf("format %q", a)
	}
}

func TestAuthTallyCapsUsersAndSources(t *testing.T) {
	tl := newAuthTally(testSalt)
	for i := range authMaxUsers + 5 {
		tl.add("203.0.113.1", "u"+strings.Repeat("x", i), 1, 0)
	}
	for i := range authMaxSources + 10 {
		tl.add("10.0."+strconv.Itoa(i/256)+"."+strconv.Itoa(i%256), "", 1, 0)
	}
	s := tl.stats()
	if len(s.BySource) != authMaxSources || s.BySource[0].IP != "203.0.113.1" || len(s.BySource[0].Users) != authMaxUsers {
		t.Errorf("caps: %d sources, first %+v", len(s.BySource), s.BySource[0].IP)
	}
	if s.Failures != authMaxUsers+5+authMaxSources+10 {
		t.Errorf("totals must not be capped: %d", s.Failures)
	}
}

// authHost builds a procHost whose root holds /var/log/auth.log.
func authHost(t *testing.T, j journal) (*procHost, string) {
	t.Helper()
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "var/log"), 0o755); err != nil {
		t.Fatal(err)
	}
	h := newProcHost(root, nil, j, t.TempDir())
	return h, filepath.Join(root, "var/log/auth.log")
}

func appendFile(t *testing.T, path, s string) {
	t.Helper()
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o640)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString(s); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
}

func collectAuth(t *testing.T, h *procHost, commit bool) AuthStats {
	t.Helper()
	r := h.Collect(context.Background(), Auth, Env{Salt: testSalt})
	if r.Status != StatusOK {
		t.Fatalf("auth: %+v", r)
	}
	if commit {
		if err := r.Commit(); err != nil {
			t.Fatal(err)
		}
	}
	return r.Data.(AuthStats)
}

const failLine = "Dec  5 10:00:01 web1 sshd[100]: Failed password for root from 203.0.113.9 port 50000 ssh2\n"

func TestAuthFileStartsAtEndAndCommitsAfterAccept(t *testing.T) {
	h, log := authHost(t, nil)
	appendFile(t, log, strings.Repeat(failLine, 4)) // history: never reported

	if s := collectAuth(t, h, true); s.Failures != 0 || s.BySource == nil {
		t.Fatalf("first run must start at the end: %+v", s)
	}
	appendFile(t, log, strings.Repeat(failLine, 2))
	if s := collectAuth(t, h, false); s.Failures != 2 {
		t.Fatalf("new lines: %+v", s)
	}
	// Not committed (the send failed): the same lines are read again.
	if s := collectAuth(t, h, true); s.Failures != 2 {
		t.Fatalf("re-read after failed send: %+v", s)
	}
	if s := collectAuth(t, h, true); s.Failures != 0 {
		t.Fatalf("after commit: %+v", s)
	}
}

func TestAuthFileWaitsForPartialLine(t *testing.T) {
	h, log := authHost(t, nil)
	appendFile(t, log, "")
	collectAuth(t, h, true)
	appendFile(t, log, failLine[:40])
	if s := collectAuth(t, h, true); s.Failures != 0 {
		t.Fatalf("partial line counted: %+v", s)
	}
	appendFile(t, log, failLine[40:])
	if s := collectAuth(t, h, true); s.Failures != 1 {
		t.Fatalf("completed line: %+v", s)
	}
}

func TestAuthFileRotation(t *testing.T) {
	h, log := authHost(t, nil)
	appendFile(t, log, failLine)
	collectAuth(t, h, true)
	appendFile(t, log, strings.Repeat(failLine, 2)) // written before the rotation
	if err := os.Rename(log, log+".1"); err != nil {
		t.Fatal(err)
	}
	appendFile(t, log, strings.Repeat(failLine, 3))
	if s := collectAuth(t, h, true); s.Failures != 5 {
		t.Fatalf("rotation: %+v, want 2 from auth.log.1 + 3 new", s)
	}
	appendFile(t, log, failLine)
	if s := collectAuth(t, h, true); s.Failures != 1 {
		t.Fatalf("after rotation: %+v", s)
	}
}

func TestAuthFileRotationWithoutOldFile(t *testing.T) {
	h, log := authHost(t, nil)
	appendFile(t, log, failLine)
	collectAuth(t, h, true)
	if id, err := statFile(log); err != nil || id.born == 0 {
		// The new file starts with the old one's bytes and may get its inode
		// back; only the birth time tells them apart.
		t.Skipf("filesystem does not record birth times: %v", err)
	}
	if err := os.Remove(log); err != nil { // rotated and compressed away
		t.Fatal(err)
	}
	appendFile(t, log, strings.Repeat(failLine, 2))
	if s := collectAuth(t, h, true); s.Failures != 2 {
		t.Fatalf("new file read from the top: %+v", s)
	}
}

func TestAuthFileTruncation(t *testing.T) {
	h, log := authHost(t, nil)
	appendFile(t, log, strings.Repeat(failLine, 5))
	collectAuth(t, h, true)
	if err := os.Truncate(log, 0); err != nil { // copytruncate keeps the inode
		t.Fatal(err)
	}
	appendFile(t, log, failLine)
	if s := collectAuth(t, h, true); s.Failures != 1 {
		t.Fatalf("truncation: %+v", s)
	}
}

func TestAuthPositionSurvivesRestart(t *testing.T) {
	h, log := authHost(t, nil)
	appendFile(t, log, failLine)
	collectAuth(t, h, true)
	fi, err := os.Stat(filepath.Join(h.stateDir, authStateFile))
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("state file: %v %v", fi, err)
	}
	appendFile(t, log, strings.Repeat(failLine, 3))

	restarted := newProcHost(h.root, nil, nil, h.stateDir)
	if s := collectAuth(t, restarted, true); s.Failures != 3 {
		t.Fatalf("after restart: %+v", s)
	}
}

func TestAuthStalePositionRestartsAtEnd(t *testing.T) {
	h, log := authHost(t, nil)
	appendFile(t, log, failLine)
	collectAuth(t, h, true)
	appendFile(t, log, strings.Repeat(failLine, 3))
	now := time.Now()
	h.now = func() time.Time { return now.Add(authStaleAfter + time.Minute) }
	if s := collectAuth(t, h, true); s.Failures != 0 {
		t.Fatalf("stale position must not replay old lines: %+v", s)
	}
}

func TestAuthCorruptStateRestartsAtEnd(t *testing.T) {
	h, log := authHost(t, nil)
	appendFile(t, log, strings.Repeat(failLine, 2))
	if err := os.WriteFile(filepath.Join(h.stateDir, authStateFile), []byte("{nope"), 0o600); err != nil {
		t.Fatal(err)
	}
	if s := collectAuth(t, h, true); s.Failures != 0 {
		t.Fatalf("corrupt state: %+v", s)
	}
}

func TestAuthNoSaltAndNoSource(t *testing.T) {
	h, log := authHost(t, nil)
	if r := h.Collect(context.Background(), Auth, Env{Salt: testSalt}); r.Status != StatusUnavailable || r.Reason == "" {
		t.Errorf("no log: %+v", r)
	}
	appendFile(t, log, failLine)
	if r := h.Collect(context.Background(), Auth, Env{}); r.Status != StatusError || r.Commit != nil {
		t.Errorf("no salt: %+v", r)
	}
}

type fakeJournal struct {
	available bool
	tail      string
	entries   []journalEntry
	reads     []string // "cursor|since" per Read
}

func (j *fakeJournal) Available() bool { return j.available }

func (j *fakeJournal) Tail(context.Context) (string, error) { return j.tail, nil }

func (j *fakeJournal) Read(_ context.Context, cursor string, since int64, limit int, fn func(ident, pid, msg string)) (string, error) {
	j.reads = append(j.reads, cursor+"|"+strconv.FormatInt(since, 10))
	start := 0
	for i, e := range j.entries {
		if e.cursor == cursor {
			start = i + 1
		}
	}
	last := ""
	for _, e := range j.entries[start:min(len(j.entries), start+limit)] {
		fn(e.ident, e.pid, e.msg)
		last = e.cursor
	}
	return last, nil
}

func TestAuthJournal(t *testing.T) {
	j := &fakeJournal{available: true, tail: "c0", entries: []journalEntry{{cursor: "c0"}}}
	h, _ := authHost(t, j)
	collectAuth(t, h, true) // seeds at c0

	j.entries = append(j.entries,
		journalEntry{"sshd-session", "9", "Failed password for root from 203.0.113.9 port 1 ssh2", "c1"},
		journalEntry{"sshd-session", "9", "Failed password for root from 203.0.113.9 port 1 ssh2", "c2"},
		journalEntry{"sshd-session", "10", "Accepted publickey for alice from 192.0.2.10 port 2 ssh2", "c3"})
	if s := collectAuth(t, h, true); s.Failures != 2 || s.Successes != 1 {
		t.Fatalf("journal: %+v", s)
	}
	if s := collectAuth(t, h, true); s.Failures != 0 {
		t.Fatalf("journal after commit: %+v", s)
	}
	if got := strings.Join(j.reads, ","); got != "c0|0,c3|0" {
		t.Errorf("reads = %s", got)
	}
}

func TestAuthJournalWithNoSSHDEntriesYet(t *testing.T) {
	j := &fakeJournal{available: true}
	h, _ := authHost(t, j)
	now := time.Unix(1_800_000_000, 0)
	h.now = func() time.Time { return now }
	collectAuth(t, h, true)
	j.entries = []journalEntry{{"sshd", "1", "Failed password for root from 203.0.113.9 port 1 ssh2", "c1"}}
	if s := collectAuth(t, h, true); s.Failures != 1 {
		t.Fatalf("since: %+v", s)
	}
	if j.reads[0] != "|1800000000" {
		t.Errorf("first read must use --since: %v", j.reads)
	}
}

func TestAuthSourcePreference(t *testing.T) {
	j := &fakeJournal{available: true}
	h, log := authHost(t, j)
	if src, _ := h.authSource(); src != "journal" {
		t.Errorf("no files: %s", src)
	}
	appendFile(t, log, failLine)
	if src, p := h.authSource(); src != "file" || p != "/var/log/auth.log" {
		t.Errorf("fresh auth.log: %s %s", src, p)
	}
	old := time.Now().Add(-authFileFresh - time.Hour)
	if err := os.Chtimes(log, old, old); err != nil {
		t.Fatal(err)
	}
	if src, _ := h.authSource(); src != "journal" {
		t.Errorf("stale auth.log with journald: %s", src)
	}
	j.available = false
	if src, _ := h.authSource(); src != "file" {
		t.Errorf("stale auth.log without journald: %s", src)
	}
}

func TestParseJournalEntry(t *testing.T) {
	e, ok := parseJournalEntry([]byte(`{"__CURSOR":"s=1","SYSLOG_IDENTIFIER":"sshd","_PID":"42","MESSAGE":"Accepted publickey for a from 192.0.2.1 port 1 ssh2"}`))
	if !ok || e.pid != "42" || e.ident != "sshd" || !strings.HasPrefix(e.msg, "Accepted") || e.cursor != "s=1" {
		t.Errorf("string message: %+v %v", e, ok)
	}
	e, ok = parseJournalEntry([]byte(`{"__CURSOR":"s=2","SYSLOG_IDENTIFIER":"sshd","SYSLOG_PID":"7","_PID":"1","MESSAGE":[104,105,255]}`))
	if !ok || e.pid != "7" || e.msg != "hi\xff" {
		t.Errorf("byte message: %+v %v", e, ok)
	}
	if _, ok := parseJournalEntry([]byte(`{"MESSAGE":"x"}`)); ok {
		t.Error("an entry without a cursor must be skipped")
	}
	if _, ok := parseJournalEntry([]byte(`not json`)); ok {
		t.Error("garbage must be skipped")
	}
}

func TestAuthFileTruncatedAndRefilledPastOffset(t *testing.T) {
	h, log := authHost(t, nil)
	appendFile(t, log, failLine)
	collectAuth(t, h, true)
	if err := os.Truncate(log, 0); err != nil {
		t.Fatal(err)
	}
	other := "Dec  5 11:00:00 web1 sshd[9]: Failed password for bob from 198.51.100.1 port 1 ssh2\n"
	appendFile(t, log, strings.Repeat(other, 3)) // already longer than the old offset
	s := collectAuth(t, h, true)
	if s.Failures != 3 || s.BySource[0].IP != "198.51.100.1" {
		t.Fatalf("refilled file must be read from the top: %+v", s)
	}
}

func TestFileIDSame(t *testing.T) {
	pos := authPos{Inode: 7, Born: 100}
	for _, c := range []struct {
		id   fileID
		want bool
	}{
		{fileID{ino: 7, born: 100}, true},
		{fileID{ino: 7, born: 0}, true},    // filesystem without birth times
		{fileID{ino: 7, born: 200}, false}, // recreated file, reused inode
		{fileID{ino: 8, born: 100}, false},
	} {
		if got := c.id.same(pos); got != c.want {
			t.Errorf("%+v.same = %v", c.id, got)
		}
	}
	if !(fileID{ino: 7, born: 200}).same(authPos{Inode: 7}) {
		t.Error("state saved before birth times must still match by inode")
	}
}

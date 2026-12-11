//go:build linux

package security

import (
	"context"
	"errors"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// fakeKernelJournal serves messages by cursor "c1", "c2", ...
type fakeKernelJournal struct {
	msgs     []string
	err      error
	reads    int
	lastFrom string
	since    int64
}

func (f *fakeKernelJournal) Available() bool { return true }

func (f *fakeKernelJournal) Tail(context.Context) (string, error) {
	if f.err != nil {
		return "", f.err
	}
	if len(f.msgs) == 0 {
		return "", nil
	}
	return "c" + strconv.Itoa(len(f.msgs)), nil
}

func (f *fakeKernelJournal) Read(_ context.Context, cursor string, since int64, limit int, fn func(string)) (string, error) {
	f.reads++
	f.lastFrom, f.since = cursor, since
	if f.err != nil {
		return "", f.err
	}
	start := 0
	if cursor != "" {
		for i := range f.msgs {
			if "c"+strconv.Itoa(i+1) == cursor {
				start = i + 1
			}
		}
	}
	last := ""
	for i := start; i < len(f.msgs) && i-start < limit; i++ {
		fn(f.msgs[i])
		last = "c" + strconv.Itoa(i+1)
	}
	return last, nil
}

func collectMAC(t *testing.T, h *procHost) (MACDenialStats, Result) {
	t.Helper()
	r := h.Collect(context.Background(), MACDenials, Env{Salt: testSalt})
	if r.Status != StatusOK {
		t.Fatalf("%+v", r)
	}
	return r.Data.(MACDenialStats), r
}

func commitMAC(t *testing.T, r Result) {
	t.Helper()
	if r.Commit == nil {
		t.Fatal("no commit")
	}
	if err := r.Commit(); err != nil {
		t.Fatal(err)
	}
}

func TestMACDenialsFromAuditLog(t *testing.T) {
	root := t.TempDir()
	write(t, root, "/proc/50/comm", "auditd\n", 0o444)
	write(t, root, "/var/log/audit/audit.log", "", 0o600)
	write(t, root, apparmorEnabledFile, "Y\n", 0o444)
	write(t, root, apparmorProfilesFile, "/usr/sbin/cupsd (enforce)\n/usr/bin/man (complain)\n", 0o444)
	log := filepath.Join(root, "var/log/audit/audit.log")
	appendFile(t, log, macFixture) // before the first run: skipped
	stateDir := t.TempDir()
	h := newProcHost(root, nil, nil, stateDir)
	h.kernelJournal = &fakeKernelJournal{err: errors.New("journal must not be read while auditd runs")}

	s, r := collectMAC(t, h)
	if s.LSM != lsmAppArmor || s.Mode != "enforcing" || s.Total != 0 || len(s.Denials) != 0 {
		t.Fatalf("first run read old denials: %+v", s)
	}
	commitMAC(t, r)
	appendFile(t, log, macFixture)
	s, r = collectMAC(t, h)
	if s.Total != 7 || len(s.Denials) != 6 || s.Denials[0].Count != 2 {
		t.Fatalf("second run: %+v", s)
	}
	// Not accepted: the next report reads the same denials again.
	if s2, _ := collectMAC(t, h); s2.Total != 7 {
		t.Fatalf("reread: %+v", s2)
	}
	commitMAC(t, r)
	// A restarted agent resumes from the saved position.
	h2 := newProcHost(root, nil, nil, stateDir)
	if s3, _ := collectMAC(t, h2); s3.Total != 0 {
		t.Fatalf("counted twice after restart: %+v", s3)
	}
}

func TestMACDenialsFromJournal(t *testing.T) {
	root := t.TempDir()
	write(t, root, selinuxEnforceFile, "0\n", 0o444)
	j := &fakeKernelJournal{msgs: []string{"old denial: " + strings.Split(journalFixture, "\n")[0]}}
	h := newProcHost(root, nil, nil, t.TempDir())
	h.kernelJournal = j

	s, r := collectMAC(t, h)
	if s.LSM != lsmSELinux || s.Mode != "permissive" || s.Total != 0 || j.reads != 0 {
		t.Fatalf("first run: %+v reads %d", s, j.reads)
	}
	commitMAC(t, r)
	for line := range strings.Lines(journalFixture) {
		j.msgs = append(j.msgs, strings.TrimSuffix(line, "\n"))
	}
	s, r = collectMAC(t, h)
	if s.Total != 3 || len(s.Denials) != 3 || j.lastFrom != "c1" {
		t.Fatalf("second run: %+v from %q", s, j.lastFrom)
	}
	commitMAC(t, r)
	if s, _ = collectMAC(t, h); s.Total != 0 || j.lastFrom != "c5" {
		t.Fatalf("third run: %+v from %q", s, j.lastFrom)
	}
}

func TestMACDenialsEmptyJournalStartsAtNow(t *testing.T) {
	root := t.TempDir()
	write(t, root, selinuxEnforceFile, "1\n", 0o444)
	j := &fakeKernelJournal{}
	h := newProcHost(root, nil, nil, "")
	now := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	h.now = func() time.Time { return now }
	h.kernelJournal = j
	_, r := collectMAC(t, h)
	commitMAC(t, r)
	j.msgs = []string{strings.Split(journalFixture, "\n")[0]}
	s, _ := collectMAC(t, h)
	if s.Mode != "enforcing" || s.Total != 1 || j.lastFrom != "" || j.since != now.Unix() {
		t.Fatalf("%+v from %q since %d", s, j.lastFrom, j.since)
	}
}

func TestMACDenialsStaleStartsAtEnd(t *testing.T) {
	root := t.TempDir()
	write(t, root, apparmorEnabledFile, "Y\n", 0o444)
	j := &fakeKernelJournal{msgs: []string{"x"}}
	h := newProcHost(root, nil, nil, "")
	now := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	h.now = func() time.Time { return now }
	h.kernelJournal = j
	_, r := collectMAC(t, h)
	commitMAC(t, r)
	j.msgs = append(j.msgs, strings.Split(journalFixture, "\n")[0])
	now = now.Add(authStaleAfter + time.Minute)
	if s, _ := collectMAC(t, h); s.Total != 0 || j.reads != 0 {
		t.Fatalf("a long pause reported old denials: %+v", s)
	}
}

func TestMACDenialsNoSource(t *testing.T) {
	// No LSM and nothing to read: ok with nothing to report.
	h := newProcHost(t.TempDir(), nil, nil, "")
	s, r := collectMAC(t, h)
	if s.LSM != lsmNone || s.Mode != "" || s.Total != 0 || s.Denials == nil || r.Commit != nil {
		t.Fatalf("%+v", s)
	}
	// AppArmor active but no log of its denials: unavailable.
	root := t.TempDir()
	write(t, root, apparmorEnabledFile, "Y\n", 0o444)
	r = newProcHost(root, nil, nil, "").Collect(context.Background(), MACDenials, Env{})
	if r.Status != StatusUnavailable || r.Reason == "" {
		t.Fatalf("%+v", r)
	}
}

func TestMACDenialsJournalError(t *testing.T) {
	root := t.TempDir()
	write(t, root, apparmorEnabledFile, "Y\n", 0o444)
	h := newProcHost(root, nil, nil, "")
	h.kernelJournal = &fakeKernelJournal{err: errors.New("boom")}
	if r := h.Collect(context.Background(), MACDenials, Env{}); r.Status != StatusError || r.Reason != "boom" {
		t.Fatalf("%+v", r)
	}
}

func TestActiveLSM(t *testing.T) {
	for _, tc := range []struct {
		name      string
		files     map[string]string
		lsm, mode string
	}{
		{"none", nil, lsmNone, ""},
		{"selinux enforcing", map[string]string{selinuxEnforceFile: "1\n"}, lsmSELinux, "enforcing"},
		{"selinux permissive", map[string]string{selinuxEnforceFile: "0\n"}, lsmSELinux, "permissive"},
		{"selinux disabled", map[string]string{selinuxConfigFile: "# x\nSELINUX=disabled\nSELINUXTYPE=targeted\n"}, lsmSELinux, "disabled"},
		{"selinux config enforcing but not mounted", map[string]string{selinuxConfigFile: "SELINUX=enforcing\n"}, lsmNone, ""},
		{"apparmor enforce", map[string]string{apparmorEnabledFile: "Y\n", apparmorProfilesFile: "a (complain)\nb (enforce)\n"}, lsmAppArmor, "enforcing"},
		{"apparmor complain", map[string]string{apparmorEnabledFile: "Y\n", apparmorProfilesFile: "a (complain)\n/usr/bin/x y (complain)\n"}, lsmAppArmor, "complain"},
		{"apparmor no profiles", map[string]string{apparmorEnabledFile: "Y\n", apparmorProfilesFile: ""}, lsmAppArmor, ""},
		{"apparmor off", map[string]string{apparmorEnabledFile: "N\n"}, lsmAppArmor, "disabled"},
	} {
		root := t.TempDir()
		for p, body := range tc.files {
			write(t, root, p, body, 0o444)
		}
		lsm, mode := newProcHost(root, nil, nil, "").activeLSM()
		if lsm != tc.lsm || mode != tc.mode {
			t.Errorf("%s: %q %q, want %q %q", tc.name, lsm, mode, tc.lsm, tc.mode)
		}
	}
}

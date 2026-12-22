//go:build linux

package security

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

const allKeysLoaded = "-w /usr/bin/sudo -p x -k pm_priv\n-w /usr/bin/su -p x -k pm_su\n-w /etc/passwd -p wa -k pm_file\n" +
	"-a always,exit -S all -F dir=/etc -F perm=a -F auid>=1000 -F auid!=-1 -F key=pm_perm\n-w /tmp -p x -k pm_tmpexec\n" +
	"-w /usr/bin/dpkg -p x -k pm_pkg\n-w /var/lib/dpkg -p wa -k pm_pkginfo\n"

// fakeRun answers commands from a table keyed by the command line; a missing
// entry is a program that is not installed.
type fakeRun struct {
	answers map[string]fakeAnswer
	calls   []string
}

type fakeAnswer struct {
	out string
	err error
}

func (f *fakeRun) run(_ context.Context, name string, args ...string) ([]byte, error) {
	line := strings.Join(append([]string{name}, args...), " ")
	f.calls = append(f.calls, line)
	a, ok := f.answers[line]
	if !ok {
		return nil, &exec.Error{Name: name, Err: exec.ErrNotFound}
	}
	return []byte(a.out), a.err
}

func installHost(t *testing.T, loaded string) (*procHost, string) {
	t.Helper()
	root := t.TempDir()
	for _, d := range append([]string{"etc/audit/rules.d"}, auditPermDirs...) {
		if err := os.MkdirAll(filepath.Join(root, d), 0o750); err != nil {
			t.Fatal(err)
		}
	}
	h := newProcHost(root, nil, nil, "")
	h.auditctl = fakeAuditctl(loaded, nil)
	return h, filepath.Join(root, AuditRulesFile)
}

func TestInstallAuditRules(t *testing.T) {
	h, dst := installHost(t, allKeysLoaded)
	f := &fakeRun{answers: map[string]fakeAnswer{"augenrules --load": {}}}
	if err := h.installAuditRules(context.Background(), f.run); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(dst)
	if err != nil || string(b) != AuditRules {
		t.Fatalf("rules file %q, %v", b, err)
	}
	if st, _ := os.Stat(dst); st.Mode().Perm() != 0o640 {
		t.Fatalf("mode %v", st.Mode().Perm())
	}
	if strings.Join(f.calls, "|") != "augenrules --load" {
		t.Fatalf("calls %v", f.calls)
	}
	if _, err := os.Stat(dst + ".patchmon-tmp"); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("temporary file left behind")
	}
}

func TestInstallAuditRulesWithoutAugenrules(t *testing.T) {
	h, _ := installHost(t, allKeysLoaded)
	f := &fakeRun{answers: map[string]fakeAnswer{"auditctl -R " + AuditRulesFile: {}}}
	if err := h.installAuditRules(context.Background(), f.run); err != nil {
		t.Fatal(err)
	}
	if strings.Join(f.calls, "|") != "augenrules --load|auditctl -R "+AuditRulesFile {
		t.Fatalf("calls %v", f.calls)
	}
}

func TestInstallAuditRulesLeavesSameFileAlone(t *testing.T) {
	h, dst := installHost(t, allKeysLoaded)
	if err := os.WriteFile(dst, []byte(AuditRules), 0o600); err != nil {
		t.Fatal(err)
	}
	f := &fakeRun{answers: map[string]fakeAnswer{"augenrules --load": {}}}
	if err := h.installAuditRules(context.Background(), f.run); err != nil {
		t.Fatal(err)
	}
	if st, _ := os.Stat(dst); st.Mode().Perm() != 0o600 {
		t.Fatalf("an identical file was rewritten (mode %v)", st.Mode().Perm())
	}
}

func TestInstallAuditRulesReplacesChangedFile(t *testing.T) {
	h, dst := installHost(t, allKeysLoaded)
	if err := os.WriteFile(dst, []byte("-w /etc/hosts -p wa -k other\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	f := &fakeRun{answers: map[string]fakeAnswer{"augenrules --load": {}}}
	if err := h.installAuditRules(context.Background(), f.run); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(dst); string(b) != AuditRules {
		t.Fatalf("rules file %q", b)
	}
}

func TestInstallAuditRulesFailures(t *testing.T) {
	loadErr := errors.New("exit status 1")
	cases := []struct {
		name    string
		noDir   bool
		loaded  string
		answers map[string]fakeAnswer
		want    string
	}{
		{name: "no auditd dir", noDir: true, want: "auditd is not installed"},
		{name: "no tools", answers: map[string]fakeAnswer{}, want: "auditd is not installed"},
		{name: "load fails", answers: map[string]fakeAnswer{"augenrules --load": {out: "Error sending add rule data request (Operation not permitted)\n", err: loadErr}},
			want: "loading the rules failed: exit status 1: Error sending add rule data request (Operation not permitted)"},
		{name: "locked", loaded: "-w /usr/bin/sudo -p x -k pm_priv\n", answers: map[string]fakeAnswer{
			"augenrules --load": {}, "auditctl -s": {out: "enabled 2\nfailure 1\npid 412\n"}}, want: "locked until it restarts"},
		{name: "locked old format", loaded: "No rules\n", answers: map[string]fakeAnswer{
			"augenrules --load": {}, "auditctl -s": {out: "AUDIT_STATUS: enabled=2 flag=1 pid=412\n"}}, want: "locked until it restarts"},
		{name: "keys missing", loaded: "-w /usr/bin/sudo -p x -k pm_priv\n", answers: map[string]fakeAnswer{
			"augenrules --load": {}, "auditctl -s": {out: "enabled 1\n"}}, want: "these keys are not active: pm_su, pm_file, pm_perm, pm_tmpexec, pm_pkg, pm_pkginfo"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			h, dst := installHost(t, c.loaded)
			if c.noDir {
				h = newProcHost(t.TempDir(), nil, nil, "")
			}
			f := &fakeRun{answers: c.answers}
			err := h.installAuditRules(context.Background(), f.run)
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("got %v, want %q", err, c.want)
			}
			if c.noDir {
				if len(f.calls) != 0 {
					t.Fatalf("ran %v without auditd", f.calls)
				}
				return
			}
			if b, _ := os.ReadFile(dst); string(b) != AuditRules {
				t.Fatalf("rules file %q", b)
			}
		})
	}
}

// A missing pm_perm folder would make auditctl stop the whole load, so the
// install refuses before writing anything and names the folder.
func TestInstallAuditRulesMissingPermDir(t *testing.T) {
	h, dst := installHost(t, allKeysLoaded)
	if err := os.Remove(h.path("/boot")); err != nil {
		t.Fatal(err)
	}
	f := &fakeRun{answers: map[string]fakeAnswer{"augenrules --load": {}}}
	err := h.installAuditRules(context.Background(), f.run)
	if err == nil || !strings.Contains(err.Error(), "/boot does not exist") {
		t.Fatalf("got %v", err)
	}
	if len(f.calls) != 0 {
		t.Fatalf("ran %v", f.calls)
	}
	if _, err := os.Stat(dst); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("rules file written")
	}
}

func TestInstallAuditRulesListFails(t *testing.T) {
	h, _ := installHost(t, "")
	h.auditctl = fakeAuditctl("", errors.New("auditctl -l: exit status 1"))
	f := &fakeRun{answers: map[string]fakeAnswer{"augenrules --load": {}}}
	err := h.installAuditRules(context.Background(), f.run)
	if err == nil || !strings.Contains(err.Error(), "could not be listed") {
		t.Fatalf("got %v", err)
	}
}

func TestOutputTail(t *testing.T) {
	if outputTail([]byte("  \n")) != "" {
		t.Fatal("blank output must add nothing")
	}
	long := strings.Repeat("a", 400) + "END"
	got := outputTail([]byte(long))
	if !strings.HasPrefix(got, ": ...") || !strings.HasSuffix(got, "END") || len([]rune(got)) != 2+3+300 {
		t.Fatalf("tail %q", got)
	}
}

package security

import (
	"slices"
	"testing"
)

func factor(fs []Factor, code string) (Factor, bool) {
	i := slices.IndexFunc(fs, func(f Factor) bool { return f.Code == code })
	if i < 0 {
		return Factor{}, false
	}
	return fs[i], true
}

func TestScoreNewSSHKey(t *testing.T) {
	_, fs := Score(Input{NewSSHKeys: []string{"user_1 ssh-ed25519 SHA256:b", "user_1 ssh-ed25519 SHA256:a", "user_1 ssh-ed25519 SHA256:a"}})
	f, ok := factor(fs, CodeNewSSHKey)
	if !ok || f.Points != 20 || f.Label != "2 new SSH login entries allowed" || f.Origin != OriginPatchMon ||
		!slices.Equal(f.Evidence, []string{"user_1 ssh-ed25519 SHA256:a", "user_1 ssh-ed25519 SHA256:b"}) {
		t.Fatalf("factor = %+v", f)
	}
	if _, fs := Score(Input{NewSSHKeys: []string{"x"}}); fs[0].Points != 10 || fs[0].Label != "1 new SSH login entry allowed" {
		t.Fatalf("one key = %+v", fs)
	}
}

func TestScoreUnitChangeLabel(t *testing.T) {
	_, fs := Score(Input{UnitChanges: []string{"/etc/systemd/system/a.service", "/etc/systemd/system/b.timer"}})
	f, ok := factor(fs, CodeUnitChange)
	if !ok || f.Points != 16 || f.Label != "2 systemd units changed" {
		t.Fatalf("factor = %+v", f)
	}
	if _, fs := Score(Input{UnitChanges: []string{"a", "b", "c"}}); fs[0].Points != 16 {
		t.Fatalf("cap = %+v", fs)
	}
}

func TestScoreNewKernelModule(t *testing.T) {
	_, fs := Score(Input{NewModules: []string{"a", "b", "c", "d"}})
	f, ok := factor(fs, CodeNewKernelModule)
	if !ok || f.Points != 15 || f.Label != "4 out-of-tree or unsigned kernel modules loaded" {
		t.Fatalf("factor = %+v", f)
	}
}

func TestScoreHiddenKernelTaint(t *testing.T) {
	_, fs := Score(Input{HiddenTaint: true})
	if f, ok := factor(fs, CodeHiddenKernelTaint); !ok || f.Points != 15 {
		t.Fatalf("factors = %+v", fs)
	}
}

func TestScoreSetuidNewVsChanged(t *testing.T) {
	_, fs := Score(Input{SetuidChanges: []SetuidChange{{Path: "/usr/bin/a", New: false}}})
	if f, _ := factor(fs, CodeSetuidChange); f.Points != 10 || f.Label != "1 privileged program added or changed" {
		t.Fatalf("changed = %+v", f)
	}
	_, fs = Score(Input{SetuidChanges: []SetuidChange{{Path: "/tmp/x", New: true}}})
	if f, _ := factor(fs, CodeSetuidChange); f.Points != 15 {
		t.Fatalf("new = %+v", f)
	}
	_, fs = Score(Input{SetuidChanges: []SetuidChange{{Path: "/tmp/x", New: true}, {Path: "/tmp/y", New: true}, {Path: "/usr/bin/a"}}})
	if f, _ := factor(fs, CodeSetuidChange); f.Points != 30 || len(f.Evidence) != 3 {
		t.Fatalf("cap = %+v", f)
	}
}

func TestScoreExplainedFilesZeroPoints(t *testing.T) {
	risk, fs := Score(Input{
		ExplainedFiles: []string{"/usr/bin/sudo", "/etc/systemd/system/x.service"},
		ConfigChanges:  []ConfigChange{{Path: "/etc/nginx/nginx.conf", Pkg: "nginx"}},
		Context:        Context{UpdatedPackages: map[string]bool{"nginx": true}},
	})
	f, ok := factor(fs, CodeDriftByUpdate)
	if risk != 0 || !ok || f.Points != 0 || f.Label != "3 file changes explained by a package update" || len(f.Evidence) != 3 {
		t.Fatalf("risk %d factors %+v", risk, fs)
	}
}

func TestScoreCheckTruncated(t *testing.T) {
	_, fs := Score(Input{TruncatedChecks: []string{"setuid", "ssh_keys", "systemd_units", "kernel_modules"}})
	f, ok := factor(fs, CodeCheckTruncated)
	if !ok || f.Points != 9 || f.Label != "4 checks hit a size limit" {
		t.Fatalf("factor = %+v", f)
	}
}

func TestScoreLikelyCompromiseSSHAndSetuid(t *testing.T) {
	want := "Suspicious program or temp-folder run together with a new port, password change, SSH key or setuid program"
	_, fs := Score(Input{TmpExecs: []string{"abc"}, NewSSHKeys: []string{"k"}})
	if f, ok := factor(fs, CodeLikelyCompromise); !ok || f.Label != want {
		t.Fatalf("ssh: %+v", fs)
	}
	if _, fs := Score(Input{TmpExecs: []string{"abc"}, SetuidChanges: []SetuidChange{{Path: "/tmp/x", New: true}}}); !slices.ContainsFunc(fs, func(f Factor) bool { return f.Code == CodeLikelyCompromise }) {
		t.Fatalf("new setuid: %+v", fs)
	}
	if _, fs := Score(Input{TmpExecs: []string{"abc"}, SetuidChanges: []SetuidChange{{Path: "/usr/bin/a"}}}); slices.ContainsFunc(fs, func(f Factor) bool { return f.Code == CodeLikelyCompromise }) {
		t.Fatalf("a changed (not new) setuid must not count: %+v", fs)
	}
}

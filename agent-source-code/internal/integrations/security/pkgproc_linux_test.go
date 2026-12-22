//go:build linux

package security

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

// pkgT0 is when the package run in these tests starts.
const pkgT0 = 1733400000

// pkgEv renders one audit event at sec: an exec (key pm_pkg) or a write
// (key pm_file) by pid, child of ppid, running exe, with PATH names.
func pkgEv(serial int, sec int64, key string, pid, ppid int, exe string, names ...string) string {
	var b strings.Builder
	sys := "59"
	if key == AuditKeyFile || key == AuditKeyPkgInfo {
		sys = "257"
	}
	fmt.Fprintf(&b, "type=SYSCALL msg=audit(%d.000:%d): arch=c000003e syscall=%s success=yes exit=0 ppid=%d pid=%d auid=4294967295 uid=0 exe=%q key=%q\n",
		sec, serial, sys, ppid, pid, exe, key)
	for i, n := range names {
		fmt.Fprintf(&b, "type=PATH msg=audit(%d.000:%d): item=%d name=%q nametype=NORMAL\n", sec, serial, i, n)
	}
	fmt.Fprintf(&b, "type=PROCTITLE msg=audit(%d.000:%d): proctitle=00\n", sec, serial)
	return b.String()
}

// dpkgRun is apt (pid 100, not watched) running dpkg (200), which runs a
// postinst (300) that runs pam-auth-update (400) and ucf (450).
func dpkgRun() string {
	return pkgEv(1, pkgT0, AuditKeyPkg, 200, 100, "/usr/bin/dpkg", "/usr/bin/dpkg") +
		pkgEv(2, pkgT0+1, AuditKeyPkg, 300, 200, "/usr/bin/dash", "/var/lib/dpkg/info/libpam-runtime.postinst", "/usr/bin/dash") +
		pkgEv(3, pkgT0+2, AuditKeyPkg, 400, 300, "/usr/bin/perl", "/usr/sbin/pam-auth-update", "/usr/bin/perl") +
		pkgEv(4, pkgT0+3, AuditKeyPkg, 450, 300, "/usr/bin/dash", "/usr/bin/ucf", "/usr/bin/dash")
}

// withSes puts the audit session ses on every event in log.
func withSes(log, ses string) string {
	return strings.ReplaceAll(log, " auid=", " ses="+ses+" auid=")
}

// pkgHits tallies log and returns path -> pkg_op for the file hits.
func pkgHits(t *testing.T, h *procHost, log string) map[string]bool {
	t.Helper()
	tl := h.newAuditTally(testSalt)
	tl.pkg = map[int]pkgProc{}
	for i, l := range strings.Split(log, "\n") {
		tl.line(l, int64(i), false)
	}
	tl.finish(-1)
	tl.attribute()
	hits, _ := tl.fileHits()
	return hitsByPath(hits)
}

func hitsByPath(hits []FileHit) map[string]bool {
	out := map[string]bool{}
	for _, x := range hits {
		if _, dup := out[x.Path]; dup {
			panic("two hits for " + x.Path)
		}
		out[x.Path] = x.PkgOp
	}
	return out
}

func TestPkgAttribution(t *testing.T) {
	cases := []struct {
		name string
		log  string
		want map[string]bool
	}{
		{"pam-auth-update under dpkg", dpkgRun() +
			pkgEv(10, pkgT0+4, AuditKeyFile, 400, 300, "/usr/bin/perl", "/etc/pam.d/common-auth"),
			map[string]bool{"/etc/pam.d/common-auth": true}},
		{"cp run by ucf (not watched) under dpkg", dpkgRun() +
			pkgEv(10, pkgT0+4, AuditKeyFile, 460, 450, "/usr/bin/cp", "/etc/ssh/sshd_config"),
			map[string]bool{"/etc/ssh/sshd_config": true}},
		{"sed run by the postinst", dpkgRun() +
			pkgEv(10, pkgT0+4, AuditKeyFile, 470, 300, "/usr/bin/sed", "/etc/pam.d/sshd"),
			map[string]bool{"/etc/pam.d/sshd": true}},
		{"a shell outside the package run, same second", dpkgRun() +
			pkgEv(10, pkgT0+4, AuditKeyFile, 900, 800, "/usr/bin/bash", "/etc/pam.d/sshd"),
			map[string]bool{"/etc/pam.d/sshd": false}},
		{"perl outside the package run", dpkgRun() +
			pkgEv(10, pkgT0+4, AuditKeyFile, 910, 1, "/usr/bin/perl", "/etc/pam.d/common-auth"),
			map[string]bool{"/etc/pam.d/common-auth": false}},
		{"pam-auth-update run by hand", pkgEv(1, pkgT0, AuditKeyPkg, 400, 800, "/usr/bin/perl", "/usr/sbin/pam-auth-update") +
			pkgEv(2, pkgT0+1, AuditKeyFile, 400, 800, "/usr/bin/perl", "/etc/pam.d/common-auth"),
			map[string]bool{"/etc/pam.d/common-auth": false}},
		{"a pid reused by a program no package manager started", dpkgRun() +
			pkgEv(10, pkgT0+60, AuditKeyPkg, 400, 800, "/usr/bin/perl", "/usr/sbin/pam-auth-update") +
			pkgEv(11, pkgT0+61, AuditKeyFile, 400, 800, "/usr/bin/perl", "/etc/pam.d/common-auth"),
			map[string]bool{"/etc/pam.d/common-auth": false}},
		{"a write before the package run started", pkgEv(1, pkgT0-5, AuditKeyFile, 400, 300, "/usr/bin/perl", "/etc/pam.d/common-auth") +
			dpkgRun(),
			map[string]bool{"/etc/pam.d/common-auth": false}},
		{"a write long after the package run", dpkgRun() +
			pkgEv(10, pkgT0+pkgProcTTL+60, AuditKeyFile, 470, 300, "/usr/bin/sed", "/etc/pam.d/sshd"),
			map[string]bool{"/etc/pam.d/sshd": false}},
		{"a program planted among the maintainer scripts is not dpkg",
			pkgEv(1, pkgT0, AuditKeyPkg, 700, 800, "/usr/bin/dash", "/var/lib/dpkg/info/dpkg", "/usr/bin/dash") +
				pkgEv(2, pkgT0+1, AuditKeyFile, 710, 700, "/usr/bin/sed", "/etc/pam.d/sshd"),
			map[string]bool{"/etc/pam.d/sshd": false}},
		// Root can write the unpacked control files with nothing logged as
		// dpkg's, so a new package's preinst starts no chain.
		{"a new package's preinst, from the unpacked control files", dpkgRun() +
			pkgEv(10, pkgT0+4, AuditKeyPkg, 320, 200, "/usr/bin/dash", "/var/lib/dpkg/tmp.ci/preinst", "/usr/bin/dash") +
			pkgEv(11, pkgT0+5, AuditKeyFile, 330, 320, "/usr/bin/sed", "/etc/pam.d/sshd"),
			map[string]bool{"/etc/pam.d/sshd": false}},
		{"debconf runs the postinst again below itself", dpkgRun() +
			pkgEv(10, pkgT0+4, AuditKeyPkg, 310, 300, "/usr/bin/dash", "/var/lib/dpkg/info/libpam-runtime.postinst", "/usr/bin/dash") +
			pkgEv(11, pkgT0+5, AuditKeyFile, 310, 300, "/usr/bin/dash", "/etc/pam.d/common-session"),
			map[string]bool{"/etc/pam.d/common-session": true}},
		// dpkg --pre-invoke and --post-invoke hooks run any command, as
		// children of dpkg. They start no chain.
		{"a shell a dpkg hook ran", dpkgRun() +
			pkgEv(10, pkgT0+4, AuditKeyFile, 500, 200, "/usr/bin/dash", "/etc/pam.d/sshd"),
			map[string]bool{"/etc/pam.d/sshd": false}},
		{"pam-auth-update run by a dpkg hook", dpkgRun() +
			pkgEv(10, pkgT0+4, AuditKeyPkg, 510, 200, "/usr/bin/perl", "/usr/sbin/pam-auth-update", "/usr/bin/perl") +
			pkgEv(11, pkgT0+5, AuditKeyFile, 510, 200, "/usr/bin/perl", "/etc/pam.d/common-auth"),
			map[string]bool{"/etc/pam.d/common-auth": false}},
		{"a program a dpkg hook ran below a shell", dpkgRun() +
			pkgEv(10, pkgT0+4, AuditKeyPkg, 520, 500, "/usr/bin/dash", "/usr/bin/ucf", "/usr/bin/dash") +
			pkgEv(11, pkgT0+5, AuditKeyFile, 530, 520, "/usr/bin/cp", "/etc/ssh/sshd_config"),
			map[string]bool{"/etc/ssh/sshd_config": false}},
		{"dpkg itself (the server trusts its writes by program)", dpkgRun() +
			pkgEv(10, pkgT0+4, AuditKeyFile, 200, 100, "/usr/bin/dpkg", "/etc/pam.d/sshd"),
			map[string]bool{"/etc/pam.d/sshd": false}},
		// RPM systems: scriptlets and hooks run through a shell the log
		// cannot tell apart, and rpm --eval runs Lua in rpm itself.
		{"rpm --eval and a scriptlet",
			pkgEv(1, pkgT0, AuditKeyPkg, 600, 1, "/usr/bin/rpm", "/usr/bin/rpm") +
				pkgEv(2, pkgT0+1, AuditKeyFile, 600, 1, "/usr/bin/rpm", "/etc/pam.d/system-auth") +
				pkgEv(3, pkgT0+2, AuditKeyFile, 610, 600, "/usr/bin/sh", "/etc/pam.d/password-auth"),
			map[string]bool{"/etc/pam.d/system-auth": false, "/etc/pam.d/password-auth": false}},
		{"a finished script's pid, reused below another parent", dpkgRun() +
			pkgEv(10, pkgT0+60, AuditKeyFile, 400, 900, "/usr/bin/bash", "/etc/pam.d/common-auth"),
			map[string]bool{"/etc/pam.d/common-auth": false}},
		{"a child of a script's pid in another audit session", dpkgRun() +
			withSes(pkgEv(10, pkgT0+4, AuditKeyFile, 470, 300, "/usr/bin/sed", "/etc/pam.d/sshd"), "7"),
			map[string]bool{"/etc/pam.d/sshd": false}},
		{"a script in another audit session", withSes(dpkgRun(), "7") +
			withSes(pkgEv(10, pkgT0+4, AuditKeyFile, 470, 300, "/usr/bin/sed", "/etc/pam.d/sshd"), "7"),
			map[string]bool{"/etc/pam.d/sshd": true}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			h := newProcHost(t.TempDir(), nil, nil, "")
			h.now = func() time.Time { return time.Unix(pkgT0+7200, 0) }
			got := pkgHits(t, h, c.log)
			if len(got) != len(c.want) {
				t.Fatalf("hits %v, want %v", got, c.want)
			}
			for p, w := range c.want {
				if got[p] != w {
					t.Errorf("%s pkg_op %v, want %v", p, got[p], w)
				}
			}
		})
	}
}

// pkgTally tallies log and runs attribute, as one read does.
func pkgTally(t *testing.T, h *procHost, log string) *auditTally {
	t.Helper()
	tl := h.newAuditTally(testSalt)
	tl.pkg = map[int]pkgProc{}
	for i, l := range strings.Split(log, "\n") {
		tl.line(l, int64(i), false)
	}
	tl.finish(-1)
	tl.attribute()
	return tl
}

// A maintainer script something other than dpkg wrote runs what that
// wrote, so its run starts no chain; dpkg writing it again (an upgrade or
// --reinstall unpacking the package's own) ends that. The writes are sent
// as hits, and make the read's local_pkgs true.
func TestPkgEditedScript(t *testing.T) {
	const postinst = "/var/lib/dpkg/info/libpam-runtime.postinst"
	const prerm = "/var/lib/dpkg/info/libpam-runtime.prerm"
	edit := func(serial int, sec int64, exe, path string) string {
		return pkgEv(serial, sec, AuditKeyPkgInfo, 900, 1, exe, path)
	}
	// dpkg (200) runs a script (300) whose child (400) writes PAM.
	run := func(script string, sec int64) string {
		return pkgEv(20, sec, AuditKeyPkg, 300, 200, "/usr/bin/dash", script, "/usr/bin/dash") +
			pkgEv(21, sec+1, AuditKeyPkg, 400, 300, "/usr/bin/perl", "/usr/sbin/pam-auth-update", "/usr/bin/perl") +
			pkgEv(22, sec+2, AuditKeyFile, 400, 300, "/usr/bin/perl", "/etc/pam.d/common-auth")
	}
	dpkg := pkgEv(10, pkgT0, AuditKeyPkg, 200, 100, "/usr/bin/dpkg", "/usr/bin/dpkg")
	for _, tc := range []struct {
		name string
		log  string
		want map[string]bool
		info bool
	}{
		{"edited, then run by an update", edit(1, pkgT0-10, "/usr/bin/vim", postinst) + dpkg + run(postinst, pkgT0+1),
			map[string]bool{postinst: false, "/etc/pam.d/common-auth": false}, true},
		{"edited through a link name", pkgEv(1, pkgT0-10, AuditKeyPkgInfo, 900, 1, "/usr/bin/cp", "/var/lib/dpkg/info/../info/libpam-runtime.postinst") +
			dpkg + run(postinst, pkgT0+1),
			map[string]bool{"/var/lib/dpkg/info/libpam-runtime.postinst": false, "/etc/pam.d/common-auth": false}, true},
		{"another script edited", edit(1, pkgT0-10, "/usr/bin/vim", prerm) + dpkg + run(postinst, pkgT0+1),
			map[string]bool{prerm: false, "/etc/pam.d/common-auth": true}, true},
		// --reinstall runs the old (edited) prerm, unpacks, then runs the
		// new postinst.
		{"--reinstall: the edited prerm, then dpkg's own postinst", edit(1, pkgT0-10, "/usr/bin/vim", prerm) + edit(2, pkgT0-9, "/usr/bin/vim", postinst) + dpkg +
			run(prerm, pkgT0+1) +
			pkgEv(30, pkgT0+5, AuditKeyPkgInfo, 200, 100, "/usr/bin/dpkg", postinst) +
			pkgEv(31, pkgT0+6, AuditKeyPkg, 310, 200, "/usr/bin/dash", postinst, "/usr/bin/dash") +
			pkgEv(32, pkgT0+7, AuditKeyFile, 310, 200, "/usr/bin/dash", "/etc/pam.d/common-session"),
			map[string]bool{prerm: false, postinst: false, "/etc/pam.d/common-auth": false, "/etc/pam.d/common-session": true}, true},
		{"edited after dpkg wrote it", dpkg + pkgEv(30, pkgT0, AuditKeyPkgInfo, 200, 100, "/usr/bin/dpkg", postinst) +
			edit(1, pkgT0+1, "/usr/bin/vim", postinst) + run(postinst, pkgT0+2),
			map[string]bool{postinst: false, "/etc/pam.d/common-auth": false}, true},
		{"only dpkg wrote it", dpkg + pkgEv(30, pkgT0, AuditKeyPkgInfo, 200, 100, "/usr/bin/dpkg", postinst) + run(postinst, pkgT0+1),
			map[string]bool{"/etc/pam.d/common-auth": true}, false},
		// A failed write is reported, as for pm_file, but changed nothing.
		{"a failed write", strings.Replace(edit(1, pkgT0-10, "/usr/bin/vim", postinst), "success=yes", "success=no", 1) + dpkg + run(postinst, pkgT0+1),
			map[string]bool{postinst: false, "/etc/pam.d/common-auth": true}, false},
		// apt's lock files and dpkg's status are under the watched folder.
		{"apt took its lock", pkgEv(1, pkgT0-10, AuditKeyPkgInfo, 100, 1, "/usr/bin/apt", "/var/lib/dpkg/lock-frontend") +
			pkgEv(2, pkgT0-9, AuditKeyPkgInfo, 100, 1, "/usr/bin/apt", "/var/lib/dpkg/info-old/x.postinst") + dpkg + run(postinst, pkgT0+1),
			map[string]bool{"/etc/pam.d/common-auth": true}, false},
		{"a file list edited", edit(1, pkgT0-10, "/usr/bin/vim", "/var/lib/dpkg/info/libpam-runtime.list") + dpkg + run(postinst, pkgT0+1),
			map[string]bool{"/var/lib/dpkg/info/libpam-runtime.list": false, "/etc/pam.d/common-auth": true}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newProcHost(t.TempDir(), nil, nil, "")
			h.now = func() time.Time { return time.Unix(pkgT0+7200, 0) }
			tl := pkgTally(t, h, tc.log)
			hits, _ := tl.fileHits()
			if got := hitsByPath(hits); !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("hits %v, want %v", got, tc.want)
			}
			if got := tl.infoWritten(); got != tc.info {
				t.Fatalf("infoWritten %v, want %v", got, tc.info)
			}
		})
	}
}

// An edit in one read voids a run of that script in a later one, also
// after a restart; the read with the edit says local_pkgs.
func TestPkgEditedScriptAcrossReads(t *testing.T) {
	const postinst = "/var/lib/dpkg/info/libpam-runtime.postinst"
	h, _, log := auditHost(t)
	h.now = func() time.Time { return time.Unix(pkgT0+10, 0) }
	collectAll(t, h)
	appendFile(t, log, pkgEv(1, pkgT0, AuditKeyPkgInfo, 900, 1, "/usr/bin/vim", postinst))
	_, f, _ := collectAll(t, h)
	if !f.LocalPkgs || !reflect.DeepEqual(hitsByPath(f.Hits), map[string]bool{postinst: false}) {
		t.Fatalf("edit read: local %v hits %+v", f.LocalPkgs, f.Hits)
	}

	h2 := newProcHost(h.root, nil, nil, h.stateDir)
	h2.auditctl, h2.now = h.auditctl, h.now
	appendFile(t, log, dpkgRun()+pkgEv(10, pkgT0+5, AuditKeyFile, 400, 300, "/usr/bin/perl", "/etc/pam.d/common-auth"))
	_, f, _ = collectAll(t, h2)
	if got := hitsByPath(f.Hits); len(got) != 1 || got["/etc/pam.d/common-auth"] {
		t.Fatalf("run of the edited script: %+v", f.Hits)
	}
}

// The edited set kept between reads is capped, newest first, and once
// any were dropped every script counts as edited.
func TestEditedScriptsCapped(t *testing.T) {
	tl := (&procHost{}).newAuditTally(testSalt)
	var next auditPos
	tl.edited["/var/lib/dpkg/info/p0.postinst"] = 1
	tl.saveEdited(&next)
	if len(next.EditedScripts) != 1 || next.EditedOverflow {
		t.Fatalf("under the cap: %+v", next)
	}
	for i := range editedMax + 5 {
		tl.edited[fmt.Sprintf("/var/lib/dpkg/info/p%d.postinst", i)] = int64(i)
	}
	tl.saveEdited(&next)
	if len(next.EditedScripts) != editedMax || !next.EditedOverflow {
		t.Fatalf("%d kept, overflow %v", len(next.EditedScripts), next.EditedOverflow)
	}
	if _, ok := next.EditedScripts["/var/lib/dpkg/info/p4.postinst"]; ok {
		t.Fatal("an oldest edit kept")
	}
	if _, ok := next.EditedScripts[fmt.Sprintf("/var/lib/dpkg/info/p%d.postinst", editedMax+4)]; !ok {
		t.Fatal("the newest edit dropped")
	}
	// Once set, the flag stays with nothing edited.
	tl.edited, tl.editedOver = map[string]int64{}, true
	tl.saveEdited(&next)
	if next.EditedScripts != nil || !next.EditedOverflow {
		t.Fatalf("after overflow: %+v", next)
	}
	(&procHost{}).newAuditTally(testSalt).saveEdited(&next)
	if next.EditedScripts != nil || next.EditedOverflow {
		t.Fatalf("empty set saved: %+v", next)
	}
}

// Root edits a script, then enough others to push its mark out of the
// saved set: a later run of it is still not a package update.
func TestEditedScriptsFlooded(t *testing.T) {
	const postinst = "/var/lib/dpkg/info/libpam-runtime.postinst"
	h, _, log := auditHost(t)
	h.now = func() time.Time { return time.Unix(pkgT0+10, 0) }
	collectAll(t, h)
	var b strings.Builder
	b.WriteString(pkgEv(1, pkgT0, AuditKeyPkgInfo, 900, 1, "/usr/bin/vim", postinst))
	for i := range editedMax {
		b.WriteString(pkgEv(2+i, pkgT0+1, AuditKeyPkgInfo, 901, 1, "/usr/bin/touch", fmt.Sprintf("/var/lib/dpkg/info/p%d.postinst", i)))
	}
	appendFile(t, log, b.String())
	collectAll(t, h)

	h2 := newProcHost(h.root, nil, nil, h.stateDir)
	h2.auditctl, h2.now = h.auditctl, h.now
	appendFile(t, log, dpkgRun()+pkgEv(10, pkgT0+5, AuditKeyFile, 400, 300, "/usr/bin/perl", "/etc/pam.d/common-auth"))
	_, f, _ := collectAll(t, h2)
	if got := hitsByPath(f.Hits); len(got) != 1 || got["/etc/pam.d/common-auth"] {
		t.Fatalf("run of the flooded-out script: %+v", f.Hits)
	}
}

// A package run that spans reports: the scripts started in one read are
// known in the next, also after a restart.
func TestPkgAttributionAcrossReads(t *testing.T) {
	h, _, log := auditHost(t)
	h.now = func() time.Time { return time.Unix(pkgT0+10, 0) }
	collectAll(t, h)
	appendFile(t, log, dpkgRun())
	collectAll(t, h)

	h2 := newProcHost(h.root, nil, nil, h.stateDir)
	h2.auditctl, h2.now = h.auditctl, h.now
	appendFile(t, log, pkgEv(10, pkgT0+20, AuditKeyFile, 400, 300, "/usr/bin/perl", "/etc/pam.d/common-auth")+
		pkgEv(11, pkgT0+21, AuditKeyFile, 900, 800, "/usr/bin/bash", "/etc/pam.d/sshd"))
	_, f, _ := collectAll(t, h2)
	got := hitsByPath(f.Hits)
	if !got["/etc/pam.d/common-auth"] || got["/etc/pam.d/sshd"] {
		t.Fatalf("hits %+v", f.Hits)
	}
}

// A writer the log does not link to a script (a grandchild of one, run by
// a program the rules do not watch) counts when it still runs below a
// marked script that is still running.
func TestPkgAttributionFromProc(t *testing.T) {
	root := t.TempDir()
	h := newProcHost(root, nil, nil, "")
	// Booted at pkgT0-1000; now is pkgT0+100.
	h.now = func() time.Time { return time.Unix(pkgT0+100, 0) }
	write(t, root, "/proc/uptime", "1100.00 2000.00\n", 0o444)
	ticks := func(sec int64) uint64 { return uint64((sec - (pkgT0 - 1000)) * clockTicks) }
	proc := func(pid, ppid int, exe string, started int64) {
		write(t, root, fmt.Sprintf("/proc/%d/stat", pid), statLine(pid, filepath.Base(exe), "S", ppid, 0, ticks(started), 100), 0o444)
		if err := os.Symlink(exe, filepath.Join(root, fmt.Sprintf("/proc/%d/exe", pid))); err != nil {
			t.Fatal(err)
		}
	}
	proc(200, 100, "/usr/bin/dpkg", pkgT0)
	proc(300, 200, "/usr/bin/dash", pkgT0+1) // the postinst
	proc(960, 300, "/usr/bin/bash", pkgT0+2) // a shell it ran
	proc(965, 960, "/usr/bin/sed", pkgT0+3)  // the shell's child: the writer
	proc(970, 960, "/usr/bin/sed", pkgT0+50) // pid reused after the write
	proc(950, 1, "/usr/bin/zypper", pkgT0-10)
	proc(980, 950, "/usr/bin/bash", pkgT0-5)
	proc(350, 1, "/usr/bin/bash", pkgT0+20) // reused a finished script's pid
	got := pkgHits(t, h, dpkgRun()+
		pkgEv(10, pkgT0+1, AuditKeyPkg, 350, 200, "/usr/bin/dash", "/var/lib/dpkg/info/openssh-server.postinst", "/usr/bin/dash")+
		pkgEv(11, pkgT0+5, AuditKeyFile, 965, 960, "/usr/bin/sed", "/etc/pam.d/a")+
		pkgEv(12, pkgT0+5, AuditKeyFile, 970, 1, "/usr/bin/sed", "/etc/pam.d/b")+
		pkgEv(13, pkgT0+5, AuditKeyFile, 980, 950, "/usr/bin/bash", "/etc/pam.d/c")+
		pkgEv(14, pkgT0+30, AuditKeyFile, 355, 350, "/usr/bin/bash", "/etc/pam.d/d")+
		// The reused pid itself, below the parent the script had: an
		// unwatched program the rules logged no exec for.
		pkgEv(15, pkgT0+30, AuditKeyFile, 350, 200, "/usr/bin/bash", "/etc/pam.d/e"))
	want := map[string]bool{"/etc/pam.d/a": true, "/etc/pam.d/b": false, "/etc/pam.d/c": false, "/etc/pam.d/d": false, "/etc/pam.d/e": false}
	for p, w := range want {
		if got[p] != w {
			t.Errorf("%s pkg_op %v, want %v", p, got[p], w)
		}
	}
}

func TestPkgProcsPruned(t *testing.T) {
	h := newProcHost(t.TempDir(), nil, nil, "")
	h.now = func() time.Time { return time.Unix(pkgT0, 0) }
	tl := h.newAuditTally(nil)
	tl.pkg = map[int]pkgProc{1: {Since: pkgT0 - 10, Seen: pkgT0 - 10}, 2: {Since: pkgT0 - 2*pkgProcTTL, Seen: pkgT0 - pkgProcTTL - 1}}
	for i := range pkgProcMax + 10 {
		tl.pkg[1000+i] = pkgProc{Since: pkgT0 - 100, Seen: pkgT0 - 100}
	}
	got := tl.pkgProcs()
	if len(got) != pkgProcMax {
		t.Fatalf("kept %d, want %d", len(got), pkgProcMax)
	}
	if _, ok := got[1]; !ok {
		t.Error("the most recent process was dropped")
	}
	if _, ok := got[2]; ok {
		t.Error("a process not seen within pkgProcTTL was kept")
	}
}

// When the wall clock moves against /proc between reads, the scripts
// carried from the last read are dropped: their times no longer compare
// with process start times, so no write is taken as theirs.
func TestPkgAttributionClockStep(t *testing.T) {
	for _, tc := range []struct {
		name string
		step int64
		want bool
	}{{"no step", 0, true}, {"clock set forward", 3600, false}, {"clock set back", -120, false}} {
		t.Run(tc.name, func(t *testing.T) {
			h, root, log := auditHost(t)
			now := time.Unix(pkgT0+10, 0)
			h.now = func() time.Time { return now }
			collectAll(t, h)
			appendFile(t, log, dpkgRun())
			collectAll(t, h)
			// Ten seconds pass by both clocks, then the wall clock steps.
			now = now.Add(time.Duration(10+tc.step) * time.Second)
			write(t, root, "/proc/uptime", "1010.00 2000.00\n", 0o444)
			appendFile(t, log, pkgEv(10, pkgT0+20, AuditKeyFile, 400, 300, "/usr/bin/perl", "/etc/pam.d/common-auth"))
			_, f, _ := collectAll(t, h)
			if got := hitsByPath(f.Hits); got["/etc/pam.d/common-auth"] != tc.want {
				t.Fatalf("pkg_op %v, want %v (%+v)", got["/etc/pam.d/common-auth"], tc.want, f.Hits)
			}
		})
	}
}

// Without /proc/uptime the agent cannot check process start times, so it
// marks no write as a script's.
func TestPkgAttributionNeedsUptime(t *testing.T) {
	h, root, log := auditHost(t)
	h.now = func() time.Time { return time.Unix(pkgT0+10, 0) }
	if err := os.Remove(filepath.Join(root, "proc/uptime")); err != nil {
		t.Fatal(err)
	}
	collectAll(t, h)
	appendFile(t, log, dpkgRun()+pkgEv(10, pkgT0+4, AuditKeyFile, 400, 300, "/usr/bin/perl", "/etc/pam.d/common-auth"))
	_, f, _ := collectAll(t, h)
	if got := hitsByPath(f.Hits); got["/etc/pam.d/common-auth"] {
		t.Fatalf("marked without uptime: %+v", f.Hits)
	}
}

// Past the hit limit, package program writes are cut before anyone
// else's, however often they wrote: a person's write must reach the
// server, and truncated tells it some hits are missing.
func TestFileHitsKeepsNonPackageWrites(t *testing.T) {
	h := newProcHost(t.TempDir(), nil, nil, "")
	var b strings.Builder
	serial := 0
	for i := range auditMaxHits + 5 {
		for range 3 {
			serial++
			b.WriteString(pkgEv(serial, pkgT0, AuditKeyFile, 200, 100, "/usr/bin/dpkg", fmt.Sprintf("/etc/pam.d/p%04d", i)))
		}
	}
	serial++
	b.WriteString(pkgEv(serial, pkgT0, AuditKeyFile, 900, 1, "/usr/bin/vim", "/etc/pam.d/sshd"))
	tl := h.newAuditTally(testSalt)
	tl.pkg = map[int]pkgProc{}
	for i, l := range strings.Split(b.String(), "\n") {
		tl.line(l, int64(i), false)
	}
	tl.finish(-1)
	hits, truncated := tl.fileHits()
	if len(hits) != auditMaxHits || !truncated {
		t.Fatalf("%d hits, truncated %v", len(hits), truncated)
	}
	if hits[0].Path != "/etc/pam.d/sshd" || hits[0].Exe != "/usr/bin/vim" {
		t.Fatalf("first hit %+v, want the vim write", hits[0])
	}
	if few, cut := (&auditTally{}).fileHits(); len(few) != 0 || cut {
		t.Fatalf("empty: %v %v", few, cut)
	}
}

// fakeLocal is a pkgDB that answers LocalPkgs.
type fakeLocal struct {
	*fakePkgDB
	local bool
	asked *[]localPkgQuery
}

func (f fakeLocal) LocalPkgs(_ context.Context, q localPkgQuery) bool {
	*f.asked = append(*f.asked, q)
	return f.local
}

// The local package check runs only when dpkg, or one of its scripts,
// wrote a watched file. A script's package is checked from when its dpkg
// run started; a chain keeps the package that started it, even when it
// runs another package's script.
func TestCheckLocalPkgs(t *testing.T) {
	at := func(sec int64) time.Time { return time.Unix(sec, 0) }
	chain := func(script string) string {
		return pkgEv(1, pkgT0, AuditKeyPkg, 200, 100, "/usr/bin/dpkg", "/usr/bin/dpkg") +
			pkgEv(2, pkgT0+1, AuditKeyPkg, 300, 200, "/usr/bin/dash", script, "/usr/bin/dash")
	}
	for _, tc := range []struct {
		name  string
		log   string
		local bool
		want  bool
		q     *localPkgQuery // nil: not asked
	}{
		{"dpkg wrote, local version", pkgEv(1, pkgT0+50, AuditKeyFile, 200, 100, "/usr/bin/dpkg", "/etc/pam.d/sshd.dpkg-new") +
			pkgEv(2, pkgT0+40, AuditKeyFile, 200, 100, "/usr/bin/dpkg", "/etc/pam.d/login"), true, true,
			&localPkgQuery{Paths: []string{"/etc/pam.d/login", "/etc/pam.d/sshd"}, PathsSince: at(pkgT0 + 40 - pkgProcTTL - 1)}},
		{"dpkg wrote, offered versions", pkgEv(1, pkgT0, AuditKeyFile, 200, 100, "/bin/dpkg", "/etc/pam.d/sshd"), false, false,
			&localPkgQuery{Paths: []string{"/etc/pam.d/sshd"}, PathsSince: at(pkgT0 - pkgProcTTL - 1)}},
		{"a script wrote", dpkgRun() + pkgEv(10, pkgT0+4, AuditKeyFile, 400, 300, "/usr/bin/perl", "/etc/pam.d/common-auth"), true, true,
			&localPkgQuery{Pkgs: []string{"libpam-runtime"}, PkgsSince: at(pkgT0 - 1)}},
		{"a new package's script wrote", chain("/var/lib/dpkg/tmp.ci/preinst") +
			pkgEv(10, pkgT0+2, AuditKeyFile, 300, 200, "/usr/bin/dash", "/etc/pam.d/sshd"), true, false, nil},
		{"a script with no package name wrote", chain("/var/lib/dpkg/info/:amd64.postinst") +
			pkgEv(10, pkgT0+2, AuditKeyFile, 300, 200, "/usr/bin/dash", "/etc/pam.d/sshd"), true, true,
			&localPkgQuery{Since: at(pkgT0 - 1)}},
		{"a script ran another package's script", chain("/var/lib/dpkg/info/evil:amd64.postinst") +
			pkgEv(3, pkgT0+2, AuditKeyPkg, 350, 300, "/usr/bin/dash", "/var/lib/dpkg/info/openssh-server.postinst", "/usr/bin/dash") +
			pkgEv(10, pkgT0+3, AuditKeyFile, 350, 300, "/usr/bin/dash", "/etc/ssh/sshd_config"), true, true,
			&localPkgQuery{Pkgs: []string{"evil"}, PkgsSince: at(pkgT0 - 1)}},
		{"only a person wrote", pkgEv(1, pkgT0, AuditKeyFile, 900, 1, "/usr/bin/vim", "/etc/pam.d/sshd"), true, false, nil},
		{"pacman wrote", pkgEv(1, pkgT0, AuditKeyFile, 900, 1, "/usr/bin/pacman", "/etc/pam.d/sshd"), true, false, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var asked []localPkgQuery
			root := t.TempDir()
			write(t, root, "/proc/uptime", "1100.00 2000.00\n", 0o444)
			h := newProcHost(root, fakeLocal{fakePkgDB: &fakePkgDB{}, local: tc.local, asked: &asked}, nil, "")
			h.now = func() time.Time { return time.Unix(pkgT0+100, 0) }
			tl := h.newAuditTally(testSalt)
			tl.pkg = map[int]pkgProc{}
			for i, l := range strings.Split(tc.log, "\n") {
				tl.line(l, int64(i), false)
			}
			tl.finish(-1)
			tl.attribute()
			if got := tl.checkLocalPkgs(context.Background()); got != tc.want {
				t.Fatalf("local %v, want %v", got, tc.want)
			}
			switch {
			case tc.q == nil && len(asked) != 0:
				t.Fatalf("asked %+v", asked)
			case tc.q != nil && (len(asked) != 1 || !reflect.DeepEqual(asked[0], *tc.q)):
				t.Fatalf("asked %+v, want %+v", asked, *tc.q)
			}
		})
	}
	// A pkgDB that cannot tell (tests, FreeBSD) reports nothing.
	h := newProcHost(t.TempDir(), nil, nil, "")
	tl := h.newAuditTally(testSalt)
	tl.done = []*auditEvent{{keys: []string{AuditKeyFile}, exe: "/usr/bin/dpkg", at: pkgT0}}
	if tl.checkLocalPkgs(context.Background()) {
		t.Fatal("no pkgDB: local")
	}
}

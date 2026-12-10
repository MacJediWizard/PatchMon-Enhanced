//go:build linux

package security

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

var unitSalt = []byte("salt")

// collectUnits runs systemd_units against a fixture root.
func collectUnits(t *testing.T, h *procHost) UnitsData {
	t.Helper()
	return collectUnitsCtx(context.Background(), t, h)
}

func collectUnitsCtx(ctx context.Context, t *testing.T, h *procHost) UnitsData {
	t.Helper()
	res := h.Collect(ctx, SystemdUnits, Env{Salt: unitSalt})
	if res.Status != StatusOK || !res.Hashed {
		t.Fatalf("status %s (%s)", res.Status, res.Reason)
	}
	return res.Data.(UnitsData)
}

func unitsByPath(d UnitsData) map[string]Unit {
	m := make(map[string]Unit, len(d.Units))
	for _, u := range d.Units {
		m[u.Path] = u
	}
	return m
}

func systemdRoot(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "/etc/systemd/system"), 0o755); err != nil {
		t.Fatal(err)
	}
	return root
}

func TestSystemdUnitsHashesFilesAndLinks(t *testing.T) {
	root := systemdRoot(t)
	write(t, root, "/etc/systemd/system/foo.service", "[Service]\nExecStart=/bin/foo\n", 0o644)
	link(t, root, "/etc/systemd/system/bar.service", "/usr/lib/systemd/system/bar.service")
	link(t, root, "/etc/systemd/system/masked.service", "/dev/null")
	write(t, root, "/etc/systemd/system/fifo-like", "", 0o644)
	got := unitsByPath(collectUnits(t, newProcHost(root, &fakePkgDB{}, nil, "")))

	foo := got["/etc/systemd/system/foo.service"]
	if foo.SHA256 != sha256Hex([]byte("[Service]\nExecStart=/bin/foo\n")) || foo.Mode != "0644" || foo.Owner == "" || foo.Link != "" {
		t.Fatalf("file unit = %+v", foo)
	}
	bar := got["/etc/systemd/system/bar.service"]
	if bar.SHA256 != sha256Hex([]byte("link:/usr/lib/systemd/system/bar.service")) || bar.Link != "/usr/lib/systemd/system/bar.service" || bar.Mode != "" {
		t.Fatalf("link unit = %+v", bar)
	}
	if m := got["/etc/systemd/system/masked.service"]; m.Link != "/dev/null" {
		t.Fatalf("masked unit = %+v", m)
	}
}

func TestSystemdUnitsDropInsWantsUpholds(t *testing.T) {
	root := systemdRoot(t)
	write(t, root, "/etc/systemd/system/foo.service.d/override.conf", "[Service]\nUser=nobody\n", 0o644)
	link(t, root, "/etc/systemd/system/multi-user.target.wants/foo.service", "/etc/systemd/system/foo.service")
	link(t, root, "/etc/systemd/system/a.target.upholds/b.service", "../b.service")
	link(t, root, "/etc/systemd/system/a.target.requires/c.service", "/usr/lib/systemd/system/c.service")
	got := unitsByPath(collectUnits(t, newProcHost(root, &fakePkgDB{}, nil, "")))
	for _, p := range []string{
		"/etc/systemd/system/foo.service.d/override.conf",
		"/etc/systemd/system/multi-user.target.wants/foo.service",
		"/etc/systemd/system/a.target.upholds/b.service",
		"/etc/systemd/system/a.target.requires/c.service",
	} {
		if _, ok := got[p]; !ok {
			t.Errorf("%s not reported; got %v", p, got)
		}
	}
	if _, ok := got["/etc/systemd/system/foo.service.d"]; ok {
		t.Error("a folder was reported as a unit")
	}
}

func TestSystemdUnitsGeneratorsScanned(t *testing.T) {
	root := systemdRoot(t)
	write(t, root, "/etc/systemd/system-generators/evil", "#!/bin/sh\n", 0o755)
	write(t, root, "/usr/lib/systemd/user-environment-generators/env", "#!/bin/sh\n", 0o755)
	write(t, root, "/usr/lib/systemd/system-generators/sub/deep", "x", 0o755) // depth 2: not a generator
	got := unitsByPath(collectUnits(t, newProcHost(root, &fakePkgDB{}, nil, "")))
	if g := got["/etc/systemd/system-generators/evil"]; g.Mode != "0755" {
		t.Fatalf("generator = %+v", g)
	}
	if _, ok := got["/usr/lib/systemd/user-environment-generators/env"]; !ok {
		t.Fatal("environment generator not reported")
	}
	if _, ok := got["/usr/lib/systemd/system-generators/sub/deep"]; ok {
		t.Fatal("generator roots are walked deeper than depth 1")
	}
}

func TestSystemdUnitsUserDirsScanned(t *testing.T) {
	root := systemdRoot(t)
	write(t, root, "/etc/systemd/user/agent.service", "x", 0o644)
	write(t, root, "/usr/lib/systemd/user/pipewire.service", "y", 0o644)
	write(t, root, "/usr/local/lib/systemd/user/local.service", "z", 0o644)
	got := unitsByPath(collectUnits(t, newProcHost(root, &fakePkgDB{}, nil, "")))
	for _, p := range []string{"/etc/systemd/user/agent.service", "/usr/lib/systemd/user/pipewire.service", "/usr/local/lib/systemd/user/local.service"} {
		if u, ok := got[p]; !ok || u.Scope != "" {
			t.Errorf("%s = %+v, %v", p, u, ok)
		}
	}
}

func TestSystemdUnitsHomeUserUnitsScope(t *testing.T) {
	root := systemdRoot(t)
	write(t, root, "/etc/passwd", "alice:x:1000:1000::/home/alice:/bin/bash\n", 0o644)
	write(t, root, "/home/alice/.config/systemd/user/miner.service", "[Service]\nExecStart=/tmp/x\n", 0o644)
	write(t, root, "/home/alice/.config/systemd/user/default.target.wants/x/too-deep.service", "x", 0o644)
	link(t, root, "/home/alice/.config/systemd/user/default.target.wants/miner.service", "/home/alice/.config/systemd/user/miner.service")
	write(t, root, "/etc/secret", "outside", 0o644)
	link(t, root, "/home/alice/.config/systemd/user/escape.service", "../../../../../etc/secret")
	db := &fakePkgDB{}
	d := collectUnits(t, newProcHost(root, db, nil, ""))
	alias := aliasAnyHome("/home/alice", "alice", unitSalt) + "/.config/systemd/user"
	got := unitsByPath(d)
	m, ok := got[alias+"/miner.service"]
	if !ok || m.Scope != "user" || m.SHA256 != sha256Hex([]byte("[Service]\nExecStart=/tmp/x\n")) {
		t.Fatalf("user unit = %+v, %v; got %v", m, ok, got)
	}
	if w := got[alias+"/default.target.wants/miner.service"]; w.Scope != "user" || w.Link == "" || strings.Contains(w.Link, "alice") {
		t.Fatalf("user wants link = %+v", w)
	}
	if e := got[alias+"/escape.service"]; e.Link != "../../../../../etc/secret" || e.SHA256 != sha256Hex([]byte("link:../../../../../etc/secret")) {
		t.Fatalf("escaping link = %+v (must be reported, never followed)", e)
	}
	if _, ok := got[alias+"/default.target.wants/x/too-deep.service"]; ok {
		t.Fatal("user units walked deeper than depth 2")
	}
	for _, u := range d.Units {
		if strings.Contains(u.Path, "alice") {
			t.Fatalf("username leaked in %q", u.Path)
		}
	}
	for _, p := range db.batchPaths {
		if strings.Contains(p, "alice") {
			t.Fatalf("user unit %q was sent to the package lookup", p)
		}
	}
}

func TestSystemdUnitsSkipsRun(t *testing.T) {
	root := systemdRoot(t)
	write(t, root, "/run/systemd/system/docker-abc.scope", "x", 0o644)
	write(t, root, "/run/systemd/transient/run-u1.service", "x", 0o644)
	write(t, root, "/run/systemd/generator/x.service", "x", 0o644)
	d := collectUnits(t, newProcHost(root, &fakePkgDB{}, nil, ""))
	for _, u := range d.Units {
		if strings.HasPrefix(u.Path, "/run/") {
			t.Fatalf("/run scanned: %s", u.Path)
		}
	}
}

func TestSystemdUnitsMergedUsrDedup(t *testing.T) {
	root := systemdRoot(t)
	write(t, root, "/usr/lib/systemd/system/ssh.service", "x", 0o644)
	link(t, root, "/lib", "usr/lib")
	// dpkg recorded the pre-merge name.
	db := &fakePkgDB{owners: map[string]string{"/lib/systemd/system/ssh.service": "openssh-server"}}
	d := collectUnits(t, newProcHost(root, db, nil, ""))
	n := 0
	for _, u := range d.Units {
		if strings.HasSuffix(u.Path, "/ssh.service") {
			n++
			if u.Path != "/usr/lib/systemd/system/ssh.service" {
				t.Fatalf("reported as %s", u.Path)
			}
			if u.Pkg != "openssh-server" {
				t.Fatalf("merged-usr owner retry: pkg = %q", u.Pkg)
			}
		}
	}
	if n != 1 {
		t.Fatalf("ssh.service reported %d times", n)
	}
}

func TestSystemdUnitsResolveStaysInRoot(t *testing.T) {
	root := systemdRoot(t)
	write(t, root, "/usr/lib/systemd/system/only-in-fixture.service", "x", 0o644)
	link(t, root, "/lib", "/usr/lib") // absolute: resolves under root, never the real /usr/lib
	d := collectUnits(t, newProcHost(root, &fakePkgDB{}, nil, ""))
	if len(d.Units) != 1 || d.Units[0].Path != "/usr/lib/systemd/system/only-in-fixture.service" {
		t.Fatalf("units = %+v", d.Units)
	}
}

func TestSystemdUnitsLinkOwnerFromTarget(t *testing.T) {
	root := systemdRoot(t)
	write(t, root, "/usr/lib/systemd/system/nginx.service", "x", 0o644)
	link(t, root, "/etc/systemd/system/multi-user.target.wants/nginx.service", "/usr/lib/systemd/system/nginx.service")
	link(t, root, "/etc/systemd/system/multi-user.target.wants/rel.service", "../rel.service")
	when := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	db := &fakePkgDB{
		owners:  map[string]string{"/usr/lib/systemd/system/nginx.service": "nginx"},
		changed: map[string]time.Time{"nginx": when},
	}
	got := unitsByPath(collectUnits(t, newProcHost(root, db, nil, "")))
	l := got["/etc/systemd/system/multi-user.target.wants/nginx.service"]
	if l.Pkg != "nginx" || l.PkgChangedAt == nil || !l.PkgChangedAt.Equal(when) {
		t.Fatalf("wants link = %+v", l)
	}
	if r := got["/etc/systemd/system/multi-user.target.wants/rel.service"]; r.Pkg != "" || r.PkgUnknown {
		t.Fatalf("relative link must not be owned: %+v", r)
	}
	for _, p := range db.batchPaths {
		if strings.HasSuffix(p, "rel.service") {
			t.Fatalf("relative link looked up: %s", p)
		}
	}
	if db.changeCalls != 1 {
		t.Fatalf("ChangedAt calls = %d, want one per package", db.changeCalls)
	}
}

func TestSystemdUnitsSnapMountAndServiceOwned(t *testing.T) {
	mount := "[Unit]\nDescription=Mount unit for core22\n\n[Mount]\nWhat=/var/lib/snapd/snaps/core22_1234.snap\nWhere=/snap/core22/1234\n\n[Install]\nX-Snappy=yes\n"
	svc := "[Unit]\nRequires=snap-lxd-28373.mount\nAfter=snap-lxd-28373.mount\nX-Snappy=yes\n\n[Service]\nExecStart=/usr/bin/snap run lxd.daemon\n"
	for _, present := range []bool{true, false} {
		root := systemdRoot(t)
		write(t, root, "/etc/systemd/system/snap-core22-1234.mount", mount, 0o644)
		write(t, root, "/etc/systemd/system/snap.lxd.daemon.service", svc, 0o644)
		link(t, root, "/etc/systemd/system/multi-user.target.wants/snap.lxd.daemon.service", "/etc/systemd/system/snap.lxd.daemon.service")
		mt := time.Date(2026, 5, 6, 7, 8, 9, 0, time.UTC)
		if present {
			for _, f := range []string{"core22_1234.snap", "lxd_28373.snap"} {
				p := "/var/lib/snapd/snaps/" + f
				write(t, root, p, "squashfs", 0o600)
				if err := os.Chtimes(filepath.Join(root, p), mt, mt); err != nil {
					t.Fatal(err)
				}
			}
		}
		got := unitsByPath(collectUnits(t, newProcHost(root, &fakePkgDB{}, nil, "")))
		for p, want := range map[string]string{
			"/etc/systemd/system/snap-core22-1234.mount":                          "snap:core22",
			"/etc/systemd/system/snap.lxd.daemon.service":                         "snap:lxd",
			"/etc/systemd/system/multi-user.target.wants/snap.lxd.daemon.service": "snap:lxd",
		} {
			u := got[p]
			if !present {
				if u.Pkg != "" {
					t.Errorf("without the .snap file %s got pkg %q", p, u.Pkg)
				}
				continue
			}
			if u.Pkg != want || u.PkgChangedAt == nil || !u.PkgChangedAt.Equal(mt) {
				t.Errorf("%s = %+v, want %s at %v", p, u, want, mt)
			}
		}
	}
}

func TestSystemdUnitsOwnerLookupBatched(t *testing.T) {
	root := systemdRoot(t)
	owners := map[string]string{}
	for i := range 50 {
		p := "/etc/systemd/system/u" + string(rune('a'+i%26)) + string(rune('a'+i/26)) + ".service"
		write(t, root, p, p, 0o644)
		owners[p] = "pkg"
	}
	db := &fakePkgDB{owners: owners}
	d := collectUnits(t, newProcHost(root, db, nil, ""))
	if db.batchCalls != 1 || db.ownerCalls != 0 || len(db.batchPaths) != 50 {
		t.Fatalf("batch calls %d, single calls %d, paths %d", db.batchCalls, db.ownerCalls, len(db.batchPaths))
	}
	for _, u := range d.Units {
		if u.Pkg != "pkg" {
			t.Fatalf("%s pkg = %q", u.Path, u.Pkg)
		}
	}
}

func TestSystemdUnitsOwnerTimeoutMarksUnknown(t *testing.T) {
	root := systemdRoot(t)
	write(t, root, "/etc/systemd/system/a.service", "x", 0o644)
	db := &fakePkgDB{owners: map[string]string{"/etc/systemd/system/a.service": "a"}, block: true}
	h := newProcHost(root, db, nil, "")
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	d := collectUnitsCtx(ctx, t, h)
	if u := d.Units[0]; !u.PkgUnknown || u.Pkg != "" {
		t.Fatalf("timed out lookup = %+v, want pkg_unknown", u)
	}
	db.block = false
	d = collectUnits(t, h)
	if u := d.Units[0]; u.PkgUnknown || u.Pkg != "a" {
		t.Fatalf("unknown was cached: %+v", u)
	}
}

func TestSystemdUnitsDepthBound(t *testing.T) {
	root := systemdRoot(t)
	write(t, root, "/etc/systemd/system/x.service.d/a.conf", "x", 0o644)
	write(t, root, "/etc/systemd/system/x.service.d/deeper/b.conf", "x", 0o644)
	got := unitsByPath(collectUnits(t, newProcHost(root, &fakePkgDB{}, nil, "")))
	if _, ok := got["/etc/systemd/system/x.service.d/a.conf"]; !ok {
		t.Fatal("depth 2 not reported")
	}
	if _, ok := got["/etc/systemd/system/x.service.d/deeper/b.conf"]; ok {
		t.Fatal("depth 3 reported")
	}
}

func TestSystemdUnitsAbsentWithoutSystemd(t *testing.T) {
	root := t.TempDir()
	d := collectUnits(t, newProcHost(root, &fakePkgDB{}, nil, ""))
	if d.Absent != "systemd is not installed" || len(d.Units) != 0 || d.Units == nil {
		t.Fatalf("data = %+v", d)
	}
}

func TestSystemdUnitsCacheReusesPkg(t *testing.T) {
	root := systemdRoot(t)
	write(t, root, "/etc/systemd/system/a.service", "one", 0o644)
	db := &fakePkgDB{owners: map[string]string{"/etc/systemd/system/a.service": "a"}}
	h := newProcHost(root, db, nil, "")
	collectUnits(t, h)
	d := collectUnits(t, h)
	if db.batchCalls != 1 || d.Units[0].Pkg != "a" {
		t.Fatalf("second scan: batch calls %d, unit %+v", db.batchCalls, d.Units[0])
	}
	write(t, root, "/etc/systemd/system/a.service", "two", 0o644)
	collectUnits(t, h)
	if db.batchCalls != 2 {
		t.Fatalf("a changed unit was not looked up again: %d calls", db.batchCalls)
	}
}

func TestSystemdUnitsOwnerHashedForUsers(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root to chown")
	}
	root := systemdRoot(t)
	write(t, root, "/etc/systemd/system/user-owned.service", "x", 0o644)
	if err := os.Lchown(filepath.Join(root, "/etc/systemd/system/user-owned.service"), 4242, 4242); err != nil {
		t.Fatal(err)
	}
	write(t, root, "/etc/systemd/system/root-owned.service", "y", 0o644)
	got := unitsByPath(collectUnits(t, newProcHost(root, &fakePkgDB{}, nil, "")))
	u := got["/etc/systemd/system/user-owned.service"]
	want := HashUser(unitSalt, uidName(4242)) + ":" + HashUser(unitSalt, groupName(4242))
	if u.Owner != want || strings.Contains(u.Owner, "4242") {
		t.Fatalf("owner = %q, want %q", u.Owner, want)
	}
	if r := got["/etc/systemd/system/root-owned.service"]; r.Owner != "root:root" {
		t.Fatalf("root owner = %q", r.Owner)
	}
}

func TestSystemdUnitsOversizeFileMarked(t *testing.T) {
	root := systemdRoot(t)
	write(t, root, "/etc/passwd", "alice:x:1000:1000::/home/alice:/bin/bash\n", 0o644)
	big := strings.Repeat("#", maxUnitLen+1)
	write(t, root, "/etc/systemd/system/huge.service", big, 0o644)
	write(t, root, "/home/alice/.config/systemd/user/huge.service", big, 0o644)
	got := unitsByPath(collectUnits(t, newProcHost(root, &fakePkgDB{}, nil, "")))
	sys, ok := got["/etc/systemd/system/huge.service"]
	fi, _ := os.Lstat(filepath.Join(root, "/etc/systemd/system/huge.service"))
	if !ok || sys.SHA256 != bigFileMarker(fi) {
		t.Fatalf("oversize system unit = %+v, %v", sys, ok)
	}
	alias := aliasAnyHome("/home/alice", "alice", unitSalt) + "/.config/systemd/user"
	if u, ok := got[alias+"/huge.service"]; !ok || u.Scope != "user" || len(u.SHA256) != 64 {
		t.Fatalf("oversize user unit = %+v, %v", u, ok)
	}
}

func TestSystemdUnitsLinkOutsideRootsHashesTarget(t *testing.T) {
	root := systemdRoot(t)
	write(t, root, "/opt/evil/evil.service", "[Service]\nExecStart=/bin/true\n", 0o644)
	link(t, root, "/etc/systemd/system/evil.service", "/opt/evil/evil.service")
	h := newProcHost(root, &fakePkgDB{}, nil, "")
	before := unitsByPath(collectUnits(t, h))["/etc/systemd/system/evil.service"]
	if before.SHA256 == sha256Hex([]byte("link:/opt/evil/evil.service")) {
		t.Fatal("a link outside the unit folders must cover its target's content")
	}
	write(t, root, "/opt/evil/evil.service", "[Service]\nExecStart=/tmp/miner\n", 0o644)
	after := unitsByPath(collectUnits(t, h))["/etc/systemd/system/evil.service"]
	if after.SHA256 == before.SHA256 || after.Link != "/opt/evil/evil.service" {
		t.Fatalf("editing the linked file left the unit hash at %s (%+v)", after.SHA256, after)
	}
}

func TestSystemdUnitsLinkIntoHomeAliased(t *testing.T) {
	root := systemdRoot(t)
	write(t, root, "/etc/passwd", "alice:x:1000:1000::/srv/alice:/bin/bash\n", 0o644)
	write(t, root, "/srv/alice/x.service", "x", 0o644)
	link(t, root, "/etc/systemd/system/x.service", "/srv/alice/x.service")
	u := unitsByPath(collectUnits(t, newProcHost(root, &fakePkgDB{}, nil, "")))["/etc/systemd/system/x.service"]
	if strings.Contains(u.Link, "alice") || u.Link != "/~"+HashUser(unitSalt, "alice")+"/x.service" {
		t.Fatalf("link %q names the person", u.Link)
	}
}

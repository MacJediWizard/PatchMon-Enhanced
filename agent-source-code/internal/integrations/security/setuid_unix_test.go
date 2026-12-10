//go:build linux

package security

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const suid = os.ModeSetuid | 0o755

func collectSetuid(t *testing.T, h *procHost) SetuidData {
	t.Helper()
	res := h.Collect(context.Background(), Setuid, Env{Salt: []byte("salt")})
	if res.Status != StatusOK || !res.Hashed {
		t.Fatalf("status %s (%s)", res.Status, res.Reason)
	}
	return res.Data.(SetuidData)
}

func setuidByPath(d SetuidData) map[string]SetuidFile {
	m := make(map[string]SetuidFile, len(d.Files))
	for _, f := range d.Files {
		m[f.Path] = f
	}
	return m
}

func needRoot(t *testing.T) {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("needs root to set owners")
	}
}

// sweepUntilDone collects until the background sweep finished a cycle.
func sweepUntilDone(t *testing.T, h *procHost) SetuidData {
	t.Helper()
	for range 20 {
		if d := collectSetuid(t, h); d.Swept {
			return d
		}
	}
	t.Fatal("the sweep never finished a cycle")
	return SetuidData{}
}

const rootMount = "22 1 8:1 / / rw,relatime shared:1 - ext4 /dev/sda1 rw\n"

func TestSetuidFindsSetuidAndSetgid(t *testing.T) {
	root := t.TempDir()
	write(t, root, "/usr/bin/sudo", "sudo", suid)
	write(t, root, "/usr/bin/wall", "wall", os.ModeSetgid|0o755)
	write(t, root, "/usr/lib/dbus-1.0/dbus-daemon-launch-helper", "helper", os.ModeSetuid|0o750)
	got := setuidByPath(collectSetuid(t, newProcHost(root, &fakePkgDB{}, nil, "")))
	if f := got["/usr/bin/sudo"]; f.Mode != "4755" || f.SHA256 != sha256Hex([]byte("sudo")) {
		t.Fatalf("sudo = %+v", f)
	}
	if f := got["/usr/bin/wall"]; f.Mode != "2755" {
		t.Fatalf("wall = %+v", f)
	}
	if f := got["/usr/lib/dbus-1.0/dbus-daemon-launch-helper"]; f.Mode != "4750" {
		t.Fatalf("helper = %+v", f)
	}
	if len(got) != 3 {
		t.Fatalf("files = %v", got)
	}
}

func TestSetuidIgnoresPlainFiles(t *testing.T) {
	root := t.TempDir()
	write(t, root, "/usr/bin/ls", "ls", 0o755)
	write(t, root, "/usr/bin/notes.txt", "x", 0o644)
	write(t, root, "/tmp/sticky", "x", os.ModeSticky|0o777)
	d := collectSetuid(t, newProcHost(root, &fakePkgDB{}, nil, ""))
	if len(d.Files) != 0 || d.Files == nil {
		t.Fatalf("files = %#v", d.Files)
	}
}

func TestSetuidSymlinkNotFollowed(t *testing.T) {
	root := t.TempDir()
	write(t, root, "/opt/real-su", "su", suid)
	link(t, root, "/usr/bin/su", "/opt/real-su")
	link(t, root, "/usr/bin/su-abs", filepath.Join(root, "/opt/real-su"))
	d := collectSetuid(t, newProcHost(root, &fakePkgDB{}, nil, ""))
	if len(d.Files) != 0 {
		t.Fatalf("a symlink was followed: %+v", d.Files)
	}
}

func TestSetuidSymlinkDirNotDescended(t *testing.T) {
	root := t.TempDir()
	write(t, root, "/opt/d/su", "su", suid)
	link(t, root, "/usr/lib/evil", "/opt/d")
	link(t, root, "/tmp/evil", filepath.Join(root, "/opt/d"))
	d := collectSetuid(t, newProcHost(root, &fakePkgDB{}, nil, ""))
	if len(d.Files) != 0 {
		t.Fatalf("a symlinked folder was walked: %+v", d.Files)
	}
}

func TestSetuidPerRootBudgetSystemFirst(t *testing.T) {
	root := t.TempDir()
	junk := filepath.Join(root, "/tmp/junk")
	if err := os.MkdirAll(junk, 0o755); err != nil {
		t.Fatal(err)
	}
	for i := range 30000 {
		f, err := os.Create(filepath.Join(junk, fmt.Sprintf("f%05d", i)))
		if err != nil {
			t.Fatal(err)
		}
		_ = f.Close()
	}
	write(t, root, "/usr/libexec/x/helper", "helper", suid)
	d := collectSetuid(t, newProcHost(root, &fakePkgDB{}, nil, ""))
	if _, ok := setuidByPath(d)["/usr/libexec/x/helper"]; !ok {
		t.Fatalf("system helper not found: %+v", d.Files)
	}
	if !d.Truncated {
		t.Fatal("the /tmp budget was hit but Truncated is false")
	}
}

func TestSetuidWorldWritableDepth4(t *testing.T) {
	root := t.TempDir()
	write(t, root, "/tmp/.x/sh", "sh", suid)
	write(t, root, "/var/tmp/a/b/c/sh", "sh4", suid)
	write(t, root, "/dev/shm/a/b/c/d/sh", "too deep", suid)
	got := setuidByPath(collectSetuid(t, newProcHost(root, &fakePkgDB{}, nil, "")))
	if _, ok := got["/tmp/.x/sh"]; !ok {
		t.Fatalf("/tmp/.x/sh not found: %v", got)
	}
	if _, ok := got["/var/tmp/a/b/c/sh"]; !ok {
		t.Fatalf("depth 4 not found: %v", got)
	}
	if _, ok := got["/dev/shm/a/b/c/d/sh"]; ok {
		t.Fatal("depth 5 found without a sweep")
	}
}

func TestSetuidPrivFlag(t *testing.T) {
	needRoot(t)
	root := t.TempDir()
	write(t, root, "/usr/bin/root-su", "a", suid)
	write(t, root, "/usr/bin/user-su", "b", suid)
	write(t, root, "/usr/bin/group-sg", "c", os.ModeSetgid|0o755)
	for p, ids := range map[string][2]int{"/usr/bin/user-su": {1001, 1001}, "/usr/bin/group-sg": {1001, 42}} {
		full := filepath.Join(root, p)
		if err := os.Lchown(full, ids[0], ids[1]); err != nil {
			t.Fatal(err)
		}
		// chown clears the setuid/setgid bits; set them again.
		mode := suid
		if strings.HasSuffix(p, "-sg") {
			mode = os.ModeSetgid | 0o755
		}
		if err := os.Chmod(full, mode); err != nil {
			t.Fatal(err)
		}
	}
	got := setuidByPath(collectSetuid(t, newProcHost(root, &fakePkgDB{}, nil, "")))
	if !got["/usr/bin/root-su"].Priv {
		t.Error("root-owned setuid is not priv")
	}
	if f := got["/usr/bin/user-su"]; f.Priv || !strings.HasPrefix(f.Owner, "user_") {
		t.Errorf("uid-1001 setuid = %+v, want not priv and a hashed owner", f)
	}
	if !got["/usr/bin/group-sg"].Priv {
		t.Error("setgid to gid 42 is not priv")
	}
}

func TestSetuidNosuidRootSkipped(t *testing.T) {
	root := t.TempDir()
	write(t, root, "/proc/self/mountinfo", rootMount+"30 22 0:30 / /tmp rw,nosuid,nodev shared:2 - tmpfs tmpfs rw\n", 0o444)
	write(t, root, "/tmp/x", "x", suid)
	write(t, root, "/usr/bin/su", "su", suid)
	h := newProcHost(root, &fakePkgDB{}, nil, "")
	got := setuidByPath(sweepUntilDone(t, h))
	if _, ok := got["/tmp/x"]; ok {
		t.Fatal("a file on a nosuid mount was reported")
	}
	if _, ok := got["/usr/bin/su"]; !ok {
		t.Fatal("/usr/bin/su not found")
	}
}

func TestSetuidSweepFindsOptFile(t *testing.T) {
	root := t.TempDir()
	write(t, root, "/proc/self/mountinfo", rootMount, 0o444)
	write(t, root, "/opt/x/y/z/su", "su", suid)
	h := newProcHost(root, &fakePkgDB{}, nil, "")
	d := sweepUntilDone(t, h)
	if _, ok := setuidByPath(d)["/opt/x/y/z/su"]; !ok {
		t.Fatalf("sweep did not find /opt/x/y/z/su: %+v", d.Files)
	}
	// Removed files drop out on the next report.
	if err := os.Remove(filepath.Join(root, "/opt/x/y/z/su")); err != nil {
		t.Fatal(err)
	}
	if d := collectSetuid(t, h); len(d.Files) != 0 {
		t.Fatalf("a removed file is still reported: %+v", d.Files)
	}
}

func TestSetuidSweepSkipsRemoteAndOverlay(t *testing.T) {
	root := t.TempDir()
	write(t, root, "/proc/self/mountinfo", rootMount+
		"40 22 0:40 / /mnt/nfs rw,relatime - nfs4 server:/export rw\n"+
		"41 22 0:41 / /var/lib/docker/overlay2/a/merged rw - overlay overlay rw\n"+
		"42 22 0:42 / /mnt/fuse rw - fuse.sshfs host: rw\n"+
		"43 22 0:43 / /mnt/smb rw - cifs //srv/share rw\n", 0o444)
	for _, p := range []string{"/mnt/nfs/su", "/var/lib/docker/overlay2/a/merged/usr/bin/su", "/mnt/fuse/su", "/mnt/smb/su"} {
		write(t, root, p, p, suid)
	}
	write(t, root, "/opt/ok/su", "ok", suid)
	got := setuidByPath(sweepUntilDone(t, newProcHost(root, &fakePkgDB{}, nil, "")))
	if _, ok := got["/opt/ok/su"]; !ok || len(got) != 1 {
		t.Fatalf("got %v, want only /opt/ok/su", got)
	}
}

func TestSetuidCacheSkipsRehash(t *testing.T) {
	root := t.TempDir()
	write(t, root, "/usr/bin/sudo", "sudo", suid)
	db := &fakePkgDB{owners: map[string]string{"/usr/bin/sudo": "sudo"}}
	h := newProcHost(root, db, nil, "")
	first := collectSetuid(t, h)
	hashes, calls := h.hashes, db.batchCalls
	second := collectSetuid(t, h)
	if h.hashes != hashes || db.batchCalls != calls {
		t.Fatalf("unchanged file: hashes %d -> %d, lookups %d -> %d", hashes, h.hashes, calls, db.batchCalls)
	}
	if first.Files[0] != second.Files[0] || second.Files[0].Pkg != "sudo" {
		t.Fatalf("cached result differs: %+v vs %+v", first.Files[0], second.Files[0])
	}
}

func TestSetuidRehashOnChange(t *testing.T) {
	root := t.TempDir()
	write(t, root, "/usr/bin/sudo", "sudo", suid)
	h := newProcHost(root, &fakePkgDB{}, nil, "")
	before := collectSetuid(t, h).Files[0]
	full := filepath.Join(root, "/usr/bin/sudo")
	fi, err := os.Stat(full)
	if err != nil {
		t.Fatal(err)
	}
	// Same size, mtime set back: only ctime (and the inode) give it away.
	write(t, root, "/usr/bin/sudo", "evil", suid)
	if err := os.Chtimes(full, fi.ModTime(), fi.ModTime()); err != nil {
		t.Fatal(err)
	}
	hashes := h.hashes
	after := collectSetuid(t, h).Files[0]
	if h.hashes != hashes+1 || after.SHA256 == before.SHA256 || after.SHA256 != sha256Hex([]byte("evil")) {
		t.Fatalf("changed file not rehashed: %+v -> %+v", before, after)
	}
}

func TestSetuidOwnerMergedUsrFallback(t *testing.T) {
	root := t.TempDir()
	write(t, root, "/usr/bin/su", "su", suid)
	db := &fakePkgDB{owners: map[string]string{"/bin/su": "util-linux"}}
	f := collectSetuid(t, newProcHost(root, db, nil, "")).Files[0]
	if f.Pkg != "util-linux" || f.PkgUnknown {
		t.Fatalf("file = %+v", f)
	}
}

func TestSetuidEntryBound(t *testing.T) {
	root := t.TempDir()
	for i := range maxSetuid + 1 {
		write(t, root, fmt.Sprintf("/usr/bin/s%04d", i), "x", suid)
	}
	d := collectSetuid(t, newProcHost(root, &fakePkgDB{}, nil, ""))
	// Files made by a uid of 1000 or more (a CI runner) are people's own: they
	// have a smaller budget and, by design, never mark the report truncated
	// (TestSetuidUnprivilegedCannotCrowdOutPrivileged).
	want, trunc := maxSetuid, true
	if os.Geteuid() >= 1000 {
		want, trunc = maxSetuidUnpriv, false
	}
	if len(d.Files) != want || d.Truncated != trunc {
		t.Fatalf("got %d files, truncated %v; want %d, %v", len(d.Files), d.Truncated, want, trunc)
	}
}

func TestSetuidSweepFindsFileBelowFixedRootDepth(t *testing.T) {
	root := t.TempDir()
	write(t, root, "/proc/self/mountinfo", rootMount, 0o444)
	write(t, root, "/usr/bin/su", "su", suid)
	write(t, root, "/usr/bin/x/su", "deep", suid)
	write(t, root, "/usr/lib/a/b/c/d/helper", "deeper", suid)
	h := newProcHost(root, &fakePkgDB{}, nil, "")
	d := sweepUntilDone(t, h)
	got := setuidByPath(d)
	for _, p := range []string{"/usr/bin/su", "/usr/bin/x/su", "/usr/lib/a/b/c/d/helper"} {
		if _, ok := got[p]; !ok {
			t.Fatalf("%s not found after a sweep: %v", p, got)
		}
	}
	var fixed []string
	for _, f := range d.Fixed {
		fixed = append(fixed, fmt.Sprintf("%s:%d", f.Path, f.Depth))
	}
	if !strings.Contains(strings.Join(fixed, " "), "/usr/bin:1") || !strings.Contains(strings.Join(fixed, " "), "/usr/lib:3") {
		t.Fatalf("fixed roots %v", fixed)
	}
}

func TestSetuidSweepSkipsContainerAndSnapDirs(t *testing.T) {
	root := t.TempDir()
	write(t, root, "/proc/self/mountinfo", rootMount+"50 22 7:1 / /snap/core/1 ro - squashfs /dev/loop1 ro\n", 0o444)
	for _, p := range []string{"/var/lib/docker/overlay2/a/diff/usr/bin/su", "/var/lib/containers/s/su", "/snap/core/1/usr/bin/su", "/var/snap/x/su"} {
		write(t, root, p, p, suid)
	}
	write(t, root, "/opt/ok/su", "ok", suid)
	got := setuidByPath(sweepUntilDone(t, newProcHost(root, &fakePkgDB{}, nil, "")))
	if _, ok := got["/opt/ok/su"]; !ok || len(got) != 1 {
		t.Fatalf("got %v, want only /opt/ok/su", got)
	}
}

func TestSetuidPkgTempCopyIgnoredWhileFresh(t *testing.T) {
	root := t.TempDir()
	write(t, root, "/usr/bin/sudo", "sudo", suid)
	write(t, root, "/usr/bin/sudo.dpkg-new", "sudo2", suid)
	write(t, root, "/usr/bin/passwd;5f3a9c1e", "passwd2", suid)
	write(t, root, "/usr/bin/chsh;0a1b2c3d", "chsh2", suid)
	write(t, root, "/usr/bin/chsh", "chsh", suid)
	write(t, root, "/usr/bin/orphan.dpkg-new", "x", suid)
	h := newProcHost(root, &fakePkgDB{}, nil, "")
	got := setuidByPath(collectSetuid(t, h))
	if _, ok := got["/usr/bin/sudo.dpkg-new"]; ok {
		t.Fatalf("a fresh package temp copy was reported: %v", got)
	}
	if _, ok := got["/usr/bin/passwd;5f3a9c1e"]; !ok {
		t.Fatalf("an rpm temp name with no file beside it must be reported: %v", got)
	}
	if _, ok := got["/usr/bin/chsh;0a1b2c3d"]; ok {
		t.Fatalf("a fresh rpm temp copy was reported: %v", got)
	}
	if _, ok := got["/usr/bin/orphan.dpkg-new"]; !ok {
		t.Fatalf("a temp name with no file beside it must be reported: %v", got)
	}
	h.now = func() time.Time { return time.Now().Add(time.Hour) }
	if _, ok := setuidByPath(collectSetuid(t, h))["/usr/bin/sudo.dpkg-new"]; !ok {
		t.Fatal("a lingering temp copy must be reported")
	}
}

func TestSetuidHashFailureKeepsLastResult(t *testing.T) {
	root := t.TempDir()
	write(t, root, "/usr/bin/a", "a", suid)
	write(t, root, "/usr/bin/b", "b", suid)
	h := newProcHost(root, &fakePkgDB{}, nil, "")
	before := collectSetuid(t, h).Files
	if len(before) != 2 {
		t.Fatalf("files %v", before)
	}
	fiB, err := os.Lstat(filepath.Join(root, "/usr/bin/b"))
	if err != nil {
		t.Fatal(err)
	}
	// /usr/bin/a "changed" and now fails to hash (another file's lstat,
	// as when it is swapped between lstat and open).
	old := h.setuid["/usr/bin/a"]
	old.size++
	h.setuid["/usr/bin/a"] = old
	s := &setuidScan{h: h, salt: []byte("salt"), seen: map[string]bool{}}
	s.cands = []setuidCandidate{{host: "/usr/bin/a", full: filepath.Join(root, "/usr/bin/a"), fi: fiB, priv: true}}
	s.finish(context.Background())
	if len(s.data.Files) != 1 || s.data.Files[0].SHA256 != sha256Hex([]byte("a")) || s.data.Truncated {
		t.Fatalf("a file that failed to hash must keep its last result: %+v", s.data)
	}
	// With no earlier result the report says it is incomplete.
	delete(h.setuid, "/usr/bin/a")
	s = &setuidScan{h: h, salt: []byte("salt"), seen: map[string]bool{}}
	s.cands = []setuidCandidate{{host: "/usr/bin/a", full: filepath.Join(root, "/usr/bin/a"), fi: fiB, priv: true}}
	s.finish(context.Background())
	if len(s.data.Files) != 0 || !s.data.Truncated {
		t.Fatalf("an unhashed new file must mark the report truncated: %+v", s.data)
	}
}

func TestSetuidUnprivilegedCannotCrowdOutPrivileged(t *testing.T) {
	needRoot(t)
	root := t.TempDir()
	for i := range maxSetuidUnpriv + 50 {
		p := fmt.Sprintf("/usr/bin/u%04d", i)
		write(t, root, p, "u", suid)
		full := filepath.Join(root, p)
		if err := os.Lchown(full, 1001, 1001); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(full, suid); err != nil {
			t.Fatal(err)
		}
	}
	write(t, root, "/usr/bin/zz-sudo", "sudo", suid)
	d := collectSetuid(t, newProcHost(root, &fakePkgDB{}, nil, ""))
	if _, ok := setuidByPath(d)["/usr/bin/zz-sudo"]; !ok || len(d.Files) != maxSetuidUnpriv+1 || d.Truncated {
		t.Fatalf("got %d files (truncated %v); the privileged file must be kept", len(d.Files), d.Truncated)
	}
}

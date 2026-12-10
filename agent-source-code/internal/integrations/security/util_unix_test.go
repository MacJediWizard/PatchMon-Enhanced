//go:build linux

package security

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestOpenNoFollowRejectsSymlink(t *testing.T) {
	root := t.TempDir()
	write(t, root, "/etc/real", "x", 0o644)
	link(t, root, "/etc/alias", "real")
	if f, err := openNoFollow(filepath.Join(root, "/etc/alias"), nil); err == nil {
		_ = f.Close()
		t.Fatal("a final symlink was followed")
	}
	f, err := openNoFollow(filepath.Join(root, "/etc/real"), nil)
	if err != nil {
		t.Fatalf("regular file: %v", err)
	}
	_ = f.Close()
}

func TestOpenNoFollowRejectsSwap(t *testing.T) {
	root := t.TempDir()
	write(t, root, "/etc/f", "one", 0o644)
	p := filepath.Join(root, "/etc/f")
	before, err := os.Lstat(p)
	if err != nil {
		t.Fatal(err)
	}
	// Replace the file with a new inode after lstat.
	write(t, root, "/etc/other", "two", 0o644)
	if err := os.Rename(filepath.Join(root, "/etc/other"), p); err != nil {
		t.Fatal(err)
	}
	if f, err := openNoFollow(p, before); !errors.Is(err, errNotSameFile) {
		if f != nil {
			_ = f.Close()
		}
		t.Fatalf("err = %v, want errNotSameFile", err)
	}
}

func TestResolveInRebasesAbsoluteLinks(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "/usr/lib/systemd/system"), 0o755); err != nil {
		t.Fatal(err)
	}
	link(t, root, "/lib", "/usr/lib") // absolute: must land under root, not the real /usr/lib
	got, err := resolveIn(root, "/lib/systemd/system")
	if err != nil || got != "/usr/lib/systemd/system" {
		t.Fatalf("resolveIn = %q, %v", got, err)
	}
	link(t, root, "/etc/rel", "../usr/lib")
	if got, err := resolveIn(root, "/etc/rel/systemd"); err != nil || got != "/usr/lib/systemd" {
		t.Fatalf("relative link = %q, %v", got, err)
	}
}

func TestResolveInRejectsEscape(t *testing.T) {
	root := t.TempDir()
	link(t, root, "/up", "../../..")
	if _, err := resolveIn(root, "/up/etc"); !errors.Is(err, errEscapesRoot) {
		t.Fatalf("escape err = %v", err)
	}
	link(t, root, "/a", "/b")
	link(t, root, "/b", "/a")
	if _, err := resolveIn(root, "/a"); !errors.Is(err, errTooManyLinks) {
		t.Fatalf("loop err = %v", err)
	}
}

func TestHomeAliasesLongestHomeWins(t *testing.T) {
	salt := []byte("s")
	a := homeAliasesOf([]hostUser{
		{name: "root", uid: "0", home: "/root"},
		{name: "svc", uid: "998", home: "/srv"},
		{name: "alice", uid: "1000", home: "/srv/alice"},
		{name: "bob", uid: "1001", home: "/srv/alice/bob"},
		{name: "nobody", uid: "65534", home: "/"},
	}, salt)
	cases := map[string]string{
		"/srv/alice/bin/x":     aliasAnyHome("/srv/alice", "alice", salt) + "/bin/x",
		"/srv/alice/bob/x":     aliasAnyHome("/srv/alice/bob", "bob", salt) + "/x",
		"/srv/alicex/x":        aliasHome("/srv/alicex/x", salt),
		"/srv/svc-data":        aliasHome("/srv/svc-data", salt),
		"/usr/bin/passwd":      "/usr/bin/passwd",
		"/home/carol/.local/x": aliasHome("/home/carol/.local/x", salt),
	}
	for in, want := range cases {
		if got := a.alias(in, salt); got != want {
			t.Errorf("alias(%q) = %q, want %q", in, got, want)
		}
	}
}

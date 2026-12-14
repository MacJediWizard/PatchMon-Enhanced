//go:build freebsd

package security

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// These run on a real FreeBSD host (there is no FreeBSD CI runner). Run as
// root to cover master.passwd and other processes' files.

func TestFreeBSDListenersSeeOwnSocket(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	port := ln.Addr().(*net.TCPAddr).Port
	r := NewHost(t.TempDir()).Collect(context.Background(), Listeners, Env{})
	if r.Status != StatusOK {
		t.Fatalf("%s %q", r.Status, r.Reason)
	}
	for _, l := range r.Data.([]Listener) {
		if l.Proto == "tcp" && l.Port == port {
			if l.Addr != "127.0.0.1" || l.Proc == "" {
				t.Fatalf("own socket %+v", l)
			}
			t.Logf("own socket %+v", l)
			return
		}
	}
	t.Fatalf("port %d not in %+v", port, r.Data)
}

func TestFreeBSDProcessesCountOpenFiles(t *testing.T) {
	dir := t.TempDir()
	for i := range 150 {
		f, err := os.Create(filepath.Join(dir, strings.Repeat("f", 1+i%5)+string(rune('a'+i%26))+".txt"))
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = f.Close() }()
	}
	r := NewHost(t.TempDir()).Collect(context.Background(), Processes, Env{})
	if r.Status != StatusOK {
		t.Fatalf("%s %q", r.Status, r.Reason)
	}
	ps := r.Data.(*ProcessStats)
	n, ok := openFiles(int32(os.Getpid()))
	t.Logf("total %d zombies %d high %+v; own open files %d (%v)", ps.Total, ps.Zombies, ps.HighFD, n, ok)
	if !ok || n < 150 || ps.Total < 5 {
		t.Fatalf("kern.proc.nfds: %d %v", n, ok)
	}
	checkLiveProcList(t, ps, nil, true)
	for _, e := range ps.List {
		if e.PID == int32(os.Getpid()) && e.FDs < 150 {
			t.Errorf("open files not counted in the list: %+v", e)
		}
	}
	salted := NewHost(t.TempDir()).Collect(context.Background(), Processes, Env{Salt: []byte("s")}).Data.(*ProcessStats)
	checkLiveProcList(t, salted, []byte("s"), true)
	self := filepath.Base(os.Args[0])
	for _, h := range ps.HighFD {
		if strings.HasPrefix(self, h.Name) && h.FDs >= 150 {
			return
		}
	}
	t.Fatalf("this process (%s) is not among %+v", self, ps.HighFD)
}

func TestFreeBSDConfigsAuthSystem(t *testing.T) {
	h := NewHost(t.TempDir())
	r := h.Collect(context.Background(), Configs, Env{})
	if r.Status != StatusOK {
		t.Fatalf("configs: %s %q", r.Status, r.Reason)
	}
	got := map[string]Config{}
	for _, c := range r.Data.([]Config) {
		got[c.Path] = c
	}
	t.Logf("configs %d: master.passwd %+v", len(got), got["/etc/master.passwd"])
	if c, ok := got["/etc/passwd"]; !ok || c.Owner != "root:wheel" || c.Mode != "0644" {
		t.Fatalf("passwd %+v", c)
	}
	if os.Geteuid() == 0 {
		if c, ok := got["/etc/master.passwd"]; !ok || c.Mode != "0600" {
			t.Fatalf("master.passwd %+v", c)
		}
	}
	r = h.Collect(context.Background(), Auth, Env{Salt: []byte("s")})
	t.Logf("auth: %s %q", r.Status, r.Reason)
	if r.Status == StatusUnsupported || (r.Status != StatusOK && r.Reason == "") {
		t.Fatalf("auth %+v", r)
	}
	s := h.System()
	t.Logf("system %+v", s)
	if s.Kernel == "" || s.UptimeS <= 0 || s.MemUsedPct <= 0 {
		t.Fatalf("system %+v", s)
	}
}

func TestFreeBSDPkgOwner(t *testing.T) {
	if _, err := os.Stat(pkgBin); err != nil {
		t.Skip("pkg is not bootstrapped on this host")
	}
	db := freebsdPkgDB{}
	if got := db.Owner(context.Background(), pkgBin); got != "pkg" {
		t.Fatalf("owner of %s = %q", pkgBin, got)
	}
	if db.ChangedAt(context.Background(), "pkg") == nil {
		t.Fatal("no install time for pkg")
	}
	if got := db.Owner(context.Background(), "/bin/sh"); got != "" && !strings.HasPrefix(got, "FreeBSD-") {
		t.Fatalf("/bin/sh owned by %q", got)
	}
}

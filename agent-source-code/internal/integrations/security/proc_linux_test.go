//go:build linux

package security

import (
	"context"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

type fakePkgDB struct {
	owners      map[string]string
	changed     map[string]time.Time
	ownerCalls  int
	changeCalls int
	batchCalls  int
	batchPaths  []string
	block       bool // Owners waits for the deadline, like a hung dpkg-query
}

// Owners implements batchOwner.
func (f *fakePkgDB) Owners(ctx context.Context, paths []string) (map[string]string, error) {
	f.batchCalls++
	f.batchPaths = append(f.batchPaths, paths...)
	if f.block {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	m := make(map[string]string, len(paths))
	for _, p := range paths {
		m[p] = f.owners[p]
	}
	return m, nil
}

func (f *fakePkgDB) Owner(_ context.Context, p string) string {
	f.ownerCalls++
	return f.owners[p]
}

func (f *fakePkgDB) ChangedAt(_ context.Context, pkg string) *time.Time {
	f.changeCalls++
	if t, ok := f.changed[pkg]; ok {
		return &t
	}
	return nil
}

func write(t *testing.T, root, p, body string, mode os.FileMode) {
	t.Helper()
	full := filepath.Join(root, p)
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		t.Fatal(err)
	}
	// Replace, not overwrite: a read-only fixture can't be opened for writing
	// by a non-root user (CI runners are not root).
	if err := os.Remove(full); err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	if err := os.WriteFile(full, []byte(body), mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(full, mode); err != nil { // bypass umask
		t.Fatal(err)
	}
}

func link(t *testing.T, root, p, target string) {
	t.Helper()
	full := filepath.Join(root, p)
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, full); err != nil {
		t.Fatal(err)
	}
}

// fixtureRoot builds a fake / with sshd (pid 100) on :22 over IPv4 and IPv6,
// mysqld (pid 200) on 127.0.0.1:3306 with 150 open files, and a zombie.
func fixtureRoot(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	write(t, root, "/proc/net/tcp", tcpFixture, 0o444)
	write(t, root, "/proc/net/tcp6", tcp6Fixture, 0o444)
	write(t, root, "/proc/net/udp", udpFixture, 0o444)

	write(t, root, "/proc/100/comm", "sshd\n", 0o444)
	write(t, root, "/proc/100/stat", "100 (sshd) S 1 100 100", 0o444)
	link(t, root, "/proc/100/exe", "/usr/sbin/sshd")
	link(t, root, "/proc/100/fd/3", "socket:[1111]")
	link(t, root, "/proc/100/fd/4", "socket:[4444]")
	link(t, root, "/proc/100/fd/5", "/dev/null")

	write(t, root, "/proc/200/comm", "mysqld\n", 0o444)
	write(t, root, "/proc/200/stat", "200 (mysqld) S 1 200 200", 0o444)
	link(t, root, "/proc/200/exe", "/usr/sbin/mysqld (deleted)")
	link(t, root, "/proc/200/fd/10", "socket:[2222]")
	for i := range 149 {
		link(t, root, "/proc/200/fd/"+strconv.Itoa(100+i), "/var/lib/mysql/f"+strconv.Itoa(i))
	}

	write(t, root, "/proc/300/comm", "defunct\n", 0o444)
	write(t, root, "/proc/300/stat", "300 (defunct) Z 1 300 300", 0o444)

	write(t, root, "/proc/sys/kernel/osrelease", "6.8.0-test\n", 0o444)
	write(t, root, "/proc/uptime", "12345.67 999.00\n", 0o444)
	write(t, root, "/proc/loadavg", "0.42 0.30 0.20 1/200 300\n", 0o444)
	write(t, root, "/proc/meminfo", "MemTotal:       1000 kB\nMemFree:  100 kB\nMemAvailable:    250 kB\n", 0o444)

	write(t, root, "/etc/passwd", "root:x:0:0:root:/root:/bin/bash\n", 0o644)
	write(t, root, "/etc/shadow", "root:*:1:0:99999:7:::\n", 0o640)
	write(t, root, "/etc/ssh/sshd_config", "PermitRootLogin no\n", 0o600)
	write(t, root, "/etc/sudoers.d/admins", "%admin ALL=(ALL) ALL\n", 0o440)
	if err := os.MkdirAll(filepath.Join(root, "/var/spool/cron/crontabs"), 0o755); err != nil {
		t.Fatal(err)
	}
	return root
}

func TestProcHostListeners(t *testing.T) {
	root := fixtureRoot(t)
	db := &fakePkgDB{owners: map[string]string{"/usr/sbin/sshd": "openssh-server", "/usr/sbin/mysqld": "mysql-server"}}
	h := newProcHost(root, db, nil, "")
	res := h.Collect(context.Background(), Listeners, Env{})
	if res.Status != StatusOK || !res.Hashed {
		t.Fatalf("status %s (%s)", res.Status, res.Reason)
	}
	got := res.Data.([]Listener)
	want := []Listener{
		{"tcp", "0.0.0.0", 22, "sshd", "openssh-server"},
		{"tcp", "::", 22, "sshd", "openssh-server"},
		{"tcp", "::1", 631, "", ""}, // no process holds inode 5555
		{"tcp", "127.0.0.1", 3306, "mysqld", "mysql-server"},
		{"tcp", "127.0.0.1", 6667, "", ""},
		{"udp", "127.0.0.53", 53, "", ""},
	}
	if len(got) != len(want) {
		t.Fatalf("got %+v\nwant %+v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("listener %d: got %+v, want %+v", i, got[i], want[i])
		}
	}
	// Package owners are cached per executable.
	before := db.ownerCalls
	h.Collect(context.Background(), Listeners, Env{})
	if db.ownerCalls != before {
		t.Errorf("owner lookups repeated: %d -> %d", before, db.ownerCalls)
	}
	// The hash is stable across runs over the same state.
	if hashData(got) != hashData(h.Collect(context.Background(), Listeners, Env{}).Data) {
		t.Error("listener hash is not stable")
	}
}

func TestProcHostConfigs(t *testing.T) {
	root := fixtureRoot(t)
	changed := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	db := &fakePkgDB{
		owners:  map[string]string{"/etc/ssh/sshd_config": "openssh-server"},
		changed: map[string]time.Time{"openssh-server": changed},
	}
	h := newProcHost(root, db, nil, "")
	res := h.Collect(context.Background(), Configs, Env{})
	if res.Status != StatusOK || !res.Hashed {
		t.Fatalf("status %s (%s)", res.Status, res.Reason)
	}
	got := res.Data.([]Config)
	byPath := map[string]Config{}
	for _, c := range got {
		byPath[c.Path] = c
		if len(c.SHA256) != 64 {
			t.Errorf("%s: sha256 %q", c.Path, c.SHA256)
		}
	}
	if len(got) != 4 {
		t.Fatalf("got %d configs %+v; directories and missing files must be skipped", len(got), got)
	}
	if c := byPath["/etc/shadow"]; c.Mode != "0640" || c.Pkg != "" || c.PkgChangedAt != nil {
		t.Errorf("shadow: %+v", c)
	}
	if c := byPath["/etc/sudoers.d/admins"]; c.Mode != "0440" {
		t.Errorf("sudoers.d: %+v", c)
	}
	ssh := byPath["/etc/ssh/sshd_config"]
	if ssh.Mode != "0600" || ssh.Pkg != "openssh-server" || ssh.PkgChangedAt == nil || !ssh.PkgChangedAt.Equal(changed) {
		t.Errorf("sshd_config: %+v", ssh)
	}
	if ssh.Owner == "" {
		t.Error("owner is empty")
	}

	// Unchanged files reuse the cached package answer.
	calls := db.changeCalls
	h.Collect(context.Background(), Configs, Env{})
	if db.changeCalls != calls {
		t.Errorf("package lookups repeated for unchanged files: %d -> %d", calls, db.changeCalls)
	}
	// A changed file is looked up again.
	write(t, root, "/etc/ssh/sshd_config", "PermitRootLogin yes\n", 0o600)
	res2 := h.Collect(context.Background(), Configs, Env{})
	if db.changeCalls != calls+1 {
		t.Errorf("changed file not re-checked: %d -> %d", calls, db.changeCalls)
	}
	if hashData(res.Data) == hashData(res2.Data) {
		t.Error("hash did not change after a config edit")
	}
}

func TestProcHostProcesses(t *testing.T) {
	h := newProcHost(fixtureRoot(t), nil, nil, "")
	res := h.Collect(context.Background(), Processes, Env{})
	if res.Status != StatusOK || res.Hashed {
		t.Fatalf("status %s hashed %v; processes are sent every time", res.Status, res.Hashed)
	}
	ps := res.Data.(*ProcessStats)
	if ps.Total != 3 || ps.Zombies != 1 {
		t.Errorf("total %d zombies %d", ps.Total, ps.Zombies)
	}
	if len(ps.HighFD) != 1 || ps.HighFD[0] != (HighFD{Name: "mysqld", FDs: 150, Exe: "/usr/sbin/mysqld (deleted)"}) {
		t.Errorf("high_fd %+v", ps.HighFD)
	}
}

func TestHighFDExeAliasedAndDeletedMarker(t *testing.T) {
	root := fixtureRoot(t)
	write(t, root, "/proc/400/comm", "nginx\n", 0o444)
	write(t, root, "/proc/400/stat", "400 (nginx) S 1 400 400", 0o444)
	link(t, root, "/proc/400/exe", "/home/alice/bin/srv")
	for i := range highFDFloor {
		link(t, root, "/proc/400/fd/"+strconv.Itoa(i), "/dev/null")
	}
	salt := []byte("salt")
	res := newProcHost(root, nil, nil, "").Collect(context.Background(), Processes, Env{Salt: salt})
	got := map[string]string{}
	for _, h := range res.Data.(*ProcessStats).HighFD {
		got[h.Name] = h.Exe
	}
	if want := "/home/" + HashUser(salt, "alice") + "/bin/srv"; got["nginx"] != want {
		t.Errorf("nginx exe %q, want %q", got["nginx"], want)
	}
	if strings.Contains(got["nginx"], "alice") {
		t.Error("home folder name leaked")
	}
	if got["mysqld"] != "/usr/sbin/mysqld (deleted)" {
		t.Errorf("mysqld exe %q, want the deleted marker kept", got["mysqld"])
	}
}

func TestProcHostSystemAndUnknownCheck(t *testing.T) {
	h := newProcHost(fixtureRoot(t), nil, nil, "")
	s := h.System()
	if s.Kernel != "6.8.0-test" || s.UptimeS != 12345 || s.Load1 != 0.42 || s.MemUsedPct != 75 {
		t.Errorf("system %+v", s)
	}
	if r := h.Collect(context.Background(), "bogus", Env{}); r.Status != StatusUnsupported || r.Reason == "" {
		t.Errorf("bogus: %+v", r)
	}
}

func TestProcHostMissingProc(t *testing.T) {
	h := newProcHost(t.TempDir(), nil, nil, "")
	for _, c := range []string{Listeners, Processes} {
		if r := h.Collect(context.Background(), c, Env{}); r.Status != StatusError {
			t.Errorf("%s without /proc: %+v", c, r)
		}
	}
	if r := h.Collect(context.Background(), Configs, Env{}); r.Status != StatusOK || len(r.Data.([]Config)) != 0 {
		t.Errorf("configs on an empty root: %+v", r)
	}
}

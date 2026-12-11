//go:build linux

package security

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"slices"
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
		{Proto: "tcp", Addr: "0.0.0.0", Port: 22, Proc: "sshd", Pkg: "openssh-server"},
		{Proto: "tcp", Addr: "::", Port: 22, Proc: "sshd", Pkg: "openssh-server"},
		{Proto: "tcp", Addr: "::1", Port: 631, Proc: "", Pkg: ""}, // no process holds inode 5555
		{Proto: "tcp", Addr: "127.0.0.1", Port: 3306, Proc: "mysqld", Pkg: "mysql-server"},
		{Proto: "tcp", Addr: "127.0.0.1", Port: 6667, Proc: "", Pkg: ""},
		{Proto: "udp", Addr: "127.0.0.53", Port: 53, Proc: "", Pkg: ""},
	}
	if len(got) != len(want) {
		t.Fatalf("got %+v\nwant %+v", got, want)
	}
	for i := range want {
		if !reflect.DeepEqual(got[i], want[i]) {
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

// systemd holds socket-activated listeners as well as the daemon it hands
// them to; the daemon wins, and systemd keeps a socket no daemon has yet.
func TestProcHostListenersSocketActivation(t *testing.T) {
	root := fixtureRoot(t)
	write(t, root, "/proc/1/comm", "systemd\n", 0o444)
	write(t, root, "/proc/1/stat", "1 (systemd) S 0 1 1", 0o444)
	link(t, root, "/proc/1/exe", "/usr/lib/systemd/systemd")
	link(t, root, "/proc/1/fd/236", "socket:[1111]")
	link(t, root, "/proc/1/fd/237", "socket:[4444]")
	link(t, root, "/proc/1/fd/238", "socket:[5555]")
	db := &fakePkgDB{owners: map[string]string{"/usr/sbin/sshd": "openssh-server", "/usr/lib/systemd/systemd": "systemd"}}
	res := newProcHost(root, db, nil, "").Collect(context.Background(), Listeners, Env{})
	if res.Status != StatusOK {
		t.Fatalf("status %s (%s)", res.Status, res.Reason)
	}
	got := map[string]Listener{}
	for _, l := range res.Data.([]Listener) {
		got[l.Addr+":"+strconv.Itoa(l.Port)] = l
	}
	for _, k := range []string{"0.0.0.0:22", ":::22"} {
		if l := got[k]; l.Proc != "sshd" || l.Pkg != "openssh-server" {
			t.Errorf("%s: got %+v, want sshd/openssh-server", k, l)
		}
	}
	if l := got["::1:631"]; l.Proc != "systemd" || l.Pkg != "systemd" {
		t.Errorf("::1:631: got %+v, want systemd", l)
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

func TestListenerLibPkgs(t *testing.T) {
	root := fixtureRoot(t)
	var maps strings.Builder
	maps.WriteString("55d0a0000000-55d0a0001000 r--p 00000000 08:01 100 /usr/sbin/sshd\n")
	maps.WriteString("55d0a1000000-55d0a1021000 rw-p 00000000 00:00 0 [heap]\n")
	maps.WriteString("7f0000000000-7f0000001000 r-xp 00000000 08:01 200 /usr/lib/x86_64-linux-gnu/libssl.so.3\n")
	maps.WriteString("7f0000001000-7f0000002000 r--p 00001000 08:01 200 /usr/lib/x86_64-linux-gnu/libssl.so.3\n")
	maps.WriteString("7f0000002000-7f0000003000 r-xp 00000000 08:01 201 /usr/lib/x86_64-linux-gnu/libcrypto.so.3\n")
	maps.WriteString("7f0000003000-7f0000004000 r-xp 00000000 08:01 202 /usr/lib/x86_64-linux-gnu/libz.so.1 (deleted)\n")
	maps.WriteString("7f0000004000-7f0000005000 r-xp 00000000 08:01 203 /usr/lib/locale/locale-archive\n")
	maps.WriteString("7f0000005000-7f0000006000 r-xp 00000000 08:01 204 /usr/lib/sshd-session.so.x/notalib\n")
	maps.WriteString("7f0000006000-7f0000007000 r-xp 00000000 08:01 205 /usr/lib/x86_64-linux-gnu/libunowned.so.1\n")
	maps.WriteString("7f0000007000-7f0000008000 r-xp 00000000 08:01 206 /usr/lib/x86_64-linux-gnu/libsshd-own.so.1\n")
	owners := map[string]string{
		"/usr/sbin/sshd":                           "openssh-server",
		"/usr/lib/x86_64-linux-gnu/libssl.so.3":    "libssl3",
		"/usr/lib/x86_64-linux-gnu/libcrypto.so.3": "libssl3",
		// Merged /usr: dpkg knows zlib only under its pre-merge name.
		"/lib/x86_64-linux-gnu/libz.so.1":            "zlib1g",
		"/usr/lib/locale/locale-archive":             "locales",
		"/usr/lib/x86_64-linux-gnu/libsshd-own.so.1": "openssh-server",
	}
	// 40 more packages: the list is capped at 32, keeping core libraries.
	for i := range 40 {
		p := "/usr/lib/extra/libx" + strconv.Itoa(100+i) + ".so"
		maps.WriteString("7f1000000000-7f1000001000 r-xp 00000000 08:01 300 " + p + "\n")
		owners[p] = "pkg-" + strconv.Itoa(100+i)
	}
	write(t, root, "/proc/100/maps", maps.String(), 0o444)
	db := &fakePkgDB{owners: owners}
	h := newProcHost(root, db, nil, "")
	res := h.Collect(context.Background(), Listeners, Env{})
	if res.Status != StatusOK {
		t.Fatalf("status %s (%s)", res.Status, res.Reason)
	}
	ls := res.Data.([]Listener)
	var sshd []Listener
	for _, l := range ls {
		switch l.Proc {
		case "sshd":
			sshd = append(sshd, l)
		default:
			if len(l.LibPkgs) != 0 {
				t.Errorf("%+v: no maps file, want no libraries", l)
			}
		}
	}
	if len(sshd) != 2 {
		t.Fatalf("sshd listeners %+v", sshd)
	}
	got := sshd[0].LibPkgs
	if len(got) != maxLibPkgs {
		t.Fatalf("got %d packages %v, want %d", len(got), got, maxLibPkgs)
	}
	if !slices.IsSorted(got) || slices.Contains(got, "openssh-server") || slices.Contains(got, "locales") {
		t.Errorf("libraries %v: want sorted, without its own package or non-.so files", got)
	}
	if got[0] != "libssl3" || slices.Contains(got[1:], "libssl3") {
		t.Errorf("libssl3 must appear once, first: %v", got)
	}
	if !slices.Contains(got, "zlib1g") {
		t.Errorf("zlib1g (core, found under /lib) dropped by the cap: %v", got)
	}
	if !slices.Contains(got, "pkg-100") {
		t.Errorf("missing pkg-100: %v", got)
	}
	if !reflect.DeepEqual(sshd[0].LibPkgs, sshd[1].LibPkgs) {
		t.Errorf("both sshd sockets must carry the same list: %v vs %v", sshd[0].LibPkgs, sshd[1].LibPkgs)
	}
	// One maps read per process; owner lookups are cached across scans.
	before := db.ownerCalls
	again := h.Collect(context.Background(), Listeners, Env{})
	if db.ownerCalls != before {
		t.Errorf("owner lookups repeated: %d -> %d", before, db.ownerCalls)
	}
	if hashData(again.Data) != hashData(res.Data) {
		t.Error("listener hash is not stable with libraries")
	}

	paths := parseMapsLibs(maps.String(), 3)
	want := []string{
		"/usr/lib/x86_64-linux-gnu/libssl.so.3",
		"/usr/lib/x86_64-linux-gnu/libcrypto.so.3",
		"/usr/lib/x86_64-linux-gnu/libz.so.1",
	}
	if !reflect.DeepEqual(paths, want) {
		t.Errorf("parseMapsLibs = %v, want %v", paths, want)
	}
}

func TestProcHostConfigsMtimeAndExtraPaths(t *testing.T) {
	root := fixtureRoot(t)
	mtime := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	if err := os.Chtimes(filepath.Join(root, "/etc/ssh/sshd_config"), mtime, mtime); err != nil {
		t.Fatal(err)
	}
	write(t, root, "/etc/myapp/a.conf", "a=1\n", 0o644)
	write(t, root, "/etc/myapp/b.conf", "b=1\n", 0o600)
	write(t, root, "/etc/myapp/notes.txt", "x\n", 0o644)
	write(t, root, "/etc/myapp/big.conf", strings.Repeat("x", maxExtraFileSize+1), 0o644)
	if err := os.MkdirAll(filepath.Join(root, "/etc/myapp/dir.conf"), 0o755); err != nil {
		t.Fatal(err)
	}
	link(t, root, "/etc/myapp/link.conf", filepath.Join(root, "/etc/myapp/a.conf"))
	write(t, root, "/opt/app/config.yml", "k: v\n", 0o644)
	// A folder link under an allowed root that leads into /proc or a home.
	write(t, root, "/proc/1/environ", "SECRET=1\n", 0o400)
	write(t, root, "/home/alice/.app.conf", "x\n", 0o644)
	link(t, root, "/opt/evil", filepath.Join(root, "/proc/1"))
	link(t, root, "/srv/home", filepath.Join(root, "/home/alice"))

	h := newProcHost(root, nil, nil, "")
	res := h.Collect(context.Background(), Configs, Env{ExtraPaths: []string{
		"/etc/myapp/*.conf", "/opt/app/config.yml", "/opt/evil/environ", "/srv/home/.app.conf",
		"/etc/passwd",       // built in already: listed once
		"/root/.ssh/id_rsa", // outside the allowed folders
		"/etc/../root/x",    // not clean
		"/opt/missing/file", // no match
	}})
	if res.Status != StatusOK {
		t.Fatalf("%+v", res)
	}
	var got []string
	byPath := map[string]Config{}
	for _, c := range res.Data.([]Config) {
		got = append(got, c.Path)
		byPath[c.Path] = c
	}
	want := []string{"/etc/myapp/a.conf", "/etc/myapp/b.conf", "/etc/passwd", "/etc/shadow",
		"/etc/ssh/sshd_config", "/etc/sudoers.d/admins", "/opt/app/config.yml"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("paths %v\nwant  %v", got, want)
	}
	if c := byPath["/etc/ssh/sshd_config"]; c.Mtime != "2026-01-02T03:04:05Z" {
		t.Errorf("mtime %q", c.Mtime)
	}
	if c := byPath["/etc/myapp/b.conf"]; c.Mode != "0600" || len(c.SHA256) != 64 || c.Mtime == "" {
		t.Errorf("extra file %+v", c)
	}
	// Extra files are not on the diff allowlist: metadata only.
	res = h.Collect(context.Background(), Configs, Env{ConfigDiffs: true, ExtraPaths: []string{"/etc/myapp/*.conf"}})
	for _, c := range res.Data.([]Config) {
		if strings.HasPrefix(c.Path, "/etc/myapp/") && c.Diff != nil {
			t.Errorf("%s: diff sent for an extra path", c.Path)
		}
	}
}

func TestProcHostProcessThreads(t *testing.T) {
	root := fixtureRoot(t)
	writeProc := func(pid int, comm string, threads int, exe string) {
		p := "/proc/" + strconv.Itoa(pid)
		write(t, root, p+"/comm", comm+"\n", 0o444)
		write(t, root, p+"/stat", strings.Replace(statLine(pid, comm, "S", 1, 0, 100, 10), " 20 0 1 0 ", " 20 0 "+strconv.Itoa(threads)+" 0 ", 1), 0o444)
		if exe != "" {
			link(t, root, p+"/exe", exe)
		}
	}
	writeProc(500, "java", 1500, "/home/alice/jdk/bin/java")
	writeProc(501, "chrome", 1001, "/opt/chrome/chrome")
	writeProc(502, "nginx", 1000, "/usr/sbin/nginx") // not over the floor
	writeProc(503, "app", 8, "/usr/bin/app")
	for i := range highFDFloor {
		link(t, root, "/proc/503/fd/"+strconv.Itoa(i), "/dev/null")
	}
	salt := []byte("salt")
	ps := newProcHost(root, nil, nil, "").Collect(context.Background(), Processes, Env{Salt: salt}).Data.(*ProcessStats)
	// The fixture's short stat lines carry no thread count.
	if ps.Threads != 1500+1001+1000+8 {
		t.Errorf("threads %d", ps.Threads)
	}
	want := []HighThread{
		{Comm: "java", Exe: "/home/" + HashUser(salt, "alice") + "/jdk/bin/java", Threads: 1500},
		{Comm: "chrome", Exe: "/opt/chrome/chrome", Threads: 1001},
	}
	if !reflect.DeepEqual(ps.HighThreads, want) {
		t.Errorf("high_threads %+v", ps.HighThreads)
	}
	var app *HighFD
	for i := range ps.HighFD {
		if ps.HighFD[i].Name == "app" {
			app = &ps.HighFD[i]
		}
	}
	if app == nil || app.Threads != 8 {
		t.Errorf("high_fd %+v", ps.HighFD)
	}
}

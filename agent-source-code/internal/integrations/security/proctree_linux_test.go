//go:build linux

package security

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const (
	fakeUptimeS = 40 * 24 * 3600 // 40 days
	cmdSecret   = "hunter2-SECRET-TOKEN"
)

// statLine builds a full /proc/<pid>/stat line.
func statLine(pid int, comm, state string, ppid int, flags uint64, startTicks uint64, rssPages int64) string {
	return fmt.Sprintf("%d (%s) %s %d %d %d 0 -1 %d 0 0 0 0 1 1 0 0 20 0 1 0 %d 1000 %d 18446744073709551615",
		pid, comm, state, ppid, pid, pid, flags, startTicks, rssPages)
}

// youngTicks is a start time 100 seconds before the fake uptime.
const youngTicks = (fakeUptimeS - 100) * clockTicks

type fakeProc struct {
	pid, ppid int
	comm      string
	state     string
	flags     uint64
	start     uint64
	rss       int64
	exe       string // link target; "" for none
	uid       string
}

func treeRoot(t *testing.T, procs []fakeProc) string {
	t.Helper()
	root := t.TempDir()
	write(t, root, "/proc/uptime", fmt.Sprintf("%d.50 100.00\n", fakeUptimeS), 0o444)
	for _, p := range procs {
		dir := fmt.Sprintf("/proc/%d/", p.pid)
		write(t, root, dir+"comm", p.comm+"\n", 0o444)
		write(t, root, dir+"stat", statLine(p.pid, p.comm, p.state, p.ppid, p.flags, p.start, p.rss), 0o444)
		write(t, root, dir+"cmdline", p.comm+"\x00--password="+cmdSecret+"\x00", 0o444)
		write(t, root, dir+"environ", "API_KEY="+cmdSecret+"\x00", 0o400)
		if p.uid != "" {
			write(t, root, dir+"status", "Name:\t"+p.comm+"\nUid:\t"+p.uid+"\t"+p.uid+"\t"+p.uid+"\t"+p.uid+"\n", 0o444)
		}
		if p.exe != "" {
			link(t, root, dir+"exe", p.exe)
		}
	}
	return root
}

func treeFixture(t *testing.T) (string, string) {
	t.Helper()
	minerDir := t.TempDir()
	miner := filepath.Join(minerDir, "xmrig")
	write(t, minerDir, "xmrig", "not really a miner", 0o755)
	page := int64(os.Getpagesize())
	root := treeRoot(t, []fakeProc{
		{pid: 1, ppid: 0, comm: "systemd", state: "S", start: 1, exe: "/usr/lib/systemd/systemd", uid: "0"},
		{pid: 2, ppid: 0, comm: "kthreadd", state: "S", flags: pfKthread, start: 1},
		{pid: 50, ppid: 2, comm: "sh", state: "I", flags: pfKthread, start: 1}, // a kernel thread named like a shell
		{pid: 100, ppid: 1, comm: "nginx", state: "S", start: 1000, rss: (2 << 30) / page, exe: "/usr/sbin/nginx", uid: "0"},
		{pid: 101, ppid: 100, comm: "sh", state: "S", start: youngTicks, exe: "/bin/sh", uid: "33"},
		{pid: 102, ppid: 1, comm: "evil ) S 1 (x", state: "S", start: youngTicks, exe: "/home/alice/evil (deleted)", uid: "1000"},
		{pid: 103, ppid: 1, comm: "xmrig", state: "R", start: youngTicks, exe: miner, uid: "1000"},
		{pid: 104, ppid: 1, comm: "defunct", state: "Z", start: youngTicks},
		{pid: 105, ppid: 1, comm: "dd", state: "D", start: youngTicks, exe: "/usr/bin/dd", uid: "0"},
		{pid: 106, ppid: 1, comm: "sshd", state: "S", start: youngTicks, exe: "/usr/sbin/sshd (deleted)", uid: "0"},
	})
	return root, miner
}

func TestProcHostProcessTree(t *testing.T) {
	root, miner := treeFixture(t)
	salt := []byte("linux-tree")
	h := newProcHost(root, nil, nil, "")
	res := h.Collect(context.Background(), ProcessTree, Env{Salt: salt})
	if res.Status != StatusOK || res.Hashed {
		t.Fatalf("status %s hashed %v (%s)", res.Status, res.Hashed, res.Reason)
	}
	s := res.Data.(*ProcessTreeStats)
	// Kernel threads and zombies are skipped.
	if s.Scanned != 7 || s.Shells != 1 || s.Truncated {
		t.Errorf("header %+v", s)
	}
	if got := patterns(s); len(got) != 3 ||
		got[0] != "miner_name/critical/xmrig" || got[1] != "web_shell/critical/sh>nginx" ||
		got[2] != "deleted_exe/warning/evil ) s 1 (x" {
		t.Fatalf("matches %q", got)
	}

	ws := findMatch(t, s, patWebShell)
	if ws.PID != 101 || ws.AgeS != 100 || ws.Exe != "/bin/sh" || ws.User != HashUser(salt, uidName(33)) ||
		ws.SHA256 != "" || strings.Join(ws.ChainExes, ",") != "/bin/sh,/usr/sbin/nginx" {
		t.Errorf("web_shell %+v", ws)
	}
	sum := sha256.Sum256([]byte("not really a miner"))
	mn := findMatch(t, s, patMinerName)
	if mn.Exe != miner || mn.SHA256 != hex.EncodeToString(sum[:]) {
		t.Errorf("miner %+v", mn)
	}
	de := findMatch(t, s, patDeletedExe)
	if de.Exe != "/home/"+HashUser(salt, "alice")+"/evil" || de.PID != 102 {
		t.Errorf("deleted %+v", de)
	}

	b, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), cmdSecret) || strings.Contains(string(b), "alice") {
		t.Errorf("command line, environment or user name leaked: %s", b)
	}
}

func TestProcHostProcessesG1(t *testing.T) {
	root, _ := treeFixture(t)
	salt := []byte("linux-g1")
	h := newProcHost(root, nil, nil, "")
	run := func() *ProcessStats {
		t.Helper()
		res := h.Collect(context.Background(), Processes, Env{Salt: salt})
		if res.Status != StatusOK {
			t.Fatalf("status %s (%s)", res.Status, res.Reason)
		}
		return res.Data.(*ProcessStats)
	}
	ps := run()
	if ps.Total != 10 || ps.Zombies != 1 || ps.LongRunning != 2 || ps.Stuck != 0 || ps.Threads != 10 {
		t.Errorf("first scan %+v", ps)
	}
	if len(ps.HighMem) != 1 || ps.HighMem[0] != (HighMem{Comm: "nginx", Exe: "/usr/sbin/nginx", RSSMB: 2048, User: HashUser(salt, uidName(0)), Threads: 1}) {
		t.Errorf("high_mem %+v", ps.HighMem)
	}
	// Still in disk wait on the next scan: stuck.
	if ps := run(); ps.Stuck != 1 {
		t.Errorf("second scan stuck %d", ps.Stuck)
	}
	// Same PID, new process: not stuck.
	write(t, root, "/proc/105/stat", statLine(105, "dd", "D", 1, 0, youngTicks+5, 0), 0o444)
	if ps := run(); ps.Stuck != 0 {
		t.Errorf("reused PID counted as stuck")
	}
	if ps := run(); ps.Stuck != 1 {
		t.Errorf("fourth scan stuck %d", ps.Stuck)
	}
	write(t, root, "/proc/105/stat", statLine(105, "dd", "S", 1, 0, youngTicks+5, 0), 0o444)
	if ps := run(); ps.Stuck != 0 {
		t.Errorf("woken process counted as stuck")
	}

	b, _ := json.Marshal(ps)
	if strings.Contains(string(b), cmdSecret) {
		t.Errorf("leak: %s", b)
	}
}

func TestProcHostProcessTreeMissingProc(t *testing.T) {
	h := newProcHost(t.TempDir(), nil, nil, "")
	if r := h.Collect(context.Background(), ProcessTree, Env{}); r.Status != StatusError || r.Reason == "" {
		t.Errorf("%+v", r)
	}
}

func TestParseProcStat(t *testing.T) {
	full := statLine(42, "a ) b (c", "D", 7, pfKthread|4, 12345, 678)
	s, ok := parseProcStat(full)
	if !ok || s.state != "D" || s.ppid != 7 || s.flags != pfKthread|4 || s.start != 12345 || s.rss != 678 || s.threads != 1 || !s.full {
		t.Errorf("full %+v", s)
	}
	if !s.kernelThread(42) {
		t.Error("PF_KTHREAD not seen")
	}
	s, ok = parseProcStat("100 (sshd) S 1 100 100")
	if !ok || s.state != "S" || s.ppid != 1 || s.threads != 0 || s.full {
		t.Errorf("short %+v", s)
	}
	if s.kernelThread(100) {
		t.Error("short line called a kernel thread")
	}
	if s, _ := parseProcStat("3 (kworker/0:0) I 2 0 0"); !s.kernelThread(3) {
		t.Error("child of kthreadd not seen as a kernel thread")
	}
	// num_threads is the eighteenth field after the name; it is read even
	// when the line stops before rss.
	if s, _ := parseProcStat("9 (java) S 1 9 9 0 -1 0 0 0 0 0 1 1 0 0 20 0 2048 0"); s.threads != 2048 || s.full {
		t.Errorf("threads %+v", s)
	}
	if s, _ := parseProcStat("9 (java) S 1 9 9 0 -1 0 0 0 0 0 1 1 0 0 20 0 x 0"); s.threads != 0 {
		t.Errorf("bad threads %+v", s)
	}
	for _, bad := range []string{"", "1 sshd S", "1 (sshd)", "1 (sshd)   "} {
		if _, ok := parseProcStat(bad); ok {
			t.Errorf("parseProcStat(%q) ok", bad)
		}
	}
	if got := parseStatusUID("Name:\tx\nUid:\t1000\t1000\t1000\t1000\nGid:\t5\n"); got != "1000" {
		t.Errorf("uid %q", got)
	}
	if got := parseStatusUID("Name:\tx\n"); got != "" {
		t.Errorf("uid %q", got)
	}
}

func TestProcHostProcessList(t *testing.T) {
	root, miner := treeFixture(t)
	salt := []byte("linux-list")
	h := newProcHost(root, nil, nil, "")
	list := func(env Env) *ProcessStats {
		t.Helper()
		res := h.Collect(context.Background(), Processes, env)
		if res.Status != StatusOK {
			t.Fatalf("status %s (%s)", res.Status, res.Reason)
		}
		return res.Data.(*ProcessStats)
	}
	ps := list(Env{Salt: salt})
	if ps.ListTruncated {
		t.Error("ten processes must not be truncated")
	}
	got := map[int32]ProcEntry{}
	for _, e := range ps.List {
		got[e.PID] = e
	}
	// Kernel threads (2, 50) are left out; the zombie is kept.
	if len(ps.List) != 8 || got[2].PID != 0 || got[50].PID != 0 {
		t.Fatalf("list %+v", ps.List)
	}
	root0 := HashUser(salt, uidName(0))
	want := map[int32]ProcEntry{
		1:   {PID: 1, Comm: "systemd", Exe: "/usr/lib/systemd/systemd", User: root0, Threads: 1, AgeS: fakeUptimeS, State: "S"},
		100: {PID: 100, PPID: 1, Comm: "nginx", Exe: "/usr/sbin/nginx", User: root0, RSSMB: 2048, Threads: 1, AgeS: fakeUptimeS - 10, State: "S"},
		102: {PID: 102, PPID: 1, Comm: "evil ) S 1 (x", Exe: "/home/" + HashUser(salt, "alice") + "/evil (deleted)", User: HashUser(salt, uidName(1000)), Threads: 1, AgeS: 100, State: "S"},
		103: {PID: 103, PPID: 1, Comm: "xmrig", Exe: miner, User: HashUser(salt, uidName(1000)), Threads: 1, AgeS: 100, State: "R"},
		104: {PID: 104, PPID: 1, Comm: "defunct", Threads: 1, AgeS: 100, State: "Z"},
		105: {PID: 105, PPID: 1, Comm: "dd", Exe: "/usr/bin/dd", User: root0, Threads: 1, AgeS: 100, State: "D"},
		106: {PID: 106, PPID: 1, Comm: "sshd", Exe: "/usr/sbin/sshd (deleted)", User: root0, Threads: 1, AgeS: 100, State: "S"},
	}
	for pid, w := range want {
		if got[pid] != w {
			t.Errorf("pid %d\n got %+v\nwant %+v", pid, got[pid], w)
		}
	}
	for i := 1; i < len(ps.List); i++ {
		if ps.List[i-1].PID >= ps.List[i].PID {
			t.Fatalf("list not sorted by pid: %+v", ps.List)
		}
	}
	b, _ := json.Marshal(ps)
	if strings.Contains(string(b), cmdSecret) || strings.Contains(string(b), "alice") {
		t.Errorf("command lines, environments or home folder names leaked: %s", b)
	}

	// Without a salt, users are left out and home folders become "~".
	ps = list(Env{})
	for _, e := range ps.List {
		if e.User != "" {
			t.Errorf("user sent without a salt: %+v", e)
		}
		if e.PID == 102 && e.Exe != "/home/~/evil (deleted)" {
			t.Errorf("unsalted exe %q", e.Exe)
		}
	}
}

func TestProcHostProcessListCountsOpenFiles(t *testing.T) {
	root := treeRoot(t, []fakeProc{
		{pid: 1, comm: "init", state: "S", start: 1},
		{pid: 7, ppid: 1, comm: "db", state: "S", start: 5},
	})
	for i := range 3 {
		link(t, root, fmt.Sprintf("/proc/7/fd/%d", i), "/dev/null")
	}
	res := newProcHost(root, nil, nil, "").Collect(context.Background(), Processes, Env{})
	ps := res.Data.(*ProcessStats)
	if len(ps.List) != 2 || ps.List[1].FDs != 3 || ps.List[0].FDs != 0 {
		t.Fatalf("list %+v", ps.List)
	}
}

func TestProcHostProcessListLive(t *testing.T) {
	for _, salt := range [][]byte{nil, []byte("s")} {
		r := NewHost(t.TempDir()).Collect(context.Background(), Processes, Env{Salt: salt})
		if r.Status != StatusOK {
			t.Fatalf("%s %q", r.Status, r.Reason)
		}
		checkLiveProcList(t, r.Data.(*ProcessStats), salt, true)
	}
}

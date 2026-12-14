//go:build linux || freebsd || windows

package security

import (
	"encoding/json"
	"math/rand/v2"
	"os"
	"reflect"
	"strings"
	"testing"
)

func pids(cs []procCand) []int32 {
	out := make([]int32, len(cs))
	for i, c := range cs {
		out[i] = c.pid
	}
	return out
}

func TestSelectProcListUnderCap(t *testing.T) {
	cands := []procCand{
		{pid: 30, ppid: 1, rss: 10},
		{pid: 1, ppid: 0, rss: 5},
		{pid: 20, ppid: 1, rss: 50},
	}
	got, truncated := selectProcList(cands, 10)
	if truncated || !reflect.DeepEqual(pids(got), []int32{1, 20, 30}) {
		t.Fatalf("got %v truncated %v", pids(got), truncated)
	}
}

func TestSelectProcListFlaggedFirstThenRSS(t *testing.T) {
	cands := []procCand{
		{pid: 1},
		{pid: 10, ppid: 1, rss: 9 << 30},
		{pid: 11, ppid: 1, rss: 8 << 30},
		{pid: 12, ppid: 1, rss: 1, flagged: true}, // a zombie, say
		{pid: 13, ppid: 1, rss: 2, flagged: true},
		{pid: 14, ppid: 1, rss: 7 << 30},
	}
	// Init plus the two flagged plus the biggest.
	got, truncated := selectProcList(cands, 4)
	if !truncated || !reflect.DeepEqual(pids(got), []int32{1, 10, 12, 13}) {
		t.Fatalf("got %v truncated %v", pids(got), truncated)
	}
	// Equal size: more open files wins, then the lower PID.
	ties := []procCand{{pid: 5, rss: 1, fds: 3}, {pid: 4, rss: 1, fds: 3}, {pid: 3, rss: 1, fds: 9}}
	if got, _ := selectProcList(ties, 2); !reflect.DeepEqual(pids(got), []int32{3, 4}) {
		t.Fatalf("ties %v", pids(got))
	}
}

func TestSelectProcListKeepsParentChains(t *testing.T) {
	cands := []procCand{
		{pid: 1},
		{pid: 100, ppid: 1, rss: 1},
		{pid: 200, ppid: 100, rss: 2},
		{pid: 300, ppid: 200, rss: 1 << 30}, // the biggest, three levels down
		{pid: 400, ppid: 1, rss: 1 << 20},
		{pid: 500, ppid: 9999, rss: 1 << 25}, // parent not on the host's list
	}
	got, truncated := selectProcList(cands, 5)
	if !truncated || !reflect.DeepEqual(pids(got), []int32{1, 100, 200, 300, 500}) {
		t.Fatalf("got %v truncated %v", pids(got), truncated)
	}
	in := map[int32]bool{}
	for _, c := range got {
		in[c.pid] = true
	}
	for _, c := range got {
		if c.ppid > 0 && c.ppid != 9999 && !in[c.ppid] {
			t.Errorf("%d's parent %d is not in the list", c.pid, c.ppid)
		}
	}
	if got[4].ppid != 9999 {
		t.Errorf("a parent outside the host's list must be kept: %+v", got[4])
	}
}

func TestSelectProcListSkipsChainThatDoesNotFit(t *testing.T) {
	cands := []procCand{
		{pid: 1},
		{pid: 2, ppid: 1, rss: 10},
		{pid: 3, ppid: 2, rss: 10},
		{pid: 4, ppid: 3, rss: 1 << 30}, // needs 1, 2 and 3 as well
		{pid: 50, ppid: 0, rss: 1 << 20},
		{pid: 60, ppid: 0, rss: 1 << 10},
	}
	got, truncated := selectProcList(cands, 3)
	if !truncated || !reflect.DeepEqual(pids(got), []int32{1, 50, 60}) {
		t.Fatalf("got %v truncated %v; the whole chain of 4 must be skipped", pids(got), truncated)
	}
}

func TestSelectProcListPIDReuseGuard(t *testing.T) {
	cands := []procCand{
		{pid: 1, start: 1},
		{pid: 10, ppid: 1, start: 500, rss: 5}, // started after 20: not 20's parent
		{pid: 20, ppid: 10, start: 100, rss: 1 << 30},
		{pid: 30, ppid: 1, start: 0, rss: 1}, // unknown start: linked
	}
	got, _ := selectProcList(cands, 2)
	if !reflect.DeepEqual(pids(got), []int32{1, 20}) || got[1].ppid != 0 {
		t.Fatalf("got %+v; the reused parent must not be pulled in, and ppid sent as 0", got)
	}
	all, _ := selectProcList(cands, 10)
	byPID := map[int32]procCand{}
	for _, c := range all {
		byPID[c.pid] = c
	}
	if byPID[20].ppid != 0 || byPID[10].ppid != 1 || byPID[30].ppid != 1 {
		t.Fatalf("ppids %+v", all)
	}
}

func TestSelectProcListStableAndDefensive(t *testing.T) {
	var cands []procCand
	for i := range 400 {
		pid := int32(i + 2)
		cands = append(cands, procCand{pid: pid, ppid: 1 + pid%7, rss: uint64(i%13) << 20, fds: i % 5, flagged: i%37 == 0})
	}
	cands = append(cands, procCand{pid: 1})
	want, truncated := selectProcList(cands, maxProcList)
	if !truncated || len(want) != maxProcList {
		t.Fatalf("len %d truncated %v", len(want), truncated)
	}
	r := rand.New(rand.NewPCG(1, 2))
	for range 5 {
		shuffled := append([]procCand(nil), cands...)
		r.Shuffle(len(shuffled), func(i, j int) { shuffled[i], shuffled[j] = shuffled[j], shuffled[i] })
		if got, _ := selectProcList(shuffled, maxProcList); !reflect.DeepEqual(got, want) {
			t.Fatal("the same processes in another order gave another list")
		}
	}
	// Duplicates, bad PIDs, self-parents and loops neither repeat nor hang.
	odd := []procCand{
		{pid: 0}, {pid: -3}, {pid: 7, ppid: 7}, {pid: 7, ppid: 1},
		{pid: 8, ppid: 9, rss: 2}, {pid: 9, ppid: 8, rss: 1},
	}
	got, truncated := selectProcList(odd, 10)
	if truncated || !reflect.DeepEqual(pids(got), []int32{7, 8, 9}) || got[0].ppid != 7 {
		t.Fatalf("odd input %+v truncated %v", got, truncated)
	}
	if got, truncated := selectProcList(nil, 10); len(got) != 0 || truncated {
		t.Fatalf("empty input %+v", got)
	}
}

func TestProcListFieldHelpers(t *testing.T) {
	salt := []byte("s")
	if got := listExe("/home/alice/bin/app (deleted)", salt); got != "/home/"+HashUser(salt, "alice")+"/bin/app (deleted)" {
		t.Errorf("aliased exe %q", got)
	}
	if got := listExe("/home/alice/bin/app", nil); got != "/home/~/bin/app" {
		t.Errorf("unsalted exe %q", got)
	}
	if got := listExe("C:/Users/Bob/app.exe", salt); got != "C:/Users/"+HashUser(salt, "Bob")+"/app.exe" {
		t.Errorf("windows exe %q", got)
	}
	for _, bad := range []string{"relative/app", "/" + strings.Repeat("a", maxProcExe), `\\?\C:\x.exe`} {
		if got := listExe(bad, salt); got != "" {
			t.Errorf("listExe(%.20q) = %q, want empty", bad, got)
		}
	}
	if got := listComm("a" + strings.Repeat("é", 200)); len(got) != maxProcComm-1 || !strings.HasPrefix(got, "aé") || strings.ContainsRune(got, '\uFFFD') {
		t.Errorf("long comm cut to %d bytes: %q", len(got), got)
	}
	if got := listComm("a\x00b"); got != "ab" {
		t.Errorf("comm with NUL %q", got)
	}
	if listUser(nil, "alice") != "" || listUser(salt, "") != "" || listUser(salt, "alice") != HashUser(salt, "alice") {
		t.Error("listUser must hash with a salt and send nothing without one")
	}
	if c := (procCand{pid: 5, ppid: 1, rss: 3 << 20, fds: 4, threads: 2, ageS: 9, state: "S"}).entry(); c != (ProcEntry{PID: 5, PPID: 1, RSSMB: 3, Threads: 2, FDs: 4, AgeS: 9, State: "S"}) {
		t.Errorf("entry %+v", c)
	}
}

func TestProcessStatsListJSON(t *testing.T) {
	b, err := json.Marshal(&ProcessStats{HighFD: []HighFD{}})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), "list") {
		t.Fatalf("an empty list must be left out for older servers: %s", b)
	}
	in := &ProcessStats{HighFD: []HighFD{}, ListTruncated: true, List: []ProcEntry{
		{PID: 1, Comm: "init", RSSMB: 0},
		{PID: 2, PPID: 1, Comm: "app", Exe: "/usr/bin/app", User: "user_0123abcd", RSSMB: 12, Threads: 3, FDs: 4, AgeS: 5, State: "S"},
	}}
	if b, err = json.Marshal(in); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"list_truncated":true`, `{"pid":1,"ppid":0,"comm":"init","rss_mb":0}`,
		`"pid":2,"ppid":1,"comm":"app","exe":"/usr/bin/app","user":"user_0123abcd","rss_mb":12,"threads":3,"fds":4,"age_s":5,"state":"S"`} {
		if !strings.Contains(string(b), want) {
			t.Errorf("missing %s in %s", want, b)
		}
	}
	var out ProcessStats
	if err := json.Unmarshal(b, &out); err != nil || !reflect.DeepEqual(out.List, in.List) || !out.ListTruncated {
		t.Fatalf("round trip %+v %v", out, err)
	}
}

// checkLiveProcList checks a process list read from the machine running the
// test: within the cap, sorted, users hashed or absent, paths absolute, and
// this test process listed with its name.
func checkLiveProcList(t *testing.T, ps *ProcessStats, salt []byte, withState bool) {
	t.Helper()
	if len(ps.List) == 0 || len(ps.List) > maxProcList || len(ps.List) > ps.Total {
		t.Fatalf("list of %d for %d processes", len(ps.List), ps.Total)
	}
	self := int32(os.Getpid())
	in := map[int32]bool{}
	for i, e := range ps.List {
		if i > 0 && ps.List[i-1].PID >= e.PID {
			t.Fatalf("not sorted by pid at %d: %+v", i, e)
		}
		in[e.PID] = true
		if e.User != "" && (len(salt) == 0 || !strings.HasPrefix(e.User, "user_") || len(e.User) != 13) {
			t.Errorf("user %q must be a hash, or absent without a salt", e.User)
		}
		if e.Exe != "" && listExe(e.Exe, nil) == "" {
			t.Errorf("exe %q is not an absolute path", e.Exe)
		}
		if len(e.Comm) > maxProcComm || e.RSSMB < 0 || e.FDs < 0 || e.Threads < 0 || e.AgeS < 0 {
			t.Errorf("bad entry %+v", e)
		}
		if !withState && e.State != "" {
			t.Errorf("state %q where the platform has none: %+v", e.State, e)
		}
	}
	if !in[self] {
		t.Errorf("this test process (%d) is not in the list", self)
	}
	for _, e := range ps.List {
		if e.PID == self && (e.Comm == "" || (withState && e.State == "")) {
			t.Errorf("no name or state for this process: %+v", e)
		}
	}
}

// TestProcListWorstCaseSize pins what the list adds to a report at its caps,
// which the server's 4 MiB report limit (securityReportBodyLimit) allows for.
func TestProcListWorstCaseSize(t *testing.T) {
	ps := &ProcessStats{HighFD: []HighFD{}, ListTruncated: true}
	for i := range maxProcList {
		ps.List = append(ps.List, ProcEntry{
			PID: int32(1<<30 + i), PPID: 1 << 30, Comm: strings.Repeat("c", maxProcComm),
			Exe: "/" + strings.Repeat("e", maxProcExe-1), User: "user_0123abcd",
			RSSMB: 1 << 24, Threads: 1 << 20, FDs: 1 << 20, AgeS: 1 << 40, State: "D",
		})
	}
	b, err := json.Marshal(ps)
	if err != nil {
		t.Fatal(err)
	}
	if len(b) > 512<<10 {
		t.Fatalf("a full list is %d bytes; keep it under 512 KiB", len(b))
	}
}

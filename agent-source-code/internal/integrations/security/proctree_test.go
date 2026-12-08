//go:build linux || freebsd || windows

package security

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
)

var treeSalt = []byte("tree-salt")

// tree builds a process table from "pid ppid comm exe" rows; exe may be "-"
// for unknown and a trailing "!" marks a deleted executable. Start times
// follow the PIDs, so parents start before children.
func tree(rows ...string) map[int32]procNode {
	out := map[int32]procNode{}
	for _, r := range rows {
		var pid, ppid int32
		var comm, exe string
		if _, err := fmt.Sscan(r, &pid, &ppid, &comm, &exe); err != nil {
			panic(r + ": " + err.Error())
		}
		if comm == "-" {
			comm = ""
		}
		n := procNode{PID: pid, PPID: ppid, Comm: comm, Start: int64(pid), AgeS: 60}
		if exe != "-" {
			n.Exe, n.Deleted = strings.CutSuffix(exe, "!")
		}
		out[pid] = n
	}
	return out
}

func classifyUnix(nodes map[int32]procNode) *ProcessTreeStats {
	return classify(nodes, Env{Salt: treeSalt}, func(procNode) string { return "www-data" },
		func(procNode) string { return strings.Repeat("a", 64) }, false)
}

func findMatch(t *testing.T, s *ProcessTreeStats, pattern string) ProcessMatch {
	t.Helper()
	for _, m := range s.Matches {
		if m.Pattern == pattern {
			return m
		}
	}
	t.Fatalf("no %s match in %+v", pattern, s.Matches)
	return ProcessMatch{}
}

func patterns(s *ProcessTreeStats) []string {
	var out []string
	for _, m := range s.Matches {
		out = append(out, m.Pattern+"/"+m.Severity+"/"+strings.Join(m.Chain, ">"))
	}
	return out
}

func TestClassifyPatterns(t *testing.T) {
	tests := []struct {
		name string
		rows []string
		want []string // pattern/severity/chain, in output order
	}{
		{"web server starts a shell",
			[]string{"10 1 nginx /usr/sbin/nginx", "11 10 sh /bin/sh"},
			[]string{"web_shell/critical/sh>nginx"}},
		{"web server starts a downloader through a shell",
			[]string{"10 1 apache2 /usr/sbin/apache2", "11 10 sh /bin/sh", "12 11 curl /usr/bin/curl"},
			[]string{"web_shell/critical/curl>sh>apache2", "web_shell/critical/sh>apache2"}},
		{"versioned web server name",
			[]string{"10 1 php-fpm8.2 /usr/sbin/php-fpm8.2", "11 10 bash /bin/bash"},
			[]string{"web_shell/critical/bash>php-fpm"}},
		{"php-fpm running php is normal",
			[]string{"10 1 php-fpm8.2 /usr/sbin/php-fpm8.2", "11 10 php8.2 /usr/bin/php8.2"},
			nil},
		{"php-fpm starting python is a warning",
			[]string{"10 1 php-fpm /usr/sbin/php-fpm", "11 10 python3 /usr/bin/python3.11"},
			[]string{"web_shell/warning/python>php-fpm"}},
		{"gunicorn running python is normal",
			[]string{"10 1 gunicorn /usr/bin/gunicorn", "11 10 python3.11 /usr/bin/python3.11"},
			nil},
		{"gunicorn worker starting perl is a warning",
			[]string{"10 1 gunicorn /usr/bin/gunicorn", "11 10 python3 /usr/bin/python3", "12 11 perl /usr/bin/perl"},
			[]string{"web_shell/warning/perl>python>gunicorn"}},
		{"node behind nginx: only the first node is flagged",
			[]string{"10 1 nginx /usr/sbin/nginx", "11 10 node /usr/bin/node", "12 11 node /usr/bin/node"},
			[]string{"web_shell/warning/node>nginx"}},
		{"database starts a shell",
			[]string{"10 1 postgres /usr/lib/postgresql/16/bin/postgres", "11 10 postgres: /usr/lib/postgresql/16/bin/postgres", "12 11 sh /bin/sh"},
			[]string{"db_shell/critical/sh>postgres"}},
		{"cron runs a downloader",
			[]string{"10 1 cron /usr/sbin/cron", "11 10 sh /bin/sh", "12 11 wget /usr/bin/wget"},
			[]string{"cron_downloader/warning/wget>sh>cron"}},
		{"cron runs a shell script: no match",
			[]string{"10 1 cron /usr/sbin/cron", "11 10 sh /bin/sh", "12 11 run-parts /usr/bin/run-parts"},
			nil},
		{"miner name",
			[]string{"10 1 systemd /usr/lib/systemd/systemd", "11 10 xmrig /opt/x/xmrig"},
			[]string{"miner_name/critical/xmrig>systemd"}},
		{"running from tmp",
			[]string{"11 1 a.out /dev/shm/.x/a.out"},
			[]string{"running_from_tmp/critical/a.out"}},
		{"deleted user binary",
			[]string{"11 1 agent /home/alice/agent!"},
			[]string{"deleted_exe/warning/agent"}},
		{"deleted package binary waits for a restart",
			[]string{"11 1 sshd /usr/sbin/sshd!", "12 1 lib /lib64/x!"},
			nil},
		{"first rule wins: a miner in tmp started by nginx",
			[]string{"10 1 nginx /usr/sbin/nginx", "11 10 sh /tmp/sh"},
			[]string{"web_shell/critical/sh>nginx"}},
		{"ordinary tree",
			[]string{"10 1 sshd /usr/sbin/sshd", "11 10 bash /bin/bash", "12 11 curl /usr/bin/curl", "13 1 nginx /usr/sbin/nginx", "14 13 nginx /usr/sbin/nginx"},
			nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := patterns(classifyUnix(tree(tt.rows...)))
			if !slices.Equal(got, tt.want) {
				t.Errorf("got %q, want %q", got, tt.want)
			}
		})
	}
}

func TestClassifyMatchFields(t *testing.T) {
	var asked []int32
	user := func(n procNode) string { asked = append(asked, n.PID); return "alice" }
	var hashed []int32
	hash := func(n procNode) string { hashed = append(hashed, n.PID); return strings.Repeat("b", 64) }
	s := classify(tree(
		"10 1 nginx /usr/sbin/nginx",
		"11 10 sh /bin/sh",
		"12 1 xmrig /home/alice/xmrig",
		"13 1 bash /bin/bash",
	), Env{Salt: treeSalt}, user, hash, false)

	if s.Scanned != 4 || s.Shells != 2 || s.Truncated {
		t.Errorf("header %+v", s)
	}
	ws := findMatch(t, s, patWebShell)
	if ws.PID != 11 || ws.Comm != "sh" || ws.Exe != "/bin/sh" || ws.Count != 1 || ws.AgeS != 60 ||
		ws.User != HashUser(treeSalt, "alice") || ws.SHA256 != "" ||
		!slices.Equal(ws.ChainExes, []string{"/bin/sh", "/usr/sbin/nginx"}) {
		t.Errorf("web_shell %+v", ws)
	}
	mn := findMatch(t, s, patMinerName)
	alias := HashUser(treeSalt, "alice")
	if mn.Exe != "/home/"+alias+"/xmrig" || mn.SHA256 != strings.Repeat("b", 64) {
		t.Errorf("miner %+v", mn)
	}
	// Lookups only for matches; hashes only for executable patterns.
	if slices.Sort(asked); !slices.Equal(asked, []int32{11, 12}) {
		t.Errorf("user asked for %v", asked)
	}
	if !slices.Equal(hashed, []int32{12}) {
		t.Errorf("hashed %v", hashed)
	}

	// Without a salt no user is sent and home paths use "~".
	s = classify(tree("12 1 xmrig /home/alice/xmrig"), Env{}, user, nil, false)
	if m := s.Matches[0]; m.User != "" || m.Exe != "/home/~/xmrig" || m.SHA256 != "" {
		t.Errorf("unsalted %+v", m)
	}
}

func TestClassifyChainExesAllOrNothing(t *testing.T) {
	s := classifyUnix(tree("10 1 nginx -", "11 10 sh /bin/sh"))
	m := findMatch(t, s, patWebShell)
	if m.ChainExes != nil || !slices.Equal(m.Chain, []string{"sh", "nginx"}) {
		t.Errorf("chain_exes must be dropped when an exe is unknown: %+v", m)
	}
	// Name from the executable when comm is missing.
	s = classifyUnix(tree("10 1 - /usr/sbin/nginx", "11 10 sh /bin/sh"))
	if m := findMatch(t, s, patWebShell); m.Chain[1] != "nginx" {
		t.Errorf("chain %q", m.Chain)
	}
}

func TestClassifyTruncatedComm(t *testing.T) {
	s := classifyUnix(tree("10 1 clickhouse-serv /usr/bin/clickhouse-server", "11 10 bash /bin/bash"))
	m := findMatch(t, s, patDBShell)
	if !slices.Equal(m.Chain, []string{"bash", "clickhouse-server"}) {
		t.Errorf("chain %q", m.Chain)
	}
}

func TestClassifyAggregates(t *testing.T) {
	s := classifyUnix(tree(
		"10 1 nginx /usr/sbin/nginx",
		"13 10 sh /bin/sh",
		"11 10 sh /bin/sh",
		"12 10 sh /bin/sh",
		"20 1 a /tmp/a",
		"21 1 a /tmp/a",
		"22 1 b /tmp/b",
	))
	ws := findMatch(t, s, patWebShell)
	if ws.Count != 3 || ws.PID != 11 {
		t.Errorf("web_shell %+v", ws)
	}
	var tmp []string
	for _, m := range s.Matches {
		if m.Pattern == patRunningFromTmp {
			tmp = append(tmp, fmt.Sprintf("%s:%d:%d", m.Exe, m.PID, m.Count))
		}
	}
	if !slices.Equal(tmp, []string{"/tmp/a:20:2", "/tmp/b:22:1"}) {
		t.Errorf("running_from_tmp %q", tmp)
	}
}

func TestClassifyOrderAndCap(t *testing.T) {
	rows := []string{"5 1 agent /home/u/agent!", "10 1 nginx /usr/sbin/nginx", "11 10 python3 /usr/bin/python3"}
	for i := range maxProcMatches + 50 {
		rows = append(rows, fmt.Sprintf("%d 1 x /tmp/x%03d", 100+i, i))
	}
	s := classifyUnix(tree(rows...))
	if len(s.Matches) != maxProcMatches || !s.Truncated {
		t.Fatalf("%d matches, truncated %v", len(s.Matches), s.Truncated)
	}
	for i, m := range s.Matches {
		if m.Severity != sevCritical {
			t.Fatalf("match %d is %s; criticals must come first and fill the cap", i, m.Severity)
		}
	}
	if s.Matches[0].Exe != "/tmp/x000" {
		t.Errorf("first %+v", s.Matches[0])
	}

	// Under the cap, warnings follow criticals.
	s = classifyUnix(tree(rows[:4]...))
	if got := patterns(s); !slices.Equal(got, []string{"running_from_tmp/critical/x", "deleted_exe/warning/agent", "web_shell/warning/python>nginx"}) {
		t.Errorf("order %q", got)
	}
}

func TestClassifyAncestryLimits(t *testing.T) {
	// nginx is the 8th name in the chain (depth 7): found.
	rows := []string{"10 1 nginx /usr/sbin/nginx"}
	for pid := 11; pid <= 17; pid++ {
		rows = append(rows, fmt.Sprintf("%d %d sh /bin/sh", pid, pid-1))
	}
	// A chain longer than four is keyed by its first three names and the
	// web server, so PID 13 (sh>sh>sh>nginx) and PIDs 14-17 are one match,
	// kept at PID 13. PID 17's count shows depth 7 was reached.
	long := func(s *ProcessTreeStats) ProcessMatch {
		for _, m := range s.Matches {
			if len(m.Chain) == 4 {
				return m
			}
		}
		return ProcessMatch{}
	}
	m := long(classifyUnix(tree(rows...)))
	if m.Count != 5 || m.PID != 13 || m.Chain[3] != "nginx" {
		t.Errorf("long chains: %+v", m)
	}
	// PID 18 would need a ninth name to reach nginx.
	rows = append(rows, "18 17 sh /bin/sh")
	if m := long(classifyUnix(tree(rows...))); m.Count != 5 {
		t.Errorf("depth 8 matched: %+v", m)
	}

	// A loop ends the walk.
	loop := map[int32]procNode{
		20: {PID: 20, PPID: 21, Comm: "sh"},
		21: {PID: 21, PPID: 20, Comm: "bash"},
	}
	if s := classifyUnix(loop); len(s.Matches) != 0 || s.Shells != 2 {
		t.Errorf("loop %+v", s)
	}

	// A parent that started after its child is a reused PID.
	reused := tree("10 1 nginx /usr/sbin/nginx", "11 10 sh /bin/sh")
	n := reused[10]
	n.Start = 99
	reused[10] = n
	if s := classifyUnix(reused); len(s.Matches) != 0 {
		t.Errorf("reused parent PID matched: %+v", s.Matches)
	}
	// Unknown start times do not block the walk.
	n.Start = 0
	reused[10] = n
	if s := classifyUnix(reused); len(s.Matches) != 1 {
		t.Errorf("unknown start: %+v", s.Matches)
	}
}

func TestChainSignature(t *testing.T) {
	if got := chainSignature([]string{"a", "b", "c", "d"}); got != "a>b>c>d" {
		t.Error(got)
	}
	if got := chainSignature([]string{"a", "b", "c", "d", "e", "f"}); got != "a>b>c>f" {
		t.Error(got)
	}
}

func TestClassifyWindows(t *testing.T) {
	nodes := map[int32]procNode{
		100: {PID: 100, PPID: 8, Comm: "w3wp.exe", Exe: `C:\Windows\System32\inetsrv\w3wp.exe`, Start: 1},
		101: {PID: 101, PPID: 100, Comm: "cmd.exe", Exe: `C:\Windows\System32\cmd.exe`, Start: 2},
		102: {PID: 102, PPID: 101, Comm: "certutil.exe", Exe: `C:\Windows\System32\certutil.exe`, Start: 3},
		200: {PID: 200, PPID: 8, Comm: "update.exe", Exe: `C:\Users\Bob\AppData\Local\Temp\update.exe`, Start: 4},
		201: {PID: 201, PPID: 8, Comm: "SQLSERVR.EXE", Exe: `C:\Program Files\SQL\sqlservr.exe`, Start: 5},
		202: {PID: 202, PPID: 201, Comm: "powershell.exe", Exe: `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`, Start: 6},
		300: {PID: 300, PPID: 8, Comm: "svchost.exe", Exe: `C:\Windows\System32\svchost.exe`, Start: 7},
		301: {PID: 301, PPID: 300, Comm: "curl.exe", Exe: `C:\Windows\System32\curl.exe`, Start: 8},
		400: {PID: 400, PPID: 8, Comm: "tool.exe", Exe: `C:\Users\Public\tool.exe`, Start: 9, Deleted: true},
	}
	s := classify(nodes, Env{Salt: treeSalt}, func(procNode) string { return `HOST\bob` }, nil, true)
	got := patterns(s)
	want := []string{
		"db_shell/critical/powershell>sqlservr",
		"web_shell/critical/certutil>cmd>w3wp",
		"web_shell/critical/cmd>w3wp",
		"running_from_tmp/warning/update",
	}
	if !slices.Equal(got, want) {
		t.Fatalf("got %q, want %q", got, want)
	}
	tmp := findMatch(t, s, patRunningFromTmp)
	if tmp.Exe != "C:/Users/"+HashUser(treeSalt, "Bob")+"/AppData/Local/Temp/update.exe" || tmp.User != HashUser(treeSalt, `HOST\bob`) {
		t.Errorf("tmp %+v", tmp)
	}
	ws := findMatch(t, s, patWebShell)
	if !slices.Equal(ws.ChainExes, []string{"C:/Windows/System32/certutil.exe", "C:/Windows/System32/cmd.exe", "C:/Windows/System32/inetsrv/w3wp.exe"}) {
		t.Errorf("chain_exes %q", ws.ChainExes)
	}
	if s.Shells != 2 {
		t.Errorf("shells %d", s.Shells)
	}
}

func TestAliasHome(t *testing.T) {
	alice := HashUser(treeSalt, "alice")
	tests := []struct {
		in   string
		salt []byte
		want string
	}{
		{"/home/alice/bin/x", treeSalt, "/home/" + alice + "/bin/x"},
		{"/home/alice", treeSalt, "/home/" + alice},
		{"/home/alice/x", nil, "/home/~/x"},
		{"/Users/alice/x", treeSalt, "/Users/" + alice + "/x"},
		{"/usr/home/alice/x", treeSalt, "/usr/home/" + alice + "/x"},
		{"/var/home/alice/x", treeSalt, "/var/home/" + alice + "/x"},
		{"/home/", treeSalt, "/home/"},
		{"/homeless/alice", treeSalt, "/homeless/alice"},
		{"/usr/bin/x", treeSalt, "/usr/bin/x"},
		{"C:/Users/alice/x.exe", treeSalt, "C:/Users/" + alice + "/x.exe"},
		{"c:/users/alice/x.exe", nil, "c:/users/~/x.exe"},
		{"C:/Users/Public/x.exe", treeSalt, "C:/Users/Public/x.exe"},
		{"C:/Users/Default User/x.exe", treeSalt, "C:/Users/Default User/x.exe"},
		{"C:/Windows/x.exe", treeSalt, "C:/Windows/x.exe"},
		{"C:/Users", treeSalt, "C:/Users"},
	}
	for _, tt := range tests {
		if got := aliasHome(tt.in, tt.salt); got != tt.want {
			t.Errorf("aliasHome(%q) = %q, want %q", tt.in, got, tt.want)
		}
	}
}

func TestNameNormalization(t *testing.T) {
	for in, want := range map[string]string{
		"php-fpm8.2": "php-fpm", "python3.11": "python", "python3": "python",
		"redis-server": "redis-server", "t-rex": "t-rex", "123": "123", "node_18": "node",
	} {
		if got := stripVersion(in); got != want {
			t.Errorf("stripVersion(%q) = %q, want %q", in, got, want)
		}
	}
	if got := normName("PowerShell.EXE", true); got != "powershell" {
		t.Error(got)
	}
	if got := normName("postgres:", false); got != "postgres" {
		t.Error(got)
	}
	if got := normName("x.exe", false); got != "x.exe" {
		t.Error(got)
	}
	if !isMember(unixShells, "bash5.2") || isMember(unixShells, "bashful") || isMember(unixShells, "") {
		t.Error("isMember")
	}
}

func TestProcessTreeJSONShape(t *testing.T) {
	s := classifyUnix(tree("10 1 nginx /usr/sbin/nginx", "11 10 sh /bin/sh"))
	b, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	var got map[string]any
	if err := json.Unmarshal(b, &got); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"scanned", "shells", "matches"} {
		if _, ok := got[k]; !ok {
			t.Errorf("missing %q in %s", k, b)
		}
	}
	m := got["matches"].([]any)[0].(map[string]any)
	for _, k := range []string{"pattern", "severity", "comm", "exe", "chain", "chain_exes", "user", "pid", "age_s", "count"} {
		if _, ok := m[k]; !ok {
			t.Errorf("missing %q in %s", k, b)
		}
	}
	if strings.Contains(string(b), "key") {
		t.Errorf("internal key leaked: %s", b)
	}
	empty, _ := json.Marshal(classifyUnix(nil))
	if string(empty) != `{"scanned":0,"shells":0,"matches":[]}` {
		t.Errorf("empty %s", empty)
	}
}

package store

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/PatchMon/PatchMon/server-source-code/internal/database"
	"github.com/PatchMon/PatchMon/server-source-code/internal/db"
	"github.com/PatchMon/PatchMon/server-source-code/internal/security"
)

// procTree is a process_tree result with these matches.
func procTree(shells int, matches ...map[string]any) reportOpt {
	if matches == nil {
		matches = []map[string]any{}
	}
	return with(CollectorProcessTree, map[string]any{"scanned": 150, "shells": shells, "truncated": false, "matches": matches}, "")
}

// webShell is a shell started by PHP under nginx. The agent's own key is
// ignored; the server builds "web_shell:sh>php-fpm>nginx".
var webShell = map[string]any{
	"pattern": "web_shell", "severity": "critical", "comm": "sh", "exe": "/usr/bin/dash",
	"chain": []string{"sh", "php-fpm8.2", "nginx", "systemd"}, "chain_exes": []string{"/usr/bin/dash", "/usr/sbin/php-fpm8.2", "/usr/sbin/nginx", "/usr/lib/systemd/systemd"},
	"user": "user_0a1b2c3d", "pid": 4242, "age_s": 30, "count": 1, "key": "agent-chosen-key",
}

var cronCurl = map[string]any{
	"pattern": "cron_downloader", "severity": "warning", "comm": "curl", "exe": "/usr/bin/curl",
	"chain": []string{"curl", "sh", "CRON", "cron"}, "pid": 99, "count": 1,
}

// learnedHost sends a first report, which creates the host's state, and
// then skips the learning window.
func learnedHost(t *testing.T, ctx context.Context, d *database.DB, s *SecurityStore, host, salt string) {
	t.Helper()
	if _, err := s.Ingest(ctx, host, report(salt)); err != nil {
		t.Fatal(err)
	}
	learned(t, d, host)
}

func eventEvidence(t *testing.T, ctx context.Context, d *database.DB, host, key string) (severity string, ev map[string]any) {
	t.Helper()
	var raw []byte
	if err := d.RawQueryRow(ctx, `SELECT severity, evidence FROM host_security_events WHERE host_id = $1 AND condition_key = $2`, host, key).Scan(&severity, &raw); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, &ev); err != nil {
		t.Fatal(err)
	}
	return severity, ev
}

func TestProcessKey(t *testing.T) {
	cases := []struct {
		name string
		m    secProcessMatch
		want string
	}{
		{"web shell stops at the web server", secProcessMatch{Pattern: "web_shell", Chain: []string{"sh", "php-fpm8.2", "nginx", "systemd"}}, "web_shell:sh>php-fpm"},
		{"windows names fold", secProcessMatch{Pattern: "web_shell", Chain: []string{"cmd.exe", "w3wp.exe", "svchost.exe"}}, "web_shell:cmd>w3wp"},
		{"database parent with a suffix", secProcessMatch{Pattern: "db_shell", Chain: []string{"bash", "postgres:", "postmaster"}}, "db_shell:bash>postgres"},
		{"cron downloader", secProcessMatch{Pattern: "cron_downloader", Chain: []string{"curl", "sh", "CRON"}}, "cron_downloader:curl>sh>cron"},
		{"no known parent keeps 4 entries", secProcessMatch{Pattern: "web_shell", Chain: []string{"sh", "a", "b", "c", "d", "e"}}, "web_shell:sh>a>b>c"},
		{"parent past 4 entries is cut", secProcessMatch{Pattern: "web_shell", Chain: []string{"sh", "a", "b", "c", "nginx"}}, "web_shell:sh>a>b>c"},
		{"single entry", secProcessMatch{Pattern: "cron_downloader", Chain: []string{"wget"}}, "cron_downloader:wget"},
		{"miner by path", secProcessMatch{Pattern: "miner_name", Comm: "xmrig", Exe: "/opt/x/xmrig", Chain: []string{"xmrig"}}, "miner_name:/opt/x/xmrig"},
		{"deleted program without a path", secProcessMatch{Pattern: "deleted_exe", Comm: "kworkerd", Chain: []string{"kworkerd"}}, "deleted_exe:kworkerd"},
	}
	for _, c := range cases {
		if got := processKey(c.m); got != c.want {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}

	long := processKey(secProcessMatch{Pattern: "running_from_tmp", Exe: "/tmp/" + strings.Repeat("é", 400), Chain: []string{"x"}})
	other := processKey(secProcessMatch{Pattern: "running_from_tmp", Exe: "/tmp/" + strings.Repeat("é", 400) + "2", Chain: []string{"x"}})
	if len(long) > maxProcessKey || !strings.HasPrefix(long, "running_from_tmp:/tmp/") || long == other {
		t.Fatalf("long keys must be bounded and distinct: %d %q", len(long), long)
	}
	if !json.Valid(raw(long)) || strings.ContainsRune(long, '�') {
		t.Fatal("a bounded key must not split a character")
	}
}

func TestSecurityIngestProcessTreeOpensEvent(t *testing.T) {
	ctx, d, s, host := newIngestHost(t)
	salt := saltID(t, ctx, d, host)
	learnedHost(t, ctx, d, s, host, salt)
	res, err := s.Ingest(ctx, host, report(salt, procTree(1, webShell, cronCurl)))
	if err != nil {
		t.Fatal(err)
	}

	key := "proc:" + host + ":web_shell:sh>php-fpm"
	sev, ev := eventEvidence(t, ctx, d, host, key)
	if sev != "critical" || ev["pattern"] != "web_shell" || ev["key"] != "web_shell:sh>php-fpm" || ev["comm"] != "sh" ||
		ev["exe"] != "/usr/bin/dash" || ev["user"] != "user_0a1b2c3d" || ev["pid"] != float64(4242) {
		t.Fatalf("web shell event %s %v", sev, ev)
	}
	if _, ok := ev["sha256"]; ok {
		t.Fatal("an empty sha256 must be left out")
	}
	if sev, _ := eventEvidence(t, ctx, d, host, "proc:"+host+":cron_downloader:curl>sh>cron"); sev != "warning" {
		t.Fatalf("cron download severity %s", sev)
	}
	if !slices.Contains(factorCodes(t, ctx, d, host), security.CodeSuspiciousProcess) || res.RiskScore == 0 {
		t.Fatalf("factors %v risk %d", factorCodes(t, ctx, d, host), res.RiskScore)
	}
	reps, _ := d.Queries.ListHostSecurityReports(ctx, db.ListHostSecurityReportsParams{HostID: host, Limit: 1})
	var metrics map[string]float64
	_ = json.Unmarshal(reps[0].Metrics, &metrics)
	if metrics["shell_count"] != 1 || metrics["suspicious_procs"] != 2 {
		t.Fatalf("metrics %v", metrics)
	}
	var status map[string]string
	_ = json.Unmarshal(reps[0].CollectorStatus, &status)
	if status[CollectorProcessTree] != "ok" || reps[0].CoverageTotal != 13 || reps[0].CoverageOk != 12 {
		t.Fatalf("coverage %d/%d %v", reps[0].CoverageOk, reps[0].CoverageTotal, status)
	}

	// The same program again repeats the event.
	if _, err := s.Ingest(ctx, host, report(salt, procTree(1, webShell))); err != nil {
		t.Fatal(err)
	}
	if n := openEvents(t, ctx, d, host)[key]; n != 2 {
		t.Fatalf("count %d, want 2", n)
	}
}

func TestSecurityIngestProcessTreeLearning(t *testing.T) {
	ctx, d, s, host := newIngestHost(t)
	salt := saltID(t, ctx, d, host)
	// Calibrating: warnings are learned, critical matches never are.
	if _, err := s.Ingest(ctx, host, report(salt, procTree(0, webShell, cronCurl))); err != nil {
		t.Fatal(err)
	}
	if src := keySource(t, ctx, d, host, "process", "cron_downloader:curl>sh>cron"); src != "learned" {
		t.Fatalf("a warning match while learning must be learned, source %q", src)
	}
	if src := keySource(t, ctx, d, host, "process", "web_shell:sh>php-fpm"); src != "" {
		t.Fatalf("a critical match must never be learned, source %q", src)
	}
	open := openEvents(t, ctx, d, host)
	if _, ok := open["proc:"+host+":web_shell:sh>php-fpm"]; !ok {
		t.Fatalf("a critical match must alert while learning: %v", open)
	}
	if _, ok := open["proc:"+host+":cron_downloader:curl>sh>cron"]; ok {
		t.Fatal("a learned warning must not alert")
	}

	// Once learned, the known key stays quiet.
	learned(t, d, host)
	if _, err := s.Ingest(ctx, host, report(salt, procTree(0, cronCurl))); err != nil {
		t.Fatal(err)
	}
	if _, ok := openEvents(t, ctx, d, host)["proc:"+host+":cron_downloader:curl>sh>cron"]; ok {
		t.Fatal("a known key must not alert")
	}
}

func TestSecurityIngestProcessTreeRejectsBadMatches(t *testing.T) {
	ctx, d, s, host := newIngestHost(t)
	salt := saltID(t, ctx, d, host)
	m := func(change func(map[string]any)) map[string]any {
		c := map[string]any{}
		for k, v := range webShell {
			c[k] = v
		}
		change(c)
		return c
	}
	bad := map[string]map[string]any{
		"unknown pattern":       m(func(c map[string]any) { c["pattern"] = "evil" }),
		"agent shell surge":     m(func(c map[string]any) { c["pattern"] = "shell_surge" }),
		"bad severity":          m(func(c map[string]any) { c["severity"] = "info" }),
		"empty chain":           m(func(c map[string]any) { c["chain"] = []string{} }),
		"long chain":            m(func(c map[string]any) { c["chain"] = []string{"a", "b", "c", "d", "e", "f", "g", "h", "i"} }),
		"empty chain entry":     m(func(c map[string]any) { c["chain"] = []string{"sh", ""} }),
		"relative exe":          m(func(c map[string]any) { c["exe"] = "bin/sh" }),
		"relative chain exe":    m(func(c map[string]any) { c["chain_exes"] = []string{"sh"} }),
		"chain_exes too long":   m(func(c map[string]any) { c["chain_exes"] = []string{"/a", "/b", "/c", "/d", "/e"} }),
		"bad sha256":            m(func(c map[string]any) { c["sha256"] = "xyz" }),
		"plain user name":       m(func(c map[string]any) { c["user"] = "root" }),
		"negative pid":          m(func(c map[string]any) { c["pid"] = -1 }),
		"NUL in comm":           m(func(c map[string]any) { c["comm"] = "s\x00h" }),
		"oversized chain entry": m(func(c map[string]any) { c["chain"] = []string{strings.Repeat("a", maxSecurityString+1)} }),
	}
	for name, match := range bad {
		var verr *SecurityValidationError
		if _, err := s.Ingest(ctx, host, report(salt, procTree(0, match))); !errors.As(err, &verr) {
			t.Errorf("%s: err %v, want a validation error", name, err)
		}
	}
	many := make([]map[string]any, maxProcessMatches+1)
	for i := range many {
		many[i] = webShell
	}
	var verr *SecurityValidationError
	if _, err := s.Ingest(ctx, host, report(salt, procTree(0, many...))); !errors.As(err, &verr) {
		t.Errorf("too many matches: err %v", err)
	}
	if _, err := s.Ingest(ctx, host, report(salt, procTree(-1))); !errors.As(err, &verr) {
		t.Errorf("negative shells: err %v", err)
	}
}

func TestSecurityIngestShellSurge(t *testing.T) {
	ctx, d, s, host := newIngestHost(t)
	salt := saltID(t, ctx, d, host)
	if _, err := s.Ingest(ctx, host, report(salt, procTree(1))); err != nil {
		t.Fatal(err)
	}
	learned(t, d, host)
	st := security.Stats{}
	for range security.WelfordSamples + 10 {
		st = st.Update(1)
	}
	if err := d.Queries.UpsertHostSecurityBaseline(ctx, db.UpsertHostSecurityBaselineParams{
		HostID: host, Metric: "shell_count", N: int32(st.N), Mean: st.Mean, M2: st.M2, EwmaMean: st.EWMAMean, EwmaVar: st.EWMAVar,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Ingest(ctx, host, report(salt, procTree(3))); err != nil {
		t.Fatal(err)
	}
	key := "proc:" + host + ":" + security.ShellSurgeKey
	if _, ok := openEvents(t, ctx, d, host)[key]; ok {
		t.Fatal("3 shells is not a surge")
	}
	if _, err := s.Ingest(ctx, host, report(salt, procTree(12))); err != nil {
		t.Fatal(err)
	}
	sev, ev := eventEvidence(t, ctx, d, host, key)
	if sev != "warning" || ev["pattern"] != "shell_surge" || ev["key"] != security.ShellSurgeKey || ev["count"] != float64(12) {
		t.Fatalf("surge event %s %v", sev, ev)
	}
	ov := overview(t, ctx, s, host)
	for _, e := range ov.Events {
		if e.Type == "suspicious_process" && e.Acceptable {
			t.Fatal("a shell surge must not be acceptable")
		}
	}
}

func TestSecurityIngestProcessTreeLateCollector(t *testing.T) {
	ctx, d, s, host := newIngestHost(t)
	salt := saltID(t, ctx, d, host)
	learnedHost(t, ctx, d, s, host, salt)
	// An older agent does not know process_tree and sends nothing for it.
	if _, err := s.Ingest(ctx, host, report(salt)); err != nil {
		t.Fatal(err)
	}
	ov := overview(t, ctx, s, host)
	c := ov.Latest.Checks[CollectorProcessTree]
	if c.Status != security.CollectorUnsupported || c.Reason != "update the PatchMon agent to use this check" {
		t.Fatalf("late check: %+v", c)
	}
	if slices.Contains(factorCodes(t, ctx, d, host), security.CodeCoverageGap) {
		t.Fatal("a check the agent is too old for is not a coverage gap")
	}
}

func TestSecurityIngestProcessTreeDisabledResolves(t *testing.T) {
	ctx, d, s, host := newIngestHost(t)
	salt := saltID(t, ctx, d, host)
	learnedHost(t, ctx, d, s, host, salt)
	if _, err := s.Ingest(ctx, host, report(salt, procTree(0, webShell))); err != nil {
		t.Fatal(err)
	}
	key := "proc:" + host + ":web_shell:sh>php-fpm"

	// Not seen for two hours: a one-shot event stays open for a day.
	age(t, ctx, d, host, key, "2 hours")
	if _, err := s.Ingest(ctx, host, report(salt, procTree(0))); err != nil {
		t.Fatal(err)
	}
	if !isOpen(t, ctx, d, host, key) {
		t.Fatal("a suspicious program must stay open for a day")
	}

	all := map[string]bool{}
	for _, c := range SecurityCollectors {
		all[c] = c != CollectorProcessTree
	}
	if err := s.UpdateSettings(ctx, host, SecuritySettings{Enabled: true, Collectors: all}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Ingest(ctx, host, report(salt)); err != nil {
		t.Fatal(err)
	}
	if isOpen(t, ctx, d, host, key) {
		t.Fatal("turning the check off must resolve its events at once")
	}
}

func TestSecurityAcceptSuspiciousProcess(t *testing.T) {
	ctx, d, s, host := newIngestHost(t)
	salt := saltID(t, ctx, d, host)
	learnedHost(t, ctx, d, s, host, salt)
	if _, err := s.Ingest(ctx, host, report(salt, procTree(0, webShell))); err != nil {
		t.Fatal(err)
	}
	ov := overview(t, ctx, s, host)
	id := eventID(t, ov, "suspicious_process")
	for _, e := range ov.Events {
		if e.ID == id && !e.Acceptable {
			t.Fatal("a suspicious program must be acceptable")
		}
	}
	res, err := s.AcceptEvent(ctx, host, id, "")
	if err != nil {
		t.Fatal(err)
	}
	if res.Kind != "process" || res.Key != "web_shell:sh>php-fpm" || res.Resolved != 1 {
		t.Fatalf("accept: %+v", res)
	}
	if src := keySource(t, ctx, d, host, "process", "web_shell:sh>php-fpm"); src != "accepted" {
		t.Fatalf("source %q", src)
	}
	if _, err := s.Ingest(ctx, host, report(salt, procTree(0, webShell))); err != nil {
		t.Fatal(err)
	}
	if isOpen(t, ctx, d, host, "proc:"+host+":web_shell:sh>php-fpm") {
		t.Fatal("an accepted program must stay quiet")
	}

	for _, action := range []string{SecurityKeyPin, SecurityKeyUnpin, SecurityKeyRemove} {
		if err := s.ChangeBaselineKey(ctx, host, "process", "web_shell:sh>php-fpm", action, ""); err != nil {
			t.Fatalf("%s: %v", action, err)
		}
	}
	if src := keySource(t, ctx, d, host, "process", "web_shell:sh>php-fpm"); src != "" {
		t.Fatalf("removed key still there: %q", src)
	}
}

func TestBaselineEntrySuspiciousProcessRefusals(t *testing.T) {
	cases := map[string]string{
		"shell surge":       `{"pattern":"shell_surge","key":"shell_surge:count"}`,
		"unknown pattern":   `{"pattern":"evil","key":"evil:x"}`,
		"key of a pattern":  `{"pattern":"web_shell","key":"miner_name:/tmp/x"}`,
		"empty signature":   `{"pattern":"web_shell","key":"web_shell:"}`,
		"missing key":       `{"pattern":"web_shell"}`,
		"oversized key":     `{"pattern":"web_shell","key":"web_shell:` + strings.Repeat("a", maxProcessKey) + `"}`,
		"not json evidence": `{`,
	}
	for name, ev := range cases {
		if _, _, err := baselineEntry(db.HostSecurityEvent{Type: "suspicious_process", Evidence: []byte(ev)}); !errors.Is(err, ErrSecurityNotAcceptable) {
			t.Errorf("%s: err %v", name, err)
		}
	}
	if acceptableEvent("suspicious_process", []byte(`{"pattern":"shell_surge"}`)) || !acceptableEvent("suspicious_process", []byte(`{"pattern":"deleted_exe"}`)) {
		t.Fatal("acceptableEvent for suspicious_process")
	}
}

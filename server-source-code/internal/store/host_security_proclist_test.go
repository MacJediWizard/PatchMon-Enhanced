package store

import (
	"context"
	"encoding/json"
	"errors"
	"math"
	"strings"
	"testing"

	"github.com/PatchMon/PatchMon/server-source-code/internal/database"
)

func TestValidateProcList(t *testing.T) {
	good := secProcEntry{PID: 10, PPID: 1, Comm: "nginx", Exe: "/usr/sbin/nginx", User: "user_0a1b2c3d", RSSMB: 12, Threads: 4, FDs: 9, AgeS: 60, State: "S"}
	mod := func(f func(*secProcEntry)) secProcEntry {
		e := good
		e.PID = 20
		f(&e)
		return e
	}
	bad := map[string]secProcEntry{
		"zero pid":       mod(func(e *secProcEntry) { e.PID = 0 }),
		"huge pid":       mod(func(e *secProcEntry) { e.PID = math.MaxInt32 + 1 }),
		"negative ppid":  mod(func(e *secProcEntry) { e.PPID = -1 }),
		"negative rss":   mod(func(e *secProcEntry) { e.RSSMB = -1 }),
		"negative fds":   mod(func(e *secProcEntry) { e.FDs = -1 }),
		"negative age":   mod(func(e *secProcEntry) { e.AgeS = -1 }),
		"NUL in comm":    mod(func(e *secProcEntry) { e.Comm = "a\x00b" }),
		"relative exe":   mod(func(e *secProcEntry) { e.Exe = "bin/x" }),
		"plain user":     mod(func(e *secProcEntry) { e.User = "alice" }),
		"bad state":      mod(func(e *secProcEntry) { e.State = "running" }),
		"duplicate pid":  good,
		"negative thrds": mod(func(e *secProcEntry) { e.Threads = -1 }),
	}
	for name, e := range bad {
		out, dropped, err := validateProcList([]secProcEntry{good, e})
		if err != nil || dropped != 1 || len(out) != 1 || out[0].PID != 10 {
			t.Errorf("%s: out %+v dropped %d err %v", name, out, dropped, err)
		}
	}
	capped := mod(func(e *secProcEntry) {
		e.Comm = "a" + strings.Repeat("é", 200)
		e.Exe = "/" + strings.Repeat("x", maxSecurityProcExe)
		e.RSSMB = 1 << 40
		e.State = ""
		e.User = ""
	})
	out, dropped, err := validateProcList([]secProcEntry{capped, mod(func(e *secProcEntry) { e.PID, e.Exe = 30, "C:/Windows/x.exe" })})
	if err != nil || dropped != 0 || len(out) != 2 {
		t.Fatalf("capped: %+v %d %v", out, dropped, err)
	}
	if c := out[0]; len(c.Comm) != maxSecurityProcComm-1 || strings.ContainsRune(c.Comm, '\uFFFD') || c.Exe != "" || c.RSSMB != maxSecurityProcRSSMB {
		t.Errorf("caps not applied: comm %d bytes, exe %q, rss %d", len(c.Comm), c.Exe, c.RSSMB)
	}
	if out[1].Exe != "C:/Windows/x.exe" {
		t.Errorf("drive path dropped: %+v", out[1])
	}

	full := make([]secProcEntry, maxSecurityProcList+1)
	for i := range full {
		full[i] = good
		full[i].PID = int64(i + 1)
	}
	if _, _, err := validateProcList(full[:maxSecurityProcList]); err != nil {
		t.Errorf("a list at the cap rejected: %v", err)
	}
	var verr *SecurityValidationError
	if _, _, err := validateProcList(full); !errors.As(err, &verr) {
		t.Errorf("a list over the cap: err %v, want a validation error", err)
	}
	if v, err := processListView(&secProcessData{}); v != nil || err != nil {
		t.Errorf("no list must give nil: %+v %v", v, err)
	}
}

// procListEntry is one process_list entry as an agent sends it.
func procListEntry(pid, ppid int, comm string) map[string]any {
	return map[string]any{"pid": pid, "ppid": ppid, "comm": comm, "exe": "/usr/bin/" + comm, "user": "user_0a1b2c3d", "rss_mb": 40, "threads": 2, "fds": 8, "age_s": 300, "state": "S"}
}

func procsWithList(list ...map[string]any) reportOpt {
	return with(CollectorProcesses, map[string]any{"total": 150, "zombies": 0, "high_fd": []any{}, "list": list, "list_truncated": true}, "")
}

func latestDetailRaw(t *testing.T, ctx context.Context, d *database.DB, host string) map[string]json.RawMessage {
	t.Helper()
	st, err := d.Queries.GetHostSecurityState(ctx, host)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]json.RawMessage{}
	if len(st.LatestDetail) > 0 {
		if err := json.Unmarshal(st.LatestDetail, &out); err != nil {
			t.Fatal(err)
		}
	}
	return out
}

func TestSecurityIngestProcessList(t *testing.T) {
	ctx, d, s, host := newIngestHost(t)

	// No report yet.
	got, err := s.ProcessList(ctx, host)
	if err != nil || got.Available || got.Reason != procListReasonNoReport || got.CollectedAt != nil || got.Processes == nil {
		t.Fatalf("before any report: %+v %v", got, err)
	}

	salt := saltID(t, ctx, d, host)
	bad := procListEntry(99, 1, "bad")
	bad["user"] = "alice" // not hashed: dropped, the report still accepted
	mustIngest(t, ctx, s, host, report(salt, procsWithList(procListEntry(1, 0, "systemd"), procListEntry(200, 1, "nginx"), bad)))

	got, err = s.ProcessList(ctx, host)
	if err != nil || !got.Available || got.Reason != "" || got.Total != 150 || !got.Truncated || got.Dropped != 1 ||
		len(got.Processes) != 2 || got.Processes[1] != (SecurityProcEntryView{PID: 200, PPID: 1, Comm: "nginx", Exe: "/usr/bin/nginx",
		User: "user_0a1b2c3d", RSSMB: 40, Threads: 2, FDs: 8, AgeS: 300, State: "S"}) || got.CollectedAt == nil {
		t.Fatalf("process list %+v %v", got, err)
	}
	if _, ok := latestDetailRaw(t, ctx, d, host)["process_list"]; !ok {
		t.Fatal("process_list not stored in the latest detail")
	}
	// The overview and the history snapshot keep counts only.
	b, _ := json.Marshal(overview(t, ctx, s, host))
	if strings.Contains(string(b), "process_list") || strings.Contains(string(b), `"nginx"`) {
		t.Errorf("the overview carries the process list: %s", b)
	}
	var stripped bool
	if err := d.RawQueryRow(ctx, `SELECT NOT (detail->'latest' ? 'process_list') AND detail->'latest'->'processes' IS NOT NULL
		FROM host_security_report_details WHERE host_id = $1 ORDER BY received_at DESC LIMIT 1`, host).Scan(&stripped); err != nil || !stripped {
		t.Fatalf("snapshot still carries the process list: %v %v", stripped, err)
	}
	h, err := s.History(ctx, host, nil, 1)
	if err != nil || len(h.Reports) != 1 || !h.Reports[0].HasDetail {
		t.Fatalf("history %+v %v", h, err)
	}

	// The processes check fails: the list goes with it.
	failing := report(salt)
	failing.Collectors[CollectorProcesses] = SecurityCollectorResult{Status: "error", Reason: "proc is not mounted"}
	mustIngest(t, ctx, s, host, failing)
	if got, err = s.ProcessList(ctx, host); err != nil || got.Available || got.Reason != procListReasonOff || len(got.Processes) != 0 {
		t.Fatalf("failing check: %+v %v", got, err)
	}
	if _, ok := latestDetailRaw(t, ctx, d, host)["process_list"]; ok {
		t.Fatal("process_list kept after the check failed")
	}

	// A downgraded agent sends processes without a list: the old one is cleared.
	mustIngest(t, ctx, s, host, report(salt, procsWithList(procListEntry(1, 0, "systemd"))))
	if got, _ = s.ProcessList(ctx, host); !got.Available || len(got.Processes) != 1 {
		t.Fatalf("list not back: %+v", got)
	}
	mustIngest(t, ctx, s, host, report(salt))
	if got, err = s.ProcessList(ctx, host); err != nil || got.Available || got.Reason != procListReasonUpdate || len(got.Processes) != 0 {
		t.Fatalf("after a downgrade: %+v %v", got, err)
	}
	if _, ok := latestDetailRaw(t, ctx, d, host)["process_list"]; ok {
		t.Fatal("a report without a list kept the old one")
	}
	if got.Reason != securityLateCollectors[CollectorProcessTree] {
		t.Errorf("reason %q must match the other checks an older agent lacks", got.Reason)
	}

	// Over the cap: the whole report is rejected, as for the other lists.
	long := make([]map[string]any, maxSecurityProcList+1)
	for i := range long {
		long[i] = procListEntry(i+1, 0, "x")
	}
	var verr *SecurityValidationError
	if _, err := s.Ingest(ctx, host, report(salt, procsWithList(long...))); !errors.As(err, &verr) {
		t.Errorf("over-cap list: err %v, want a validation error", err)
	}
}

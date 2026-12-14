package store

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/PatchMon/PatchMon/server-source-code/internal/db"
	"github.com/PatchMon/PatchMon/server-source-code/internal/pgtime"
)

func TestFileState(t *testing.T) {
	long := "/etc/systemd/system/" + strings.Repeat("x", maxProcessKey) + ".service"
	keys := map[string]string{
		"/etc/pinned@" + sha('a'):              "pinned",
		"/etc/accepted@" + sha('a'):            "accepted",
		"/etc/learned@" + sha('a'):             "learned",
		boundProcessKey(long + "@" + sha('a')): "learned",
	}
	cases := []struct {
		name, kind, path, sha, mode string
		open                        fileEvents
		state, eventID              string
	}{
		{"pinned", "config", "/etc/pinned", sha('a'), "0644", fileEvents{}, FileStatePinned, ""},
		{"accepted", "config", "/etc/accepted", sha('a'), "0644", fileEvents{}, FileStateAccepted, ""},
		{"learned", "config", "/etc/learned", sha('a'), "", fileEvents{}, FileStateLearned, ""},
		{"other content is not in the baseline", "config", "/etc/learned", sha('b'), "0644", fileEvents{}, FileStateNew, ""},
		{"no key", "config", "/etc/none", sha('a'), "0644", fileEvents{}, FileStateNew, ""},
		{"a content change beats the baseline", "config", "/etc/pinned", sha('a'), "0644", fileEvents{changed: "e1"}, FileStateChanged, "e1"},
		{"a content change beats a permission change", "config", "/etc/x", sha('a'), "0644", fileEvents{changed: "e1", permChanged: "e2"}, FileStateChanged, "e1"},
		{"a permission change", "config", "/etc/learned", sha('a'), "0640", fileEvents{permChanged: "e2"}, FileStatePermChanged, "e2"},
		{"anyone can edit beats everything", "config", "/etc/pinned", sha('a'), "0666", fileEvents{worldWritable: "e3", changed: "e1"}, FileStateWorldWritable, "e3"},
		{"anyone can edit a unit, no event", "unit", "/etc/systemd/system/a.service", sha('a'), "0646", fileEvents{}, FileStateWorldWritable, ""},
		{"a unit change", "unit", "/etc/systemd/system/a.service", sha('a'), "0644", fileEvents{changed: "e4"}, FileStateChanged, "e4"},
		{"a long unit path uses the bounded key", "unit", long, sha('a'), "0644", fileEvents{}, FileStateLearned, ""},
		{"a bad mode is not world writable", "config", "/etc/learned", sha('a'), "rw-", fileEvents{}, FileStateLearned, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			state, id := fileState(c.kind, c.path, c.sha, c.mode, keys, c.open)
			if state != c.state || id != c.eventID {
				t.Fatalf("got %s %q, want %s %q", state, id, c.state, c.eventID)
			}
		})
	}
}

func TestOpenFileEvents(t *testing.T) {
	ev := func(id, typ, evidence string) db.ListOpenHostSecurityEventsOfTypesRow {
		return db.ListOpenHostSecurityEventsOfTypesRow{ID: id, Type: typ, Evidence: []byte(evidence)}
	}
	got := openFileEvents([]db.ListOpenHostSecurityEventsOfTypesRow{
		ev("d1", "config_drift", `{"path":"/etc/a"}`),
		ev("d2", "config_drift", `{"path":"/etc/a"}`), // newer wins
		ev("w1", "config_world_writable", `{"path":"/etc/a"}`),
		ev("p1", "config_perm_change", `{"path":"/etc/a"}`),
		ev("p2", "config_perm_change", `{"path":"/etc/systemd/system/a.service","kind":"unit"}`),
		ev("u1", "unit_change", `{"path":"/etc/systemd/system/a.service"}`),
		ev("x1", "config_drift", `{}`),
		ev("x2", "config_drift", `not json`),
	})
	if c := got[fileEventKey("config", "/etc/a")]; c != (fileEvents{worldWritable: "w1", changed: "d2", permChanged: "p1"}) {
		t.Fatalf("config %+v", c)
	}
	if u := got[fileEventKey("unit", "/etc/systemd/system/a.service")]; u != (fileEvents{changed: "u1", permChanged: "p2"}) {
		t.Fatalf("unit %+v", u)
	}
	if len(got) != 2 {
		t.Fatalf("entries %v", got)
	}
}

func TestSecurityFilesStateAndPackage(t *testing.T) {
	ctx, d, s, host := newIngestHost(t)
	salt := saltID(t, ctx, d, host)
	unit := unitEntry("/etc/systemd/system/app.service", sha('c'), "app-pkg", nil)
	mustIngest(t, ctx, s, host, report(salt, cfg(testSHA, "0644", "root:root", "2026-12-01T10:00:00Z"), withUnits("h-u1", unit)))
	learned(t, d, host)
	files, err := s.Files(ctx, host)
	if err != nil {
		t.Fatal(err)
	}
	byPath := map[string]SecurityFileView{}
	for _, f := range files {
		byPath[f.Path] = f
	}
	c, u := byPath["/etc/ssh/sshd_config"], byPath["/etc/systemd/system/app.service"]
	if len(files) != 2 || c.Pkg != "openssh-server" || c.State != FileStateLearned || c.EventID != "" ||
		u.Kind != "unit" || u.Pkg != "app-pkg" || u.State != FileStateLearned {
		t.Fatalf("files %+v", files)
	}

	// The content moves: changed, with the drift event.
	mustIngest(t, ctx, s, host, report(salt, cfg(sha('d'), "0644", "root:root", "2026-12-02T10:00:00Z"), withUnits("h-u1", unit)))
	drift := openOfType(t, ctx, d, host, "config_drift")
	if len(drift) != 1 {
		t.Fatalf("drift events %+v", drift)
	}
	if files, err = s.Files(ctx, host); err != nil {
		t.Fatal(err)
	}
	for _, f := range files {
		if f.Path == "/etc/ssh/sshd_config" && (f.State != FileStateChanged || f.EventID != drift[0].ID || f.SHA256 != sha('d')) {
			t.Fatalf("after drift %+v", f)
		}
	}
	b, _ := json.Marshal(files[0])
	if !strings.Contains(string(b), `"pkg":`) || !strings.Contains(string(b), `"state":`) {
		t.Fatalf("json %s", b)
	}
}

func TestListenerStates(t *testing.T) {
	row := func(proto, addr string, port int32, proc string) db.ListHostSecurityListenersRow {
		return db.ListHostSecurityListenersRow{Proto: proto, Addr: addr, Port: port, Proc: proc, Pkg: proc + "-pkg"}
	}
	rows := []db.ListHostSecurityListenersRow{
		row("tcp", "0.0.0.0", 22, "sshd"),           // learned, fixed: expected
		row("udp", "0.0.0.0", 40000, "chronyd"),     // program key: known, never expected
		row("tcp", "0.0.0.0", 8080, "app"),          // open new_listener
		row("tcp", "0.0.0.0", 9000, "other"),        // not in the baseline
		row("udp", "0.0.0.0", 50000, "docker-prox"), // Docker publishes it: keeps its number
		row("tcp", "127.0.0.1", 41000, "java"),      // learned by number before program keys
	}
	sources := map[string]string{
		"tcp:22": "learned", "udp:ephemeral:chronyd": "learned", "udp:50000": "accepted",
		"tcp:41000": "learned", "tcp:443": "pinned", "tcp:25": "learned", "tcp:8080": "learned",
	}
	misses := map[string]listenerMiss{
		"tcp:443": {N: 3, Proc: "nginx"}, "tcp:25": {N: 1, Proc: "master"},
		"udp:ephemeral:x": {N: 5}, "tcp:9000": {N: 0},
	}
	open := map[string]string{"lst:h1:tcp:8080": "ev-new", "lmiss:h1:tcp:443": "ev-miss", "lmiss:h1:tcp:25": "ev-early"}
	got, missing := listenerStates("h1", rows, sources, false, misses, map[string]bool{"udp:50000": true}, open)
	want := []struct{ key, source, state, eventID string }{
		{"tcp:22", "learned", ListenerStateExpected, ""},
		{"udp:ephemeral:chronyd", "learned", ListenerStateKnown, ""},
		{"tcp:8080", "learned", ListenerStateNew, "ev-new"},
		{"tcp:9000", "", ListenerStateNew, ""},
		{"udp:50000", "accepted", ListenerStateKnown, ""}, // random range: not expected
		{"tcp:ephemeral:java", "learned", ListenerStateKnown, ""},
	}
	if len(got) != len(want) {
		t.Fatalf("listeners %+v", got)
	}
	for i, w := range want {
		g := got[i]
		if g.Key != w.key || g.Source != w.source || g.State != w.state || g.EventID != w.eventID || g.Pkg != g.Proc+"-pkg" || g.LibPkgs == nil {
			t.Fatalf("listener %d: got %+v, want %+v", i, g, w)
		}
	}
	if len(missing) != 2 {
		t.Fatalf("missing %+v", missing)
	}
	if m := missing[0]; m.Key != "tcp:25" || m.Port != 25 || m.Proto != "tcp" || m.Proc != "master" || m.Misses != 1 ||
		m.State != ListenerStatePending || m.EventID != "" {
		t.Fatalf("pending %+v", m)
	}
	if m := missing[1]; m.Key != "tcp:443" || m.Port != 443 || m.Proc != "nginx" || m.Misses != 3 ||
		m.State != ListenerStateMissing || m.EventID != "ev-miss" {
		t.Fatalf("missing %+v", m)
	}

	// While learning, a learned port is only known.
	got, _ = listenerStates("h1", rows[:1], sources, true, nil, nil, nil)
	if got[0].State != ListenerStateKnown {
		t.Fatalf("learning %+v", got[0])
	}
}

func TestSecurityListenersView(t *testing.T) {
	ctx, d, s, host := newIngestHost(t)
	empty, err := s.Listeners(ctx, host)
	if err != nil {
		t.Fatal(err)
	}
	if len(empty.Listeners) != 0 || len(empty.Missing) != 0 || empty.MissingAfter != listenerMissingReports || !empty.Learning {
		t.Fatalf("before any report %+v", empty)
	}
	if b, _ := json.Marshal(empty); !strings.Contains(string(b), `"listeners":[]`) || !strings.Contains(string(b), `"missing":[]`) {
		t.Fatalf("json %s", b)
	}

	salt := saltID(t, ctx, d, host)
	mustIngest(t, ctx, s, host, report(salt, withListeners("h-1", lst("tcp", "0.0.0.0", 22, "sshd"), lst("tcp", "0.0.0.0", 25, "master"))))
	learned(t, d, host)
	mustIngest(t, ctx, s, host, report(salt, withListeners("h-2", lst("tcp", "0.0.0.0", 22, "sshd"), lst("tcp", "0.0.0.0", 8080, "app"))))
	v, err := s.Listeners(ctx, host)
	if err != nil {
		t.Fatal(err)
	}
	newEv := openOfType(t, ctx, d, host, "new_listener")
	if len(newEv) != 1 {
		t.Fatalf("new_listener %+v", newEv)
	}
	states := map[string]SecurityListenerView{}
	for _, l := range v.Listeners {
		states[l.Key] = l
	}
	if v.Learning || len(v.Listeners) != 2 || states["tcp:22"].State != ListenerStateExpected ||
		states["tcp:8080"].State != ListenerStateNew || states["tcp:8080"].EventID != newEv[0].ID || states["tcp:8080"].Proc != "app" {
		t.Fatalf("listeners %+v", v)
	}
	if len(v.Missing) != 1 || v.Missing[0].Key != "tcp:25" || v.Missing[0].State != ListenerStatePending || v.Missing[0].Proc != "master" {
		t.Fatalf("missing %+v", v.Missing)
	}
}

func TestSecurityAuditTimeline(t *testing.T) {
	ctx, d, s, host := newIngestHost(t)
	now := time.Now().UTC().Truncate(time.Millisecond)
	ins := func(id string, ago time.Duration, metrics string) {
		t.Helper()
		run(t, d, `INSERT INTO host_security_reports (id, host_id, collected_at, schema_version, posture, metrics)
			VALUES ($1, $2, $3, 1, 'HEALTHY', $4::jsonb)`, id, host, pgtime.From(now.Add(-ago)), metrics)
	}
	ins(host+"-old", 30*time.Hour, `{"privesc_count":9}`)
	ins(host+"-b", 2*time.Hour, `{"privesc_count":0,"su_count":1,"file_access_count":2,"perm_change_count":3,"tmp_exec_count":4,"mac_denials_total":5}`)
	ins(host+"-a", 3*time.Hour, `{"privesc_count":2,"listener_count":7}`)
	ins(host+"-c", time.Hour, `{}`)

	tl, err := s.AuditTimeline(ctx, host, DefaultAuditTimelineHours, now)
	if err != nil {
		t.Fatal(err)
	}
	if tl.Hours != 24 || tl.Truncated || len(tl.Points) != 3 {
		t.Fatalf("timeline %+v", tl)
	}
	a, b, c := tl.Points[0], tl.Points[1], tl.Points[2]
	if a.ReportID != host+"-a" || b.ReportID != host+"-b" || c.ReportID != host+"-c" || !a.At.Equal(now.Add(-3*time.Hour)) {
		t.Fatalf("order %+v", tl.Points)
	}
	if a.Privesc == nil || *a.Privesc != 2 || a.Su != nil || a.FileAccess != nil || a.PermChanges != nil || a.TmpExec != nil || a.Denials != nil {
		t.Fatalf("a %+v", a)
	}
	if b.Privesc == nil || *b.Privesc != 0 || *b.Su != 1 || *b.FileAccess != 2 || *b.PermChanges != 3 || *b.TmpExec != 4 || *b.Denials != 5 {
		t.Fatalf("b %+v", b)
	}
	if c.Privesc != nil || c.Denials != nil {
		t.Fatalf("c %+v", c)
	}
	js, _ := json.Marshal(a)
	if !strings.Contains(string(js), `"su":null`) || !strings.Contains(string(js), `"privesc":2`) {
		t.Fatalf("json %s", js)
	}

	// A longer window takes in the old report; hours are clamped.
	if tl, err = s.AuditTimeline(ctx, host, 48, now); err != nil || len(tl.Points) != 4 || tl.Points[0].ReportID != host+"-old" {
		t.Fatalf("48h %+v %v", tl, err)
	}
	if tl, err = s.AuditTimeline(ctx, host, 0, now); err != nil || tl.Hours != 1 || len(tl.Points) != 1 {
		t.Fatalf("clamped %+v %v", tl, err)
	}
}

func TestSecurityAuditTimelineTruncated(t *testing.T) {
	ctx, d, s, host := newIngestHost(t)
	now := time.Now().UTC().Truncate(time.Millisecond)
	run(t, d, `INSERT INTO host_security_reports (id, host_id, collected_at, schema_version, posture, metrics)
		SELECT $1 || '-' || g, $1, $2::timestamp - make_interval(secs => g), 1, 'HEALTHY', jsonb_build_object('privesc_count', g)
		FROM generate_series(1, $3::int) g`, host, pgtime.From(now), MaxAuditTimelinePoints+5)
	tl, err := s.AuditTimeline(ctx, host, 24, now)
	if err != nil {
		t.Fatal(err)
	}
	if !tl.Truncated || len(tl.Points) != MaxAuditTimelinePoints {
		t.Fatalf("truncated %v, %d points", tl.Truncated, len(tl.Points))
	}
	// The newest are kept, oldest first.
	first, last := tl.Points[0], tl.Points[len(tl.Points)-1]
	if *first.Privesc != MaxAuditTimelinePoints || *last.Privesc != 1 {
		t.Fatalf("first %d, last %d", *first.Privesc, *last.Privesc)
	}
}

func TestSecurityIngestTmpExecCount(t *testing.T) {
	ctx, d, s, host := newIngestHost(t)
	salt := saltID(t, ctx, d, host)
	execs := map[string]any{"execs": []map[string]any{
		{"path": "/tmp/a", "sha256": sha('b'), "user": "user_1"},
		{"path": "/tmp/b", "sha256": "", "user": "user_1"},
	}}
	at := func(ago time.Duration) reportOpt {
		return func(r *SecurityReport) { r.CollectedAt = time.Now().UTC().Add(-ago) }
	}
	mustIngest(t, ctx, s, host, report(salt, with(CollectorTmpExec, execs, ""), at(2*time.Minute)))
	mustIngest(t, ctx, s, host, report(salt, at(time.Minute)))
	tl, err := s.AuditTimeline(ctx, host, 1, time.Now().Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if len(tl.Points) != 2 || tl.Points[0].TmpExec == nil || *tl.Points[0].TmpExec != 2 || tl.Points[1].TmpExec == nil || *tl.Points[1].TmpExec != 0 {
		t.Fatalf("points %+v", tl.Points)
	}
	if p := tl.Points[0]; p.Privesc == nil || *p.Privesc != 2 {
		t.Fatalf("privesc %+v", p)
	}
}

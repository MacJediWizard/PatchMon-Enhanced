package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/PatchMon/PatchMon/server-source-code/internal/database"
	"github.com/PatchMon/PatchMon/server-source-code/internal/db"
	"github.com/PatchMon/PatchMon/server-source-code/internal/pgtest"
	"github.com/PatchMon/PatchMon/server-source-code/internal/pgtime"
	"github.com/PatchMon/PatchMon/server-source-code/internal/security"
	"github.com/google/uuid"
)

const testSHA = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

func sha(c byte) string { return strings.Repeat(string(c), 64) }

// newIngestHost creates a host with every collector enabled.
func newIngestHost(t *testing.T) (context.Context, *database.DB, *SecurityStore, string) {
	t.Helper()
	ctx := context.Background()
	d := pgtest.Open(t)
	id := "sec-" + uuid.NewString()
	if _, err := d.Exec(ctx, `INSERT INTO hosts (id, friendly_name, os_type, os_version, updated_at, api_id, api_key)
		VALUES ($1, $1, 'linux', '1', now(), $1, $1)`, id); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(ctx, `DELETE FROM hosts WHERE id = $1`, id) })
	s := NewSecurityStore(d)
	all := map[string]bool{}
	for _, c := range SecurityCollectors {
		all[c] = true
	}
	if err := s.UpdateSettings(ctx, id, SecuritySettings{Enabled: true, Collectors: all}); err != nil {
		t.Fatal(err)
	}
	return ctx, d, s, id
}

// learned skips the learning window so new keys score.
func learned(t *testing.T, d *database.DB, host string) {
	t.Helper()
	if _, err := d.Exec(context.Background(), `UPDATE host_security_state SET sample_count = 60 WHERE host_id = $1`, host); err != nil {
		t.Fatal(err)
	}
}

func raw(v any) json.RawMessage {
	b, _ := json.Marshal(v)
	return b
}

type reportOpt func(*SecurityReport)

func report(saltID string, opts ...reportOpt) *SecurityReport {
	r := &SecurityReport{
		Schema: 1, CollectedAt: time.Now().UTC(), SaltID: saltID,
		Collectors: map[string]SecurityCollectorResult{},
	}
	ok := func(data any, hash string) SecurityCollectorResult {
		return SecurityCollectorResult{Status: "ok", Hash: hash, Data: raw(data)}
	}
	r.Collectors[CollectorAuth] = ok(map[string]any{"failures": 0, "successes": 1,
		"by_source": []map[string]any{{"ip": "10.0.0.5", "failures": 0, "successes": 1}}}, "")
	r.Collectors[CollectorPrivesc] = ok(map[string]any{"count": 2}, "")
	r.Collectors[CollectorFileAccess] = ok(map[string]any{"hits": []any{}, "local_pkgs": false}, "")
	r.Collectors[CollectorTmpExec] = ok(map[string]any{"execs": []any{}}, "")
	r.Collectors[CollectorListeners] = ok([]map[string]any{
		{"proto": "tcp", "addr": "0.0.0.0", "port": 22, "proc": "sshd", "pkg": "openssh-server"},
	}, "h-lst-1")
	r.Collectors[CollectorConfigs] = ok([]map[string]any{
		{"path": "/etc/ssh/sshd_config", "sha256": testSHA, "pkg": "openssh-server"},
	}, "h-cfg-1")
	r.Collectors[CollectorProcesses] = ok(map[string]any{"total": 120, "zombies": 0, "high_fd": []any{}}, "")
	r.Collectors[CollectorSSHKeys] = ok(map[string]any{"files": []any{}}, "")
	r.Collectors[CollectorSystemdUnits] = ok(map[string]any{"units": []any{}}, "")
	r.Collectors[CollectorKernelModules] = ok(map[string]any{"modules": []any{}}, "")
	r.Collectors[CollectorSetuid] = ok(map[string]any{"files": []any{}}, "")
	for _, o := range opts {
		o(r)
	}
	return r
}

func with(name string, data any, hash string) reportOpt {
	return func(r *SecurityReport) {
		r.Collectors[name] = SecurityCollectorResult{Status: "ok", Hash: hash, Data: raw(data)}
	}
}

// pkgWrote is a file_access result showing a process a package manager
// started writing path: the proof PAM and sshd_config need before a
// package change is taken into the baseline.
func pkgWrote(path string) reportOpt {
	return with(CollectorFileAccess, map[string]any{"hits": []map[string]any{
		{"path": path, "exe": "/usr/bin/perl", "op": "write", "count": 1, "pkg_op": true},
	}, "local_pkgs": false}, "")
}

func saltID(t *testing.T, ctx context.Context, d *database.DB, host string) string {
	t.Helper()
	s, err := d.Queries.GetHostSecuritySalt(ctx, host)
	if err != nil {
		t.Fatal(err)
	}
	return s.SaltID
}

func factorCodes(t *testing.T, ctx context.Context, d *database.DB, host string) []string {
	t.Helper()
	st, err := d.Queries.GetHostSecurityState(ctx, host)
	if err != nil {
		t.Fatal(err)
	}
	var fs []security.Factor
	if err := json.Unmarshal(st.LastFactors, &fs); err != nil {
		t.Fatal(err)
	}
	out := []string{}
	for _, f := range fs {
		out = append(out, f.Code)
	}
	return out
}

func openEvents(t *testing.T, ctx context.Context, d *database.DB, host string) map[string]int32 {
	t.Helper()
	evs, err := d.Queries.ListHostSecurityEvents(ctx, db.ListHostSecurityEventsParams{HostID: host, Limit: 100})
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]int32{}
	for _, e := range evs {
		out[e.ConditionKey] = e.Count
	}
	return out
}

func TestSecurityIngestLearningLearnsKeysAndAcceptsHashes(t *testing.T) {
	ctx, d, s, host := newIngestHost(t)
	salt := saltID(t, ctx, d, host)

	res, err := s.Ingest(ctx, host, report(salt))
	if err != nil {
		t.Fatal(err)
	}
	if res.Posture != security.PostureLearning || res.RiskScore != 0 || !res.RecordActivity || res.SnapshotRequired {
		t.Fatalf("first report: %+v", res)
	}
	if res.AcceptedHashes[CollectorListeners] != "h-lst-1" || res.AcceptedHashes[CollectorConfigs] != "h-cfg-1" {
		t.Fatalf("clean sets must be accepted: %v", res.AcceptedHashes)
	}
	if res.ExpectedSaltID != salt {
		t.Fatalf("expected salt %s, got %s", salt, res.ExpectedSaltID)
	}
	keys, _ := d.Queries.ListHostSecurityBaselineKeys(ctx, host)
	got := []string{}
	for _, k := range keys {
		got = append(got, k.Kind+"="+k.Key)
	}
	slices.Sort(got)
	want := []string{"config=/etc/ssh/sshd_config@" + testSHA, "ip=10.0.0.5", "listener=tcp:22"}
	if !slices.Equal(got, want) {
		t.Fatalf("learned keys %v, want %v", got, want)
	}
	if ev := openEvents(t, ctx, d, host); len(ev) != 0 {
		t.Fatalf("learning must not open events: %v", ev)
	}

	// Second report in the same hour: no new activity row.
	res2, err := s.Ingest(ctx, host, report(salt))
	if err != nil || res2.RecordActivity {
		t.Fatalf("second report: %+v, %v", res2, err)
	}
	st, _ := d.Queries.GetHostSecurityState(ctx, host)
	if st.SampleCount != 2 || st.Phase != security.PhaseLearning {
		t.Fatalf("state after 2 reports: count=%d phase=%s", st.SampleCount, st.Phase)
	}
	reps, _ := d.Queries.ListHostSecurityReports(ctx, db.ListHostSecurityReportsParams{HostID: host, Limit: 10})
	if len(reps) != 2 || reps[0].CoverageOk != 11 || reps[0].CoverageTotal != 14 {
		t.Fatalf("reports: %+v", reps)
	}
}

func TestSecurityIngestLearnedScoresNewListenerAndKeepsHashOpen(t *testing.T) {
	ctx, d, s, host := newIngestHost(t)
	salt := saltID(t, ctx, d, host)
	if _, err := s.Ingest(ctx, host, report(salt)); err != nil {
		t.Fatal(err)
	}
	learned(t, d, host)

	backdoor := with(CollectorListeners, []map[string]any{
		{"proto": "tcp", "addr": "0.0.0.0", "port": 22, "proc": "sshd", "pkg": "openssh-server"},
		{"proto": "tcp", "addr": "0.0.0.0", "port": 4444, "proc": "nc", "pkg": ""},
	}, "h-lst-2")
	res, err := s.Ingest(ctx, host, report(salt, backdoor))
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(factorCodes(t, ctx, d, host), security.CodeNewListener) || res.RiskScore == 0 {
		t.Fatalf("new listener must score: risk=%d factors=%v", res.RiskScore, factorCodes(t, ctx, d, host))
	}
	if _, ok := res.AcceptedHashes[CollectorListeners]; ok {
		t.Fatalf("a set with an unknown member must not be accepted: %v", res.AcceptedHashes)
	}
	key := "lst:" + host + ":tcp:4444"
	if ev := openEvents(t, ctx, d, host); ev[key] != 1 {
		t.Fatalf("want one new_listener event, got %v", ev)
	}

	// Seen again: same open event, count bumps, still scored (not auto-learned).
	if _, err := s.Ingest(ctx, host, report(salt, backdoor)); err != nil {
		t.Fatal(err)
	}
	if ev := openEvents(t, ctx, d, host); ev[key] != 2 {
		t.Fatalf("repeat must bump the open event, got %v", ev)
	}
	hourly, _ := d.Queries.ListHostSecurityHourly(ctx, db.ListHostSecurityHourlyParams{HostID: host, Hour: pgtime.From(time.Now().Add(-2 * time.Hour))})
	if len(hourly) != 1 || hourly[0].Events != 1 {
		t.Fatalf("hourly must count opened events once: %+v", hourly)
	}
}

func TestSecurityIngestDockerPortsAndPackageUpdatesAreExplained(t *testing.T) {
	ctx, d, s, host := newIngestHost(t)
	salt := saltID(t, ctx, d, host)
	if _, err := s.Ingest(ctx, host, report(salt)); err != nil {
		t.Fatal(err)
	}
	learned(t, d, host)
	if _, err := d.Exec(ctx, `INSERT INTO docker_containers (id, host_id, container_id, name, image_name, status, ports, created_at, updated_at)
		VALUES ($1, $2, 'c1', 'web', 'nginx', 'running', '{"80/tcp": "0.0.0.0:8080"}', now(), now())`, uuid.NewString(), host); err != nil {
		t.Fatal(err)
	}
	changed := time.Now().UTC().Add(-time.Minute)
	rep := report(salt,
		with(CollectorListeners, []map[string]any{
			{"proto": "tcp", "addr": "0.0.0.0", "port": 22, "proc": "sshd", "pkg": "openssh-server"},
			{"proto": "tcp", "addr": "0.0.0.0", "port": 8080, "proc": "docker-proxy", "pkg": ""},
		}, "h-lst-3"),
		with(CollectorConfigs, []map[string]any{
			{"path": "/etc/ssh/sshd_config", "sha256": sha('b'), "pkg": "openssh-server", "pkg_changed_at": changed},
		}, "h-cfg-3"),
		pkgWrote("/etc/ssh/sshd_config"))
	res, err := s.Ingest(ctx, host, rep)
	if err != nil {
		t.Fatal(err)
	}
	codes := factorCodes(t, ctx, d, host)
	if res.RiskScore != 0 || !slices.Contains(codes, security.CodeDockerExpected) || !slices.Contains(codes, security.CodeDriftByUpdate) {
		t.Fatalf("explained changes must not score: risk=%d factors=%v", res.RiskScore, codes)
	}
	if ev := openEvents(t, ctx, d, host); len(ev) != 0 {
		t.Fatalf("explained changes must not open events: %v", ev)
	}
	if res.AcceptedHashes[CollectorListeners] != "h-lst-3" || res.AcceptedHashes[CollectorConfigs] != "h-cfg-3" {
		t.Fatalf("explained sets are clean: %v", res.AcceptedHashes)
	}
	// Learned: the next identical report shows neither informational factor.
	if _, err := s.Ingest(ctx, host, rep); err != nil {
		t.Fatal(err)
	}
	if codes := factorCodes(t, ctx, d, host); len(codes) != 0 {
		t.Fatalf("learned keys must be quiet, got %v", codes)
	}
}

func TestSecurityIngestUnexplainedDriftAndVulnerableListener(t *testing.T) {
	ctx, d, s, host := newIngestHost(t)
	salt := saltID(t, ctx, d, host)
	if _, err := s.Ingest(ctx, host, report(salt)); err != nil {
		t.Fatal(err)
	}
	learned(t, d, host)
	pkgID := uuid.NewString()
	if _, err := d.Exec(ctx, `INSERT INTO packages (id, name, created_at, updated_at) VALUES ($1, $2, now(), now())`, pkgID, "openssh-server-"+host); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(ctx, `DELETE FROM packages WHERE id = $1`, pkgID) })
	if _, err := d.Exec(ctx, `INSERT INTO host_packages (id, host_id, package_id, current_version, needs_update, is_security_update)
		VALUES ($1, $2, $3, '1', true, true)`, uuid.NewString(), host, pkgID); err != nil {
		t.Fatal(err)
	}
	res, err := s.Ingest(ctx, host, report(salt,
		with(CollectorListeners, []map[string]any{
			{"proto": "tcp", "addr": "0.0.0.0", "port": 22, "proc": "sshd", "pkg": "openssh-server-" + host},
		}, "h-lst-1"),
		with(CollectorConfigs, []map[string]any{
			{"path": "/etc/shadow", "sha256": sha('c')},
		}, "h-cfg-4")))
	if err != nil {
		t.Fatal(err)
	}
	codes := factorCodes(t, ctx, d, host)
	for _, want := range []string{security.CodeConfigDrift, security.CodePasswordChange, security.CodeVulnExposed} {
		if !slices.Contains(codes, want) {
			t.Fatalf("missing %s in %v", want, codes)
		}
	}
	ev := openEvents(t, ctx, d, host)
	if ev["cfg:"+host+":/etc/shadow"] != 1 || ev["pw:"+host] != 1 {
		t.Fatalf("want config_drift and password_change events, got %v", ev)
	}
	if res.AcceptedHashes[CollectorConfigs] != "" {
		t.Fatalf("drifted config set must stay unaccepted: %v", res.AcceptedHashes)
	}
}

func TestSecurityIngestHashGate(t *testing.T) {
	ctx, d, s, host := newIngestHost(t)
	salt := saltID(t, ctx, d, host)
	if _, err := s.Ingest(ctx, host, report(salt)); err != nil {
		t.Fatal(err)
	}
	omit := func(hash string) reportOpt {
		return func(r *SecurityReport) {
			r.Collectors[CollectorListeners] = SecurityCollectorResult{Status: "ok", Hash: hash}
		}
	}
	res, err := s.Ingest(ctx, host, report(salt, omit("h-lst-1")))
	if err != nil || res.SnapshotRequired || res.AcceptedHashes[CollectorListeners] != "h-lst-1" {
		t.Fatalf("matching hash without data is unchanged: %+v, %v", res, err)
	}
	res, err = s.Ingest(ctx, host, report(salt, omit("h-other")))
	if err != nil || !res.SnapshotRequired {
		t.Fatalf("unknown hash without data must ask for a snapshot: %+v, %v", res, err)
	}
}

func TestSecurityIngestCoverageAndStatuses(t *testing.T) {
	ctx, d, s, host := newIngestHost(t)
	salt := saltID(t, ctx, d, host)
	rep := report(salt, func(r *SecurityReport) {
		delete(r.Collectors, CollectorPrivesc)
		r.Collectors[CollectorFileAccess] = SecurityCollectorResult{Status: "unavailable", Reason: "auditd not installed"}
	})
	if _, err := s.Ingest(ctx, host, rep); err != nil {
		t.Fatal(err)
	}
	reps, _ := d.Queries.ListHostSecurityReports(ctx, db.ListHostSecurityReportsParams{HostID: host, Limit: 1})
	var status map[string]string
	_ = json.Unmarshal(reps[0].CollectorStatus, &status)
	if reps[0].CoverageOk != 9 || reps[0].CoverageTotal != 14 || status[CollectorPrivesc] != "error" || status[CollectorFileAccess] != "unavailable" {
		t.Fatalf("coverage %d/%d status %v", reps[0].CoverageOk, reps[0].CoverageTotal, status)
	}
}

func TestSecurityIngestSaltRotation(t *testing.T) {
	ctx, d, s, host := newIngestHost(t)
	old := saltID(t, ctx, d, host)
	if _, err := s.Ingest(ctx, host, report(old)); err != nil {
		t.Fatal(err)
	}
	if err := d.Queries.TouchHostSecurityBaselineKey(ctx, db.TouchHostSecurityBaselineKeyParams{HostID: host, Kind: "user", Key: "hashed-alice"}); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Queries.UpsertHostSecuritySalt(ctx, db.UpsertHostSecuritySaltParams{HostID: host, SaltID: "s_new", Salt: make([]byte, 32)}); err != nil {
		t.Fatal(err)
	}

	// The agent has not fetched the new salt yet: keep keys, tell it the new id.
	res, err := s.Ingest(ctx, host, report(old))
	if err != nil || res.ExpectedSaltID != "s_new" {
		t.Fatalf("stale salt: %+v, %v", res, err)
	}
	keys, _ := d.Queries.ListHostSecurityBaselineKeys(ctx, host)
	if !slices.ContainsFunc(keys, func(k db.HostSecurityBaselineKey) bool { return k.Kind == "user" }) {
		t.Fatal("user keys must survive until a report uses the new salt")
	}

	if _, err := s.Ingest(ctx, host, report("s_new")); err != nil {
		t.Fatal(err)
	}
	keys, _ = d.Queries.ListHostSecurityBaselineKeys(ctx, host)
	if slices.ContainsFunc(keys, func(k db.HostSecurityBaselineKey) bool { return k.Kind == "user" }) {
		t.Fatal("user keys hashed with the old salt must be dropped")
	}
	if ev := openEvents(t, ctx, d, host); ev["salt:"+host+":s_new"] != 1 {
		t.Fatalf("want salt_rotated event, got %v", ev)
	}
}

func TestSecurityIngestTmpExecWithoutHash(t *testing.T) {
	ctx, d, s, host := newIngestHost(t)
	salt := saltID(t, ctx, d, host)
	execs := map[string]any{"execs": []map[string]any{
		{"path": "/tmp/kept", "sha256": sha('b'), "user": "user_1"},
		{"path": "/tmp/gone", "sha256": "", "user": "user_1"},
	}}
	if _, err := s.Ingest(ctx, host, report(salt, with(CollectorTmpExec, execs, ""))); err != nil {
		t.Fatal(err)
	}
	evs := openEvents(t, ctx, d, host)
	if evs["tmp:"+host+":"+sha('b')] != 1 || evs["tmp:"+host+":path:/tmp/gone"] != 1 {
		t.Fatalf("events %v", evs)
	}
}

func TestSecurityIngestRejects(t *testing.T) {
	ctx, d, s, host := newIngestHost(t)
	salt := saltID(t, ctx, d, host)
	cases := map[string]*SecurityReport{
		"schema":    report(salt, func(r *SecurityReport) { r.Schema = 2 }),
		"future":    report(salt, func(r *SecurityReport) { r.CollectedAt = time.Now().Add(time.Hour) }),
		"collector": report(salt, func(r *SecurityReport) { r.Collectors["argv"] = SecurityCollectorResult{Status: "ok"} }),
		"status":    report(salt, func(r *SecurityReport) { r.Collectors[CollectorAuth] = SecurityCollectorResult{Status: "fine"} }),
		"sha":       report(salt, with(CollectorTmpExec, map[string]any{"execs": []map[string]any{{"path": "/tmp/x", "sha256": "zz"}}}, "")),
		"relpath":   report(salt, with(CollectorConfigs, []map[string]any{{"path": "etc/passwd", "sha256": testSHA}}, "")),
		"backslash": report(salt, with(CollectorConfigs, []map[string]any{{"path": `C:\Windows\hosts`, "sha256": testSHA}}, "")),
		"drive-rel": report(salt, with(CollectorConfigs, []map[string]any{{"path": "C:hosts", "sha256": testSHA}}, "")),
		"port":      report(salt, with(CollectorListeners, []map[string]any{{"proto": "tcp", "port": 70000}}, "")),
		"proto":     report(salt, with(CollectorListeners, []map[string]any{{"proto": "icmp", "port": 1}}, "")),
		"ip":        report(salt, with(CollectorAuth, map[string]any{"by_source": []map[string]any{{"ip": "not-an-ip"}}}, "")),
		"bad-json": report(salt, func(r *SecurityReport) {
			r.Collectors[CollectorPrivesc] = SecurityCollectorResult{Status: "ok", Data: raw("x")}
		}),
		"empty":   {Schema: 1, CollectedAt: time.Now()},
		"no-time": report(salt, func(r *SecurityReport) { r.CollectedAt = time.Time{} }),
		"long-reason": report(salt, func(r *SecurityReport) {
			r.Collectors[CollectorAuth] = SecurityCollectorResult{Status: "error", Reason: strings.Repeat("x", 2000)}
		}),
		"nul-reason": report(salt, func(r *SecurityReport) {
			r.Collectors[CollectorAuth] = SecurityCollectorResult{Status: "error", Reason: "bad\x00reason"}
		}),
		"binary-reason": report(salt, func(r *SecurityReport) {
			r.Collectors[CollectorAuth] = SecurityCollectorResult{Status: "error", Reason: "bad\xffreason"}
		}),
	}
	for name, rep := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := s.Ingest(ctx, host, rep)
			var invalid *SecurityValidationError
			if !errors.As(err, &invalid) {
				t.Fatalf("want validation error, got %v", err)
			}
		})
	}
	// Nothing was written by the rejected reports.
	if _, err := d.Queries.GetHostSecurityState(ctx, host); err == nil {
		t.Fatal("rejected reports must not create state")
	}

	if err := s.UpdateSettings(ctx, host, SecuritySettings{Enabled: false}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Ingest(ctx, host, report(salt)); !errors.Is(err, ErrSecurityDisabled) {
		t.Fatalf("disabled host: %v", err)
	}
}

func TestSecuritySettingsAndAgentConfig(t *testing.T) {
	ctx, d, s, host := newIngestHost(t)
	if err := s.UpdateSettings(ctx, host, SecuritySettings{Enabled: true, Collectors: map[string]bool{"argv": true}}); err == nil {
		t.Fatal("unknown collector must be rejected")
	}
	if err := s.UpdateSettings(ctx, host, SecuritySettings{Enabled: true, Collectors: map[string]bool{CollectorAuth: false}}); err == nil {
		t.Fatal("enabled with no checks must be rejected")
	}
	if err := s.UpdateSettings(ctx, host, SecuritySettings{Enabled: true, Collectors: map[string]bool{CollectorListeners: true, CollectorAuth: true, CollectorTmpExec: false}}); err != nil {
		t.Fatal(err)
	}
	got, err := s.GetSettings(ctx, host)
	if err != nil || !got.Enabled || len(got.Collectors) != 2 {
		t.Fatalf("settings: %+v, %v", got, err)
	}
	cfg, err := s.AgentConfig(ctx, host)
	if err != nil || cfg == nil {
		t.Fatalf("agent config: %+v, %v", cfg, err)
	}
	if !slices.Equal(cfg.Collectors, []string{CollectorAuth, CollectorListeners}) || cfg.SaltID != saltID(t, ctx, d, host) || cfg.IntervalS != DefaultSecurityIntervalS || len(cfg.Salt) != 44 {
		t.Fatalf("agent config: %+v", cfg)
	}
	if err := s.UpdateSettings(ctx, host, SecuritySettings{Enabled: false}); err != nil {
		t.Fatal(err)
	}
	if cfg, err := s.AgentConfig(ctx, host); err != nil || cfg != nil {
		t.Fatalf("disabled host must get no config: %+v, %v", cfg, err)
	}
}

func TestContainerPorts(t *testing.T) {
	got := containerPorts([][]byte{
		[]byte(`{"80/tcp": "0.0.0.0:8080", "53/udp": "[::]:5353", "443/tcp": "8443", "9/tcp": "", "x": "1"}`),
		[]byte(`not json`),
	})
	want := map[string]bool{"tcp:8080": true, "udp:5353": true, "tcp:8443": true}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("got %v want %v", got, want)
	}
}

func TestSecurityIngestSerialisesConcurrentReports(t *testing.T) {
	ctx, d, s, host := newIngestHost(t)
	salt := saltID(t, ctx, d, host)
	const n = 8
	errs := make(chan error, n)
	for range n {
		go func() {
			_, err := s.Ingest(ctx, host, report(salt))
			errs <- err
		}()
	}
	for range n {
		if err := <-errs; err != nil {
			t.Fatal(err)
		}
	}
	st, err := d.Queries.GetHostSecurityState(ctx, host)
	if err != nil || st.SampleCount != n {
		t.Fatalf("every report must count once: %d, %v", st.SampleCount, err)
	}
	base, _ := d.Queries.ListHostSecurityBaselines(ctx, host)
	for _, b := range base {
		if b.N != n {
			t.Fatalf("baseline %s has n=%d, want %d", b.Metric, b.N, n)
		}
	}
}

func TestCheckPath(t *testing.T) {
	for path, ok := range map[string]bool{
		"/etc/hosts": true, "C:/Windows/System32/drivers/etc/hosts": true, "d:/x": true,
		"etc/hosts": false, "C:hosts": false, `C:\Windows\hosts`: false, "1:/x": false, "": false, "C:": false,
	} {
		if err := checkPath("p", path); (err == nil) != ok {
			t.Errorf("checkPath(%q) = %v", path, err)
		}
	}
}

func TestSecurityIngestFreeBSDAndWindowsConfigs(t *testing.T) {
	ctx, d, s, host := newIngestHost(t)
	// master.passwd is core only for the FreeBSD agent; the Windows hosts
	// file is core whatever the host says it runs.
	if _, err := d.Exec(ctx, `UPDATE hosts SET os_type = 'FreeBSD' WHERE id = $1`, host); err != nil {
		t.Fatal(err)
	}
	salt := saltID(t, ctx, d, host)
	if _, err := s.Ingest(ctx, host, report(salt)); err != nil {
		t.Fatal(err)
	}
	learned(t, d, host)
	if _, err := s.Ingest(ctx, host, report(salt,
		with(CollectorConfigs, []map[string]any{
			{"path": "/etc/master.passwd", "sha256": sha('d'), "mode": "0600", "owner": "root:wheel"},
			{"path": "C:/Windows/System32/drivers/etc/hosts", "sha256": sha('e')},
		}, "h-cfg-bsd"))); err != nil {
		t.Fatal(err)
	}
	ev := openEvents(t, ctx, d, host)
	if ev["pw:"+host] != 1 || ev["cfg:"+host+":/etc/master.passwd"] != 1 || ev["cfg:"+host+":C:/Windows/System32/drivers/etc/hosts"] != 1 {
		t.Fatalf("want drift on both files and a password change, got %v", ev)
	}
}

// TestRecommendedCollectorsNeedNoAuditd keeps "Turn on recommended checks"
// from creating a coverage gap on hosts without auditd: no audit-log check
// may be recommended.
func TestRecommendedCollectorsNeedNoAuditd(t *testing.T) {
	for _, name := range RecommendedSecurityCollectors {
		if !slices.Contains(SecurityCollectors, name) {
			t.Errorf("recommended %q is not a collector", name)
		}
		if name == CollectorPrivesc || name == CollectorFileAccess || name == CollectorTmpExec {
			t.Errorf("recommended %q needs auditd", name)
		}
	}
	if len(RecommendedSecurityCollectors) == 0 {
		t.Fatal("no recommended collectors")
	}
}

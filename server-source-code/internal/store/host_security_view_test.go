package store

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/PatchMon/PatchMon/server-source-code/internal/database"
	"github.com/jackc/pgx/v5"
)

func overview(t *testing.T, ctx context.Context, s *SecurityStore, host string) *SecurityOverview {
	t.Helper()
	ov, err := s.Overview(ctx, host, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	return ov
}

// eventID finds the event with this type in the overview.
func eventID(t *testing.T, ov *SecurityOverview, typ string) string {
	t.Helper()
	for _, e := range ov.Events {
		if e.Type == typ && e.ResolvedAt == nil {
			return e.ID
		}
	}
	t.Fatalf("no open %s event in %+v", typ, ov.Events)
	return ""
}

func keySource(t *testing.T, ctx context.Context, d *database.DB, host, kind, key string) string {
	t.Helper()
	var src string
	err := d.RawQueryRow(ctx, `SELECT source FROM host_security_baseline_keys WHERE host_id = $1 AND kind = $2 AND key = $3`, host, kind, key).Scan(&src)
	if errors.Is(err, pgx.ErrNoRows) {
		return ""
	}
	if err != nil {
		t.Fatal(err)
	}
	return src
}

var tmpRun = with(CollectorTmpExec, map[string]any{"execs": []map[string]any{{"path": "/tmp/x/run.sh", "sha256": sha('d')}}}, "")

func TestSecurityOverviewBeforeAndAfterReports(t *testing.T) {
	ctx, d, s, host := newIngestHost(t)
	if _, err := s.Overview(ctx, "missing-host", time.Now().UTC()); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatalf("unknown host: %v", err)
	}
	ov := overview(t, ctx, s, host)
	if !ov.Settings.Enabled || ov.State != nil || ov.Latest != nil || len(ov.Events) != 0 || len(ov.Trend) != 0 {
		t.Fatalf("before any report: %+v", ov)
	}
	if ov.Learning.LearningSamples != 10 || ov.Learning.LearnedSamples != 50 {
		t.Fatalf("learning limits: %+v", ov.Learning)
	}

	rep := report(saltID(t, ctx, d, host), func(r *SecurityReport) {
		delete(r.Collectors, CollectorPrivesc)
		r.Collectors[CollectorFileAccess] = SecurityCollectorResult{Status: "unavailable", Reason: "auditd is not running"}
	})
	if _, err := s.Ingest(ctx, host, rep); err != nil {
		t.Fatal(err)
	}
	ov = overview(t, ctx, s, host)
	if ov.State == nil || ov.State.Phase != "learning" || ov.State.SampleCount != 1 || ov.State.Stale {
		t.Fatalf("state: %+v", ov.State)
	}
	l := ov.Latest
	if l == nil || l.CoverageOK != 5 || l.CoverageTotal != 9 {
		t.Fatalf("latest: %+v", l)
	}
	if c := l.Checks[CollectorFileAccess]; c.Status != "unavailable" || c.Reason != "auditd is not running" {
		t.Fatalf("file_access check: %+v", c)
	}
	if c := l.Checks[CollectorPrivesc]; c.Status != "error" || c.Reason == "" {
		t.Fatalf("a missing check must say why: %+v", c)
	}
	if c := l.Checks[CollectorListeners]; c.Status != "ok" || c.Reason != "" {
		t.Fatalf("listeners check: %+v", c)
	}
	if len(ov.Trend) != 1 || ov.Trend[0].CoverageTotal != 9 {
		t.Fatalf("trend: %+v", ov.Trend)
	}
	found := false
	for _, k := range ov.Keys {
		found = found || (k.Kind == "listener" && k.Key == "tcp:22" && k.Source == "learned")
	}
	if !found {
		t.Fatalf("learned listener missing from keys: %+v", ov.Keys)
	}

	// Stale once no report came for three intervals.
	if _, err := d.Exec(ctx, `UPDATE host_security_state SET last_report_at = now() - interval '1 hour' WHERE host_id = $1`, host); err != nil {
		t.Fatal(err)
	}
	if ov = overview(t, ctx, s, host); !ov.State.Stale {
		t.Fatal("a host silent for an hour must be stale")
	}
}

func TestSecurityAcceptListener(t *testing.T) {
	ctx, d, s, host := newIngestHost(t)
	salt := saltID(t, ctx, d, host)
	if _, err := s.Ingest(ctx, host, report(salt)); err != nil {
		t.Fatal(err)
	}
	learned(t, d, host)
	if _, err := s.Ingest(ctx, host, report(salt, backdoor)); err != nil {
		t.Fatal(err)
	}
	ov := overview(t, ctx, s, host)
	id := eventID(t, ov, "new_listener")
	for _, e := range ov.Events {
		if e.ID == id && !e.Acceptable {
			t.Fatal("a new listener must be acceptable")
		}
	}
	res, err := s.AcceptEvent(ctx, host, id, "")
	if err != nil {
		t.Fatal(err)
	}
	if res.Kind != "listener" || res.Key != "tcp:4444" || res.Resolved != 1 {
		t.Fatalf("accept: %+v", res)
	}
	if src := keySource(t, ctx, d, host, "listener", "tcp:4444"); src != "accepted" {
		t.Fatalf("source %q", src)
	}
	if isOpen(t, ctx, d, host, "lst:"+host+":tcp:4444") {
		t.Fatal("accept must close the event")
	}

	// The next report finds the port known: no event, and the set's hash is accepted.
	got, err := s.Ingest(ctx, host, report(salt, backdoor))
	if err != nil {
		t.Fatal(err)
	}
	if isOpen(t, ctx, d, host, "lst:"+host+":tcp:4444") || got.AcceptedHashes[CollectorListeners] != "h-lst-2" {
		t.Fatalf("after accept: open=%v hashes=%v", isOpen(t, ctx, d, host, "lst:"+host+":tcp:4444"), got.AcceptedHashes)
	}

	// Accepting again never downgrades a pinned key.
	if err := s.ChangeBaselineKey(ctx, host, "listener", "tcp:4444", SecurityKeyPin, ""); err != nil {
		t.Fatal(err)
	}
	if _, err := s.AcceptEvent(ctx, host, id, ""); err != nil {
		t.Fatal(err)
	}
	if src := keySource(t, ctx, d, host, "listener", "tcp:4444"); src != "pinned" {
		t.Fatalf("accept downgraded a pinned key to %q", src)
	}
}

func TestSecurityAcceptPasswordChangeAcceptsTheConfig(t *testing.T) {
	ctx, d, s, host := newIngestHost(t)
	salt := saltID(t, ctx, d, host)
	if _, err := s.Ingest(ctx, host, report(salt)); err != nil {
		t.Fatal(err)
	}
	learned(t, d, host)
	shadow := with(CollectorConfigs, []map[string]any{{"path": "/etc/shadow", "sha256": sha('c')}}, "h-cfg-4")
	if _, err := s.Ingest(ctx, host, report(salt, shadow)); err != nil {
		t.Fatal(err)
	}
	res, err := s.AcceptEvent(ctx, host, eventID(t, overview(t, ctx, s, host), "password_change"), "")
	if err != nil {
		t.Fatal(err)
	}
	if res.Kind != "config" || res.Key != "/etc/shadow@"+sha('c') || res.Resolved != 2 {
		t.Fatalf("accept: %+v", res)
	}
	if isOpen(t, ctx, d, host, "cfg:"+host+":/etc/shadow") || isOpen(t, ctx, d, host, "pw:"+host) {
		t.Fatal("both the config and password events must close")
	}
	if _, err := s.Ingest(ctx, host, report(salt, shadow)); err != nil {
		t.Fatal(err)
	}
	if ev := openEvents(t, ctx, d, host); len(ev) != 0 {
		t.Fatalf("an accepted hash must not reopen anything: %v", ev)
	}
	// A later, different hash of the same file is new again.
	if _, err := s.Ingest(ctx, host, report(salt, with(CollectorConfigs, []map[string]any{{"path": "/etc/shadow", "sha256": sha('e')}}, "h-cfg-5"))); err != nil {
		t.Fatal(err)
	}
	if !isOpen(t, ctx, d, host, "cfg:"+host+":/etc/shadow") {
		t.Fatal("a new hash after the accepted one must open an event")
	}
}

func TestSecurityAcceptAndResolveRefusals(t *testing.T) {
	ctx, d, s, host := newIngestHost(t)
	salt := saltID(t, ctx, d, host)
	if _, err := s.Ingest(ctx, host, report(salt)); err != nil {
		t.Fatal(err)
	}
	learned(t, d, host)
	if _, err := s.Ingest(ctx, host, report(salt, tmpRun)); err != nil {
		t.Fatal(err)
	}
	id := eventID(t, overview(t, ctx, s, host), "tmp_exec")
	if _, err := s.AcceptEvent(ctx, host, id, ""); !errors.Is(err, ErrSecurityNotAcceptable) {
		t.Fatalf("a program run from /tmp is never baseline: %v", err)
	}
	if _, err := s.AcceptEvent(ctx, host, "no-such-event", ""); !errors.Is(err, ErrSecurityNotFound) {
		t.Fatalf("unknown event: %v", err)
	}
	_, _, _, other := newIngestHost(t)
	if _, err := s.AcceptEvent(ctx, other, id, ""); !errors.Is(err, ErrSecurityNotFound) {
		t.Fatalf("another host's event must not be found: %v", err)
	}
	if err := s.ResolveEvent(ctx, other, id); !errors.Is(err, ErrSecurityNotFound) {
		t.Fatalf("resolve on another host: %v", err)
	}
	if _, err := s.AcceptEvent(ctx, "missing-host", id, ""); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatalf("unknown host: %v", err)
	}

	if err := s.ResolveEvent(ctx, host, id); err != nil {
		t.Fatal(err)
	}
	if isOpen(t, ctx, d, host, "tmp:"+host+":"+sha('d')) {
		t.Fatal("resolve must close the event")
	}
	if ev := openEvents(t, ctx, d, host); len(ev) != 0 {
		t.Fatalf("only that event was open: %v", ev)
	}
}

func TestSecurityChangeBaselineKey(t *testing.T) {
	ctx, d, s, host := newIngestHost(t)
	salt := saltID(t, ctx, d, host)
	if _, err := s.Ingest(ctx, host, report(salt)); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ action, want string }{{SecurityKeyPin, "pinned"}, {SecurityKeyUnpin, "accepted"}} {
		if err := s.ChangeBaselineKey(ctx, host, "listener", "tcp:22", tc.action, ""); err != nil {
			t.Fatal(err)
		}
		if src := keySource(t, ctx, d, host, "listener", "tcp:22"); src != tc.want {
			t.Fatalf("%s: source %q", tc.action, src)
		}
	}

	var invalid *SecurityValidationError
	for _, tc := range []struct{ kind, key, action string }{
		{"argv", "x", SecurityKeyPin}, {"listener", "", SecurityKeyPin}, {"listener", "tcp:22", "delete"},
	} {
		if err := s.ChangeBaselineKey(ctx, host, tc.kind, tc.key, tc.action, ""); !errors.As(err, &invalid) {
			t.Fatalf("%+v must be refused: %v", tc, err)
		}
	}
	if err := s.ChangeBaselineKey(ctx, host, "listener", "tcp:9", SecurityKeyPin, ""); !errors.Is(err, ErrSecurityNotFound) {
		t.Fatalf("pinning an unknown key must not create it: %v", err)
	}
	if src := keySource(t, ctx, d, host, "listener", "tcp:9"); src != "" {
		t.Fatalf("unknown key was created as %q", src)
	}

	// Remove forgets the key and the check's accepted hash, so the agent has
	// to send the full list again.
	if err := s.ChangeBaselineKey(ctx, host, "listener", "tcp:22", SecurityKeyRemove, ""); err != nil {
		t.Fatal(err)
	}
	if src := keySource(t, ctx, d, host, "listener", "tcp:22"); src != "" {
		t.Fatalf("removed key still there as %q", src)
	}
	if err := s.ChangeBaselineKey(ctx, host, "listener", "tcp:22", SecurityKeyRemove, ""); !errors.Is(err, ErrSecurityNotFound) {
		t.Fatalf("second remove: %v", err)
	}
	learned(t, d, host)
	res, err := s.Ingest(ctx, host, report(salt, func(r *SecurityReport) {
		r.Collectors[CollectorListeners] = SecurityCollectorResult{Status: "ok", Hash: "h-lst-1"}
	}))
	if err != nil || !res.SnapshotRequired {
		t.Fatalf("after remove the old hash must not count as unchanged: %+v, %v", res, err)
	}
	if _, err := s.Ingest(ctx, host, report(salt)); err != nil {
		t.Fatal(err)
	}
	if !isOpen(t, ctx, d, host, "lst:"+host+":tcp:22") {
		t.Fatal("a removed listener that is still there must open an event")
	}
	if err := s.ChangeBaselineKey(ctx, "missing-host", "listener", "tcp:22", SecurityKeyPin, ""); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatalf("unknown host: %v", err)
	}
}

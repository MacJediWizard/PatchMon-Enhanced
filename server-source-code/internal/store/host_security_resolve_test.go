package store

import (
	"context"
	"testing"

	"github.com/PatchMon/PatchMon/server-source-code/internal/database"
	"github.com/PatchMon/PatchMon/server-source-code/internal/db"
	"github.com/PatchMon/PatchMon/server-source-code/internal/pgtest"
	"github.com/google/uuid"
)

// isOpen reports whether the event with this condition key is still open.
func isOpen(t *testing.T, ctx context.Context, d *database.DB, host, key string) bool {
	t.Helper()
	var n int
	if err := d.RawQueryRow(ctx, `SELECT count(*) FROM host_security_events WHERE host_id = $1 AND condition_key = $2 AND resolved_at IS NULL`, host, key).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n == 1
}

// age moves an event's last repeat into the past.
func age(t *testing.T, ctx context.Context, d *database.DB, host, key, interval string) {
	t.Helper()
	if _, err := d.Exec(ctx, `UPDATE host_security_events SET last_seen = now() - $3::interval WHERE host_id = $1 AND condition_key = $2`, host, key, interval); err != nil {
		t.Fatal(err)
	}
}

var backdoor = with(CollectorListeners, []map[string]any{
	{"proto": "tcp", "addr": "0.0.0.0", "port": 22, "proc": "sshd", "pkg": "openssh-server"},
	{"proto": "tcp", "addr": "0.0.0.0", "port": 4444, "proc": "nc", "pkg": ""},
}, "h-lst-2")

func TestSecurityIngestResolvesQuietConditions(t *testing.T) {
	ctx, d, s, host := newIngestHost(t)
	salt := saltID(t, ctx, d, host)
	if _, err := s.Ingest(ctx, host, report(salt)); err != nil {
		t.Fatal(err)
	}
	learned(t, d, host)
	if _, err := s.Ingest(ctx, host, report(salt, backdoor)); err != nil {
		t.Fatal(err)
	}
	key := "lst:" + host + ":tcp:4444"

	// The port closed, but only one interval ago: still open.
	age(t, ctx, d, host, key, "6 minutes")
	if _, err := s.Ingest(ctx, host, report(salt)); err != nil {
		t.Fatal(err)
	}
	if !isOpen(t, ctx, d, host, key) {
		t.Fatal("a condition must survive a short gap")
	}

	// Not repeated for three intervals: resolved.
	age(t, ctx, d, host, key, "16 minutes")
	if _, err := s.Ingest(ctx, host, report(salt)); err != nil {
		t.Fatal(err)
	}
	if isOpen(t, ctx, d, host, key) {
		t.Fatal("a condition not repeated for three intervals must resolve")
	}
}

func TestSecurityIngestKeepsEventsOfAFailedCheck(t *testing.T) {
	ctx, d, s, host := newIngestHost(t)
	salt := saltID(t, ctx, d, host)
	if _, err := s.Ingest(ctx, host, report(salt)); err != nil {
		t.Fatal(err)
	}
	learned(t, d, host)
	if _, err := s.Ingest(ctx, host, report(salt, backdoor)); err != nil {
		t.Fatal(err)
	}
	key := "lst:" + host + ":tcp:4444"
	age(t, ctx, d, host, key, "1 hour")

	// The listener check failed this time, so nothing proves the port closed.
	failed := func(r *SecurityReport) {
		r.Collectors[CollectorListeners] = SecurityCollectorResult{Status: "error", Reason: "ss failed"}
	}
	if _, err := s.Ingest(ctx, host, report(salt, failed)); err != nil {
		t.Fatal(err)
	}
	if !isOpen(t, ctx, d, host, key) {
		t.Fatal("an unobserved check must not resolve its events")
	}

	// The user turns the check off: its events close at once.
	all := map[string]bool{}
	for _, c := range SecurityCollectors {
		all[c] = c != CollectorListeners
	}
	if err := s.UpdateSettings(ctx, host, SecuritySettings{Enabled: true, Collectors: all}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Ingest(ctx, host, report(salt, func(r *SecurityReport) { delete(r.Collectors, CollectorListeners) })); err != nil {
		t.Fatal(err)
	}
	if isOpen(t, ctx, d, host, key) {
		t.Fatal("events of a check the user turned off must resolve")
	}
}

func TestSecurityIngestOneShotEventsStayADay(t *testing.T) {
	ctx, d, s, host := newIngestHost(t)
	salt := saltID(t, ctx, d, host)
	execs := with(CollectorTmpExec, map[string]any{"execs": []map[string]any{{"path": "/tmp/x", "sha256": sha('c'), "user": "user_1"}}}, "")
	if _, err := s.Ingest(ctx, host, report(salt, execs)); err != nil {
		t.Fatal(err)
	}
	key := "tmp:" + host + ":" + sha('c')
	age(t, ctx, d, host, key, "2 hours")
	if _, err := s.Ingest(ctx, host, report(salt)); err != nil {
		t.Fatal(err)
	}
	if !isOpen(t, ctx, d, host, key) {
		t.Fatal("a program run from /tmp must stay open for a day")
	}
	age(t, ctx, d, host, key, "25 hours")
	if _, err := s.Ingest(ctx, host, report(salt)); err != nil {
		t.Fatal(err)
	}
	if isOpen(t, ctx, d, host, key) {
		t.Fatal("a day later the one-shot event must resolve")
	}
}

func TestSecurityIngestSaltRotatedResolvesAfterADay(t *testing.T) {
	ctx, d, s, host := newIngestHost(t)
	if _, err := s.Ingest(ctx, host, report(saltID(t, ctx, d, host))); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Queries.UpsertHostSecuritySalt(ctx, db.UpsertHostSecuritySaltParams{HostID: host, SaltID: "s_new", Salt: make([]byte, 32)}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Ingest(ctx, host, report("s_new")); err != nil {
		t.Fatal(err)
	}
	key := "salt:" + host + ":s_new"
	if !isOpen(t, ctx, d, host, key) {
		t.Fatal("want a salt_rotated event")
	}
	age(t, ctx, d, host, key, "2 hours")
	if _, err := s.Ingest(ctx, host, report("s_new")); err != nil {
		t.Fatal(err)
	}
	if !isOpen(t, ctx, d, host, key) {
		t.Fatal("salt_rotated must stay open for a day")
	}
	age(t, ctx, d, host, key, "25 hours")
	if _, err := s.Ingest(ctx, host, report("s_new")); err != nil {
		t.Fatal(err)
	}
	if isOpen(t, ctx, d, host, key) {
		t.Fatal("salt_rotated must resolve after a day")
	}
}

func TestSecurityIngestBruteForceThresholdFromAlertSettings(t *testing.T) {
	ctx := context.Background()
	d := pgtest.OpenEmpty(t) // changes alert_config, so keep it away from other tests
	host := "sec-" + uuid.NewString()
	if _, err := d.Exec(ctx, `INSERT INTO hosts (id, friendly_name, os_type, os_version, updated_at, api_id, api_key)
		VALUES ($1, $1, 'linux', '1', now(), $1, $1)`, host); err != nil {
		t.Fatal(err)
	}
	s := NewSecurityStore(d)
	all := map[string]bool{}
	for _, c := range SecurityCollectors {
		all[c] = true
	}
	if err := s.UpdateSettings(ctx, host, SecuritySettings{Enabled: true, Collectors: all}); err != nil {
		t.Fatal(err)
	}
	salt := saltID(t, ctx, d, host)
	attack := with(CollectorAuth, map[string]any{"failures": 3, "successes": 0,
		"by_source": []map[string]any{{"ip": "203.0.113.9", "failures": 3, "successes": 0}}}, "")
	key := "bf:" + host + ":203.0.113.9"
	setThreshold := func(meta string) {
		t.Helper()
		if _, err := d.Exec(ctx, `UPDATE alert_config SET metadata = $1::jsonb WHERE alert_type = 'security_brute_force'`, meta); err != nil {
			t.Fatal(err)
		}
	}

	// Seeded default is 5: three failures is not an attack.
	if _, err := s.Ingest(ctx, host, report(salt, attack)); err != nil {
		t.Fatal(err)
	}
	if isOpen(t, ctx, d, host, key) {
		t.Fatal("3 failures must not trip the default threshold of 5")
	}

	// Values that are not a positive whole number fall back to the default.
	for _, bad := range []string{`{"threshold": 0}`, `{"threshold": 2.5}`, `{"threshold": "2"}`, `{"threshold": -1}`} {
		setThreshold(bad)
		if _, err := s.Ingest(ctx, host, report(salt, attack)); err != nil {
			t.Fatal(err)
		}
		if isOpen(t, ctx, d, host, key) {
			t.Fatalf("threshold %s must be ignored", bad)
		}
	}

	setThreshold(`{"threshold": 3}`)
	if _, err := s.Ingest(ctx, host, report(salt, attack)); err != nil {
		t.Fatal(err)
	}
	if !isOpen(t, ctx, d, host, key) {
		t.Fatal("an admin threshold of 3 must open a brute-force event at 3 failures")
	}
}

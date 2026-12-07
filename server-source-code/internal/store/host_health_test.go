package store

import (
	"context"
	"slices"
	"testing"
	"time"

	"github.com/PatchMon/PatchMon/server-source-code/internal/database"
	"github.com/PatchMon/PatchMon/server-source-code/internal/db"
	"github.com/PatchMon/PatchMon/server-source-code/internal/pgtest"
	"github.com/PatchMon/PatchMon/server-source-code/internal/pgtime"
	"github.com/google/uuid"
)

func TestDiskSamplesFromDetails(t *testing.T) {
	raw := []byte(`[
		{"name":"sda1","mountpoint":"/","size":"99.00GB (10.00GB used, 89.00GB free, 10.1% used)","totalBytes":1000,"usedBytes":400},
		{"name":"sdb1","mountpoint":"/data","size":"2.00GB (0.50GB used, 1.50GB free, 25.0% used)"},
		{"name":"dup","mountpoint":"/","totalBytes":5,"usedBytes":1},
		{"name":"nomount","mountpoint":"","totalBytes":5,"usedBytes":1},
		{"name":"junk","mountpoint":"/junk","size":"unknown"},
		{"name":"over","mountpoint":"/over","totalBytes":5,"usedBytes":6},
		{"name":"zero","mountpoint":"/zero","size":"0.00GB (0.00GB used, 0.00GB free, 0.0% used)"}
	]`)
	got := diskSamplesFromDetails(raw)
	want := []diskSample{
		{Mountpoint: "/", TotalBytes: 1000, UsedBytes: 400},
		{Mountpoint: "/data", TotalBytes: 2 * gib, UsedBytes: gib / 2},
	}
	if !slices.Equal(got, want) {
		t.Fatalf("got %+v, want %+v", got, want)
	}
	for _, bad := range []string{"", "not json", `{"mountpoint":"/"}`} {
		if s := diskSamplesFromDetails([]byte(bad)); s != nil {
			t.Errorf("%q: got %+v", bad, s)
		}
	}
}

func TestIsComparableConfig(t *testing.T) {
	for path, want := range map[string]bool{
		"/etc/ssh/sshd_config":             true,
		"/etc/ssh/sshd_config.d/10-x.conf": true,
		"/etc/sudoers.d/admins":            true,
		"/etc/pam.d/sshd":                  true,
		"/etc/cron.d/backup":               true,
		"/etc/crontab":                     true,
		"/etc/passwd":                      false,
		"/etc/hosts":                       false,
		"/etc/sudoers.d/":                  false,
		"/etc/pam.d/sub/dir":               false,
	} {
		if got := isComparableConfig(path); got != want {
			t.Errorf("%s: got %v", path, got)
		}
	}
}

type healthStoreEnv struct {
	t    *testing.T
	ctx  context.Context
	d    *database.DB
	host string
}

func newHealthStoreEnv(t *testing.T) *healthStoreEnv {
	t.Helper()
	e := &healthStoreEnv{t: t, ctx: context.Background(), d: pgtest.Open(t), host: "hh-" + uuid.NewString()}
	e.sql(`INSERT INTO hosts (id, friendly_name, os_type, os_version, updated_at, api_id, api_key)
		VALUES ($1, 'h1', 'linux', '1', now(), $1, $1)`, e.host)
	t.Cleanup(func() { _, _ = e.d.Exec(context.Background(), `DELETE FROM hosts WHERE id = $1`, e.host) })
	return e
}

func (e *healthStoreEnv) sql(query string, args ...any) {
	e.t.Helper()
	if _, err := e.d.Exec(e.ctx, query, args...); err != nil {
		e.t.Fatal(err)
	}
}

func (e *healthStoreEnv) count(query string, args ...any) int {
	e.t.Helper()
	var n int
	if err := e.d.RawQueryRow(e.ctx, query, args...).Scan(&n); err != nil {
		e.t.Fatal(err)
	}
	return n
}

func TestSyncPendingSince(t *testing.T) {
	e := newHealthStoreEnv(t)
	pkgs := map[string]string{}
	for _, name := range []string{"openssl", "curl", "vim"} {
		id := "pkg-" + uuid.NewString()
		pkgs[name] = id
		e.sql(`INSERT INTO packages (id, name, updated_at) VALUES ($1, $2, now())`, id, name+"-"+id)
		e.sql(`INSERT INTO host_packages (id, host_id, package_id, current_version, needs_update, is_security_update)
			VALUES ($1, $2, $3, '1', $4, $5)`, uuid.NewString(), e.host, id, name != "vim", name == "openssl")
	}
	t.Cleanup(func() {
		for _, id := range pkgs {
			_, _ = e.d.Exec(context.Background(), `DELETE FROM packages WHERE id = $1`, id)
		}
	})
	if err := syncPendingSince(e.ctx, e.d.Queries, e.host); err != nil {
		t.Fatal(err)
	}
	if n := e.count(`SELECT count(*) FROM host_package_pending_since WHERE host_id = $1`, e.host); n != 2 {
		t.Fatalf("want openssl and curl pending, got %d", n)
	}

	// A later report: the first-seen time stays, the security flag follows
	// the report, and updates no longer pending are dropped.
	old := time.Now().UTC().Add(-30 * 24 * time.Hour)
	e.sql(`UPDATE host_package_pending_since SET first_seen_pending = $2 WHERE host_id = $1`, e.host, old)
	e.sql(`UPDATE host_packages SET is_security_update = true WHERE package_id = $1`, pkgs["curl"])
	e.sql(`UPDATE host_packages SET needs_update = false WHERE package_id = $1`, pkgs["openssl"])
	if err := syncPendingSince(e.ctx, e.d.Queries, e.host); err != nil {
		t.Fatal(err)
	}
	if n := e.count(`SELECT count(*) FROM host_package_pending_since WHERE host_id = $1 AND package_id = $2 AND is_security
		AND first_seen_pending < now() - interval '29 days'`, e.host, pkgs["curl"]); n != 1 {
		t.Fatal("curl should keep its first-seen time and become a security update")
	}
	if n := e.count(`SELECT count(*) FROM host_package_pending_since WHERE host_id = $1`, e.host); n != 1 {
		t.Fatalf("openssl was installed; rows = %d", n)
	}
}

func TestRecordDiskSamples(t *testing.T) {
	e := newHealthStoreEnv(t)
	raw := []byte(`[{"mountpoint":"/","totalBytes":100,"usedBytes":40},{"mountpoint":"/var","totalBytes":50,"usedBytes":10}]`)
	if err := recordDiskSamples(e.ctx, e.d.Queries, e.host, raw); err != nil {
		t.Fatal(err)
	}
	// A check-in a minute later adds nothing: at most one sample an hour.
	if err := recordDiskSamples(e.ctx, e.d.Queries, e.host, raw); err != nil {
		t.Fatal(err)
	}
	if n := e.count(`SELECT count(*) FROM host_disk_samples WHERE host_id = $1`, e.host); n != 2 {
		t.Fatalf("want one sample per mount, got %d", n)
	}
	e.sql(`UPDATE host_disk_samples SET sampled_at = sampled_at - interval '1 hour' WHERE host_id = $1`, e.host)
	if err := recordDiskSamples(e.ctx, e.d.Queries, e.host, raw); err != nil {
		t.Fatal(err)
	}
	if n := e.count(`SELECT count(*) FROM host_disk_samples WHERE host_id = $1`, e.host); n != 4 {
		t.Fatalf("an hour on, want a second sample per mount, got %d", n)
	}
	if err := recordDiskSamples(e.ctx, e.d.Queries, e.host, []byte(`[]`)); err != nil {
		t.Fatal(err)
	}
}

func TestSyncHostSecurityConfigs(t *testing.T) {
	e := newHealthStoreEnv(t)
	sync := func(cs []secConfig) {
		t.Helper()
		if err := syncHostSecurityConfigs(e.ctx, e.d.Queries, e.host, cs); err != nil {
			t.Fatal(err)
		}
	}
	stored := func() []string {
		t.Helper()
		rows, err := e.d.Raw(e.ctx, `SELECT path || '=' || sha256 FROM host_security_configs WHERE host_id = $1 ORDER BY path`, e.host)
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		var out []string
		for rows.Next() {
			var s string
			if err := rows.Scan(&s); err != nil {
				t.Fatal(err)
			}
			out = append(out, s)
		}
		return out
	}

	sync([]secConfig{
		{Path: "/etc/ssh/sshd_config", SHA256: "AAA"},
		{Path: "/etc/passwd", SHA256: "bbb"}, // differs by design: not kept
		{Path: "/etc/sudoers", SHA256: "ccc"},
		{Path: "/etc/sudoers", SHA256: "ddd"}, // first entry wins
	})
	if got, want := stored(), []string{"/etc/ssh/sshd_config=aaa", "/etc/sudoers=ccc"}; !slices.Equal(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}

	// updated_at moves only when the content changed.
	old := time.Now().UTC().Add(-48 * time.Hour)
	e.sql(`UPDATE host_security_configs SET updated_at = $2 WHERE host_id = $1`, e.host, old)
	sync([]secConfig{{Path: "/etc/ssh/sshd_config", SHA256: "aaa"}, {Path: "/etc/sudoers", SHA256: "eee"}})
	if n := e.count(`SELECT count(*) FROM host_security_configs WHERE host_id = $1 AND path = '/etc/ssh/sshd_config'
		AND updated_at < now() - interval '1 day'`, e.host); n != 1 {
		t.Error("unchanged file got a new updated_at")
	}
	if n := e.count(`SELECT count(*) FROM host_security_configs WHERE host_id = $1 AND path = '/etc/sudoers'
		AND sha256 = 'eee' AND updated_at > now() - interval '1 hour'`, e.host); n != 1 {
		t.Error("changed file kept its old version or time")
	}

	// A file the host no longer reports is dropped; nil clears all.
	sync([]secConfig{{Path: "/etc/sudoers", SHA256: "eee"}})
	if got := stored(); !slices.Equal(got, []string{"/etc/sudoers=eee"}) {
		t.Fatalf("got %v", got)
	}
	sync(nil)
	if got := stored(); len(got) != 0 {
		t.Fatalf("nil should clear, got %v", got)
	}
}

func TestPruneComplianceScoreHistory(t *testing.T) {
	e := newHealthStoreEnv(t)
	profile := "prof-" + uuid.NewString()
	e.sql(`INSERT INTO compliance_profiles (id, name, type, updated_at) VALUES ($1, $1, 'openscap', now())`, profile)
	t.Cleanup(func() {
		_, _ = e.d.Exec(context.Background(), `DELETE FROM compliance_profiles WHERE id = $1`, profile)
	})
	start := time.Now().UTC().Add(-100 * time.Hour)
	for i := 0; i < 55; i++ {
		if err := e.d.Queries.InsertComplianceScoreHistory(e.ctx, db.InsertComplianceScoreHistoryParams{
			HostID: e.host, ProfileID: profile, Score: float64(i), TotalRules: 10, CompletedAt: pgtime.From(start.Add(time.Duration(i) * time.Hour)),
		}); err != nil {
			t.Fatal(err)
		}
	}
	if err := e.d.Queries.PruneComplianceScoreHistory(e.ctx, db.PruneComplianceScoreHistoryParams{HostID: e.host, ProfileID: profile}); err != nil {
		t.Fatal(err)
	}
	if n := e.count(`SELECT count(*) FROM compliance_score_history WHERE host_id = $1`, e.host); n != 50 {
		t.Fatalf("want the newest 50 kept, got %d", n)
	}
	if n := e.count(`SELECT count(*) FROM compliance_score_history WHERE host_id = $1 AND score < 5`, e.host); n != 0 {
		t.Fatalf("the oldest scores should go, %d left", n)
	}
}

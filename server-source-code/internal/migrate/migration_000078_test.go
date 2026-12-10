package migrate_test

import (
	"context"
	"testing"

	"github.com/PatchMon/PatchMon/server-source-code/internal/database"
	"github.com/PatchMon/PatchMon/server-source-code/internal/migrate"
	"github.com/PatchMon/PatchMon/server-source-code/internal/pgtest"
	gomigrate "github.com/golang-migrate/migrate/v4"
)

// openAt000078 opens the migrator on a migrated test database and puts it
// back at the top version however the test ends; later tests share it.
func openAt000078(t *testing.T) (*database.DB, *gomigrate.Migrate, uint) {
	t.Helper()
	d := pgtest.Open(t)
	m, err := migrate.Open(pgtest.URL(t))
	if err != nil {
		t.Fatal(err)
	}
	top, dirty, err := m.Version()
	if err != nil || dirty || top < 78 {
		t.Fatalf("version %d dirty %v: %v", top, dirty, err)
	}
	t.Cleanup(func() {
		if v, _, _ := m.Version(); v != top {
			if err := m.Migrate(top); err != nil {
				t.Errorf("back up to %d: %v", top, err)
			}
		}
		_, _ = m.Close()
	})
	return d, m, top
}

func TestMigration000078FeatureCheck(t *testing.T) {
	d, _, _ := openAt000078(t)
	ctx := context.Background()
	t.Cleanup(func() { _, _ = d.Exec(ctx, `DELETE FROM ai_runs WHERE id LIKE 'm78-%'`) })
	for _, f := range []string{"accept_hint", "patch_priority", "triage", "brief", "correlation", "review"} {
		if _, err := d.Exec(ctx, `INSERT INTO ai_runs (id, feature, status, input_digest) VALUES ($1, $2, 'ok', 'abc')`, "m78-"+f, f); err != nil {
			t.Errorf("feature %s refused: %v", f, err)
		}
	}
	if _, err := d.Exec(ctx, `INSERT INTO ai_runs (id, feature, status) VALUES ('m78-bogus', 'bogus', 'ok')`); err == nil {
		t.Error("unknown feature accepted")
	}
	var on bool
	if err := d.RawQueryRow(ctx, `SELECT coalesce(bool_or(ai_accept_hints_enabled OR ai_patch_priority_enabled), false) FROM settings`).Scan(&on); err != nil {
		t.Fatal(err)
	}
	if on {
		t.Error("new AI features default on")
	}
}

func TestMigration000078ForcesListenerResend(t *testing.T) {
	d, m, _ := openAt000078(t)
	ctx := context.Background()
	if err := m.Migrate(77); err != nil {
		t.Fatalf("down to 77: %v", err)
	}
	if _, err := d.Exec(ctx, `INSERT INTO hosts (id, friendly_name, os_type, os_version, updated_at, api_id, api_key)
		VALUES ('m78-host', 'm78', 'linux', '1', now(), 'm78-a', 'm78-k')`); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(ctx, `DELETE FROM hosts WHERE id = 'm78-host'`) })
	if _, err := d.Exec(ctx, `INSERT INTO host_security_state (host_id, accepted_hashes) VALUES ('m78-host', '{"listeners":"h1","users":"h2"}')`); err != nil {
		t.Fatal(err)
	}
	if err := m.Migrate(78); err != nil {
		t.Fatalf("up to 78: %v", err)
	}
	var hasListeners, hasUsers bool
	if err := d.RawQueryRow(ctx, `SELECT accepted_hashes ? 'listeners', accepted_hashes ? 'users' FROM host_security_state WHERE host_id = 'm78-host'`).Scan(&hasListeners, &hasUsers); err != nil {
		t.Fatal(err)
	}
	if hasListeners || !hasUsers {
		t.Fatalf("listeners hash kept %v, users hash kept %v", hasListeners, hasUsers)
	}
}

func TestMigration000078DownUp(t *testing.T) {
	d, m, _ := openAt000078(t)
	ctx := context.Background()
	state := func() (tables, cols int) {
		t.Helper()
		if err := d.RawQueryRow(ctx, `SELECT count(*) FROM information_schema.tables WHERE table_name IN ('host_security_listeners', 'host_security_peers')`).Scan(&tables); err != nil {
			t.Fatal(err)
		}
		if err := d.RawQueryRow(ctx, `SELECT count(*) FROM information_schema.columns WHERE (table_name = 'settings' AND column_name IN ('ai_accept_hints_enabled', 'ai_patch_priority_enabled'))
			OR (table_name = 'ai_runs' AND column_name = 'input_digest') OR (table_name = 'host_security_state' AND column_name = 'listener_failures')`).Scan(&cols); err != nil {
			t.Fatal(err)
		}
		return
	}
	if tb, c := state(); tb != 2 || c != 4 {
		t.Fatalf("before: tables %d columns %d", tb, c)
	}
	if err := m.Migrate(77); err != nil {
		t.Fatalf("down to 77: %v", err)
	}
	if tb, c := state(); tb != 0 || c != 0 {
		t.Fatalf("after down: tables %d columns %d", tb, c)
	}
	if _, err := d.Exec(ctx, `INSERT INTO ai_runs (id, feature, status) VALUES ('m78-down', 'accept_hint', 'ok')`); err == nil {
		_, _ = d.Exec(ctx, `DELETE FROM ai_runs WHERE id = 'm78-down'`)
		t.Error("accept_hint accepted after down")
	}
	if err := m.Migrate(78); err != nil {
		t.Fatalf("up to 78: %v", err)
	}
	if tb, c := state(); tb != 2 || c != 4 {
		t.Fatalf("after up: tables %d columns %d", tb, c)
	}
}

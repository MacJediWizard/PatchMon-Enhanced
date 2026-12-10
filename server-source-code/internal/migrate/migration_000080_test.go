package migrate_test

import (
	"context"
	"testing"

	"github.com/PatchMon/PatchMon/server-source-code/internal/database"
	"github.com/PatchMon/PatchMon/server-source-code/internal/migrate"
	"github.com/PatchMon/PatchMon/server-source-code/internal/pgtest"
	gomigrate "github.com/golang-migrate/migrate/v4"
)

// openAt000079 opens the migrator on a database at version 80 or later and
// puts it back at the top version however the test ends.
func openAt000079(t *testing.T) (*database.DB, *gomigrate.Migrate, uint) {
	t.Helper()
	d := pgtest.Open(t)
	m, err := migrate.Open(pgtest.URL(t))
	if err != nil {
		t.Fatal(err)
	}
	top, dirty, err := m.Version()
	if err != nil || dirty || top < 80 {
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

func TestMigration000080UpDown(t *testing.T) {
	d, m, _ := openAt000079(t)
	ctx := context.Background()
	t.Cleanup(func() { _, _ = d.Exec(ctx, `DELETE FROM ai_runs WHERE id LIKE 'm80-%'`) })
	exists := func(q string, args ...any) bool {
		t.Helper()
		var ok bool
		if err := d.RawQueryRow(ctx, q, args...).Scan(&ok); err != nil {
			t.Fatal(err)
		}
		return ok
	}
	column := func() bool {
		return exists(`SELECT EXISTS (SELECT 1 FROM information_schema.columns WHERE table_name = 'settings' AND column_name = 'ai_security_ask_enabled')`)
	}
	index := func(name string) bool {
		return exists(`SELECT EXISTS (SELECT 1 FROM pg_indexes WHERE indexname = $1)`, name)
	}
	indexes := []string{"idx_host_security_config_diffs_created", "idx_host_security_events_last"}
	insert := func(id string) error {
		_, err := d.Exec(ctx, `INSERT INTO ai_runs (id, feature, status, input_digest) VALUES ($1, 'security_ask', 'ok', 'abc')`, id)
		return err
	}
	checkUp := func(id string) {
		t.Helper()
		if !column() {
			t.Fatal("ai_security_ask_enabled missing")
		}
		if !exists(`SELECT EXISTS (SELECT 1 FROM information_schema.columns WHERE table_name = 'settings' AND column_name = 'ai_security_ask_enabled' AND column_default = 'false' AND is_nullable = 'NO')`) {
			t.Error("ai_security_ask_enabled is not NOT NULL DEFAULT false")
		}
		for _, ix := range indexes {
			if !index(ix) {
				t.Errorf("index %s missing", ix)
			}
		}
		if err := insert(id); err != nil {
			t.Fatalf("security_ask refused: %v", err)
		}
	}

	checkUp("m80-1")
	if err := m.Migrate(79); err != nil {
		t.Fatal(err)
	}
	if column() {
		t.Error("down kept ai_security_ask_enabled")
	}
	for _, ix := range indexes {
		if index(ix) {
			t.Errorf("down kept index %s", ix)
		}
	}
	if exists(`SELECT EXISTS (SELECT 1 FROM ai_runs WHERE id = 'm80-1')`) {
		t.Error("down kept a security_ask run")
	}
	if err := insert("m80-2"); err == nil {
		t.Error("down accepts security_ask")
	}
	if err := m.Migrate(80); err != nil {
		t.Fatal(err)
	}
	checkUp("m80-3")
}

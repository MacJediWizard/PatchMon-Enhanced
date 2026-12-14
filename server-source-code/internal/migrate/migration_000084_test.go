package migrate_test

import (
	"context"
	"testing"

	"github.com/PatchMon/PatchMon/server-source-code/internal/migrate"
	"github.com/PatchMon/PatchMon/server-source-code/internal/pgtest"
)

// TestMigration000084RoundTrip takes the file package migration down and
// back up, and checks the column comes back empty by default.
func TestMigration000084RoundTrip(t *testing.T) {
	d := pgtest.Open(t)
	ctx := context.Background()
	m, err := migrate.Open(pgtest.URL(t))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = m.Close() }()
	top, dirty, err := m.Version()
	if err != nil || dirty || top < 84 {
		t.Fatalf("version %d dirty %v: %v", top, dirty, err)
	}

	column := func() (n int, def string) {
		t.Helper()
		if err := d.RawQueryRow(ctx, `SELECT count(*), COALESCE(max(column_default), '') FROM information_schema.columns
			WHERE table_schema = current_schema() AND table_name = 'host_security_file_attrs' AND column_name = 'pkg'
			AND is_nullable = 'NO'`).Scan(&n, &def); err != nil {
			t.Fatal(err)
		}
		return n, def
	}
	if n, def := column(); n != 1 || def != "''::text" {
		t.Fatalf("before: %d column(s), default %q", n, def)
	}
	if err := m.Migrate(83); err != nil {
		t.Fatalf("down to 83: %v", err)
	}
	// Put the database back however the test ends; later tests share it.
	defer func() {
		if v, _, _ := m.Version(); v == top {
			return
		}
		if err := m.Migrate(top); err != nil {
			t.Errorf("back up to %d: %v", top, err)
		}
	}()
	if n, _ := column(); n != 0 {
		t.Fatal("after down: the pkg column is still there")
	}
	if err := m.Migrate(84); err != nil {
		t.Fatalf("up to 84: %v", err)
	}
	if n, def := column(); n != 1 || def != "''::text" {
		t.Fatalf("after up: %d column(s), default %q", n, def)
	}
}

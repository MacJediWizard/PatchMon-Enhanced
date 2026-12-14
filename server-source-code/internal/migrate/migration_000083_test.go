package migrate_test

import (
	"context"
	"testing"

	"github.com/PatchMon/PatchMon/server-source-code/internal/migrate"
	"github.com/PatchMon/PatchMon/server-source-code/internal/pgtest"
)

// TestMigration000083RoundTrip takes the controls migration down and back up,
// and checks each direction adds or removes what it should.
func TestMigration000083RoundTrip(t *testing.T) {
	d := pgtest.Open(t)
	ctx := context.Background()
	m, err := migrate.Open(pgtest.URL(t))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = m.Close() }()
	top, dirty, err := m.Version()
	if err != nil || dirty || top < 83 {
		t.Fatalf("version %d dirty %v: %v", top, dirty, err)
	}

	type snapshot struct{ tables, columns, constraints int }
	state := func() snapshot {
		t.Helper()
		var s snapshot
		if err := d.RawQueryRow(ctx, `SELECT count(*) FROM information_schema.tables WHERE table_schema = current_schema()
			AND table_name IN ('host_security_report_details', 'security_peer_ip_key')`).Scan(&s.tables); err != nil {
			t.Fatal(err)
		}
		if err := d.RawQueryRow(ctx, `SELECT count(*) FROM information_schema.columns WHERE table_schema = current_schema()
			AND table_name = 'settings' AND column_name IN ('security_history_days', 'security_history_max', 'security_peer_ip_storage')`).Scan(&s.columns); err != nil {
			t.Fatal(err)
		}
		if err := d.RawQueryRow(ctx, `SELECT count(*) FROM pg_constraint WHERE conname IN (
			'settings_security_history_days_check', 'settings_security_history_max_check', 'settings_security_peer_ip_storage_check')`).Scan(&s.constraints); err != nil {
			t.Fatal(err)
		}
		return s
	}
	want := snapshot{tables: 2, columns: 3, constraints: 3}
	if s := state(); s != want {
		t.Fatalf("before: %+v", s)
	}
	if err := m.Migrate(82); err != nil {
		t.Fatalf("down to 82: %v", err)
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
	if s := state(); s != (snapshot{}) {
		t.Fatalf("after down: %+v", s)
	}
	if err := m.Migrate(83); err != nil {
		t.Fatalf("up to 83: %v", err)
	}
	if s := state(); s != want {
		t.Fatalf("after up: %+v", s)
	}
	var got string
	if err := d.RawQueryRow(ctx, `SELECT concat_ws(',', security_history_days, security_history_max, security_peer_ip_storage)
		FROM settings LIMIT 1`).Scan(&got); err == nil && got != "7,500,full" {
		t.Fatalf("defaults after up: %s", got)
	}
}

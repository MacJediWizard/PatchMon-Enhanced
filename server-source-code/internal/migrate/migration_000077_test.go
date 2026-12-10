package migrate_test

import (
	"context"
	"strings"
	"testing"

	"github.com/PatchMon/PatchMon/server-source-code/internal/migrate"
	"github.com/PatchMon/PatchMon/server-source-code/internal/pgtest"
)

// TestMigration000077RoundTrip takes the persistence checks migration down
// and back up, and checks each direction adds or removes what it should.
func TestMigration000077RoundTrip(t *testing.T) {
	d := pgtest.Open(t)
	ctx := context.Background()
	m, err := migrate.Open(pgtest.URL(t))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = m.Close() }()
	top, dirty, err := m.Version()
	if err != nil || dirty || top < 77 {
		t.Fatalf("version %d dirty %v: %v", top, dirty, err)
	}

	state := func() (alerts int, baselineKinds, incidentKinds string) {
		t.Helper()
		if err := d.RawQueryRow(ctx, `SELECT count(*) FROM alert_config WHERE alert_type IN ('security_ssh_key_change', 'security_unit_change', 'security_new_kernel_module', 'security_kernel_taint', 'security_setuid_change')`).Scan(&alerts); err != nil {
			t.Fatal(err)
		}
		if err := d.RawQueryRow(ctx, `SELECT pg_get_constraintdef(oid) FROM pg_constraint WHERE conname = 'host_security_baseline_keys_kind_check'`).Scan(&baselineKinds); err != nil {
			t.Fatal(err)
		}
		if err := d.RawQueryRow(ctx, `SELECT pg_get_constraintdef(oid) FROM pg_constraint WHERE conname = 'security_incidents_kind_check'`).Scan(&incidentKinds); err != nil {
			t.Fatal(err)
		}
		return
	}

	if n, b, i := state(); n != 5 || !strings.Contains(b, "setuid") || !strings.Contains(b, "ssh_key") || !strings.Contains(i, "ssh_key") {
		t.Fatalf("before: %d %s %s", n, b, i)
	}
	if err := m.Migrate(76); err != nil {
		t.Fatalf("down to 76: %v", err)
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
	if n, b, i := state(); n != 0 || strings.Contains(b, "unit") || strings.Contains(b, "setuid") || strings.Contains(i, "ssh_key") || !strings.Contains(b, "outbound") {
		t.Fatalf("after down: %d %s %s", n, b, i)
	}
	if err := m.Migrate(77); err != nil {
		t.Fatalf("up to 77: %v", err)
	}
	if n, b, i := state(); n != 5 || !strings.Contains(b, "module") || !strings.Contains(i, "setuid") {
		t.Fatalf("after up: %d %s %s", n, b, i)
	}
}

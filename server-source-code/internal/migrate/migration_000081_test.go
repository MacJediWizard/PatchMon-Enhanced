package migrate_test

import (
	"context"
	"strings"
	"testing"

	"github.com/PatchMon/PatchMon/server-source-code/internal/migrate"
	"github.com/PatchMon/PatchMon/server-source-code/internal/pgtest"
)

// TestMigration000081RoundTrip takes the detection migration down and back
// up, and checks each direction adds or removes what it should.
func TestMigration000081RoundTrip(t *testing.T) {
	d := pgtest.Open(t)
	ctx := context.Background()
	m, err := migrate.Open(pgtest.URL(t))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = m.Close() }()
	top, dirty, err := m.Version()
	if err != nil || dirty || top < 81 {
		t.Fatalf("version %d dirty %v: %v", top, dirty, err)
	}

	type snapshot struct {
		alerts, columns int
		table           bool
		kinds           string
		incidentKinds   string
	}
	state := func() snapshot {
		t.Helper()
		var s snapshot
		if err := d.RawQueryRow(ctx, `SELECT count(*) FROM alert_config WHERE alert_type IN (
			'security_listener_missing', 'security_listener_missing_resolved', 'security_mac_denial', 'security_mac_denial_resolved',
			'security_config_perm_change', 'security_config_perm_change_resolved', 'security_sensitive_file_change', 'security_sensitive_file_change_resolved')`).Scan(&s.alerts); err != nil {
			t.Fatal(err)
		}
		if err := d.RawQueryRow(ctx, `SELECT count(*) FROM information_schema.columns WHERE table_schema = current_schema() AND (
			(table_name = 'settings' AND column_name = 'security_extra_config_paths') OR
			(table_name = 'hosts' AND column_name = 'security_extra_paths') OR
			(table_name = 'host_security_state' AND column_name = 'listener_misses'))`).Scan(&s.columns); err != nil {
			t.Fatal(err)
		}
		if err := d.RawQueryRow(ctx, `SELECT to_regclass('host_security_file_attrs') IS NOT NULL`).Scan(&s.table); err != nil {
			t.Fatal(err)
		}
		if err := d.RawQueryRow(ctx, `SELECT pg_get_constraintdef(oid) FROM pg_constraint WHERE conname = 'host_security_baseline_keys_kind_check'`).Scan(&s.kinds); err != nil {
			t.Fatal(err)
		}
		if err := d.RawQueryRow(ctx, `SELECT pg_get_constraintdef(oid) FROM pg_constraint WHERE conname = 'security_incidents_kind_check'`).Scan(&s.incidentKinds); err != nil {
			t.Fatal(err)
		}
		return s
	}

	if s := state(); s.alerts != 8 || s.columns != 3 || !s.table || !strings.Contains(s.kinds, "mac_denial") || !strings.Contains(s.incidentKinds, "perm_change") {
		t.Fatalf("before: %+v", s)
	}
	if err := m.Migrate(80); err != nil {
		t.Fatalf("down to 80: %v", err)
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
	if s := state(); s.alerts != 0 || s.columns != 0 || s.table || strings.Contains(s.kinds, "mac_denial") || !strings.Contains(s.kinds, "setuid") ||
		strings.Contains(s.incidentKinds, "perm_change") || !strings.Contains(s.incidentKinds, "setuid") {
		t.Fatalf("after down: %+v", s)
	}
	if err := m.Migrate(81); err != nil {
		t.Fatalf("up to 81: %v", err)
	}
	if s := state(); s.alerts != 8 || s.columns != 3 || !s.table || !strings.Contains(s.kinds, "mac_denial") || !strings.Contains(s.incidentKinds, "perm_change") {
		t.Fatalf("after up: %+v", s)
	}
}

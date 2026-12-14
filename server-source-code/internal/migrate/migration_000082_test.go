package migrate_test

import (
	"context"
	"testing"

	"github.com/PatchMon/PatchMon/server-source-code/internal/migrate"
	"github.com/PatchMon/PatchMon/server-source-code/internal/pgtest"
)

// TestMigration000082RoundTrip takes the scoring migration down and back up,
// and checks each direction adds or removes what it should.
func TestMigration000082RoundTrip(t *testing.T) {
	d := pgtest.Open(t)
	ctx := context.Background()
	m, err := migrate.Open(pgtest.URL(t))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = m.Close() }()
	top, dirty, err := m.Version()
	if err != nil || dirty || top < 82 {
		t.Fatalf("version %d dirty %v: %v", top, dirty, err)
	}

	type snapshot struct {
		alerts, columns, constraints int
		// routes counts the new event types on routes; stray counts routes
		// that have a new type twice.
		routes, stray int
	}
	state := func() snapshot {
		t.Helper()
		var s snapshot
		if err := d.RawQueryRow(ctx, `SELECT count(*) FROM alert_config WHERE alert_type IN (
			'security_process_surge', 'security_process_surge_resolved', 'security_connection_surge', 'security_connection_surge_resolved',
			'security_audit_anomaly', 'security_audit_anomaly_resolved')`).Scan(&s.alerts); err != nil {
			t.Fatal(err)
		}
		if err := d.RawQueryRow(ctx, `SELECT count(*) FROM information_schema.columns WHERE table_schema = current_schema() AND (
			(table_name = 'settings' AND column_name IN ('security_ewma_alpha', 'security_anomaly_sigmas', 'security_band_elevated',
				'security_band_high', 'security_band_critical', 'security_risk_fire', 'security_risk_clear', 'security_interval_s',
				'ai_policy_level', 'ai_command_allowlist')) OR
			(table_name = 'hosts' AND column_name = 'security_interval_s') OR
			(table_name = 'host_security_state' AND column_name = 'anomaly_state'))`).Scan(&s.columns); err != nil {
			t.Fatal(err)
		}
		if err := d.RawQueryRow(ctx, `SELECT count(*) FROM pg_constraint WHERE conname IN (
			'settings_security_ewma_alpha_check', 'settings_security_anomaly_sigmas_check', 'settings_security_bands_check',
			'settings_security_risk_alert_check', 'settings_security_interval_s_check', 'settings_ai_policy_level_check',
			'hosts_security_interval_s_check')`).Scan(&s.constraints); err != nil {
			t.Fatal(err)
		}
		if err := d.RawQueryRow(ctx, `SELECT count(*) FROM notification_routes r, jsonb_array_elements_text(r.event_types) e
			WHERE e IN ('security_process_surge', 'security_connection_surge', 'security_audit_anomaly')`).Scan(&s.routes); err != nil {
			t.Fatal(err)
		}
		if err := d.RawQueryRow(ctx, `SELECT count(*) FROM (SELECT r.id, e FROM notification_routes r, jsonb_array_elements_text(r.event_types) e
			WHERE e IN ('security_process_surge', 'security_connection_surge', 'security_audit_anomaly') GROUP BY r.id, e HAVING count(*) > 1) x`).Scan(&s.stray); err != nil {
			t.Fatal(err)
		}
		return s
	}

	// The seeded host security route gets all three new types (when the seed
	// row exists); other routes only gain them if they carry the related type.
	var seeded int
	if err := d.RawQueryRow(ctx, `SELECT count(*) FROM notification_routes WHERE id = 'internal-alerts-host-security'`).Scan(&seeded); err != nil {
		t.Fatal(err)
	}
	before := state()
	if before.alerts != 6 || before.columns != 12 || before.constraints != 7 || before.routes < 3*seeded || before.stray != 0 {
		t.Fatalf("before: %+v (seeded %d)", before, seeded)
	}
	if err := m.Migrate(81); err != nil {
		t.Fatalf("down to 81: %v", err)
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
	if err := m.Migrate(82); err != nil {
		t.Fatalf("up to 82: %v", err)
	}
	if s := state(); s.alerts != 6 || s.columns != 12 || s.constraints != 7 || s.routes < 3*seeded || s.stray != 0 {
		t.Fatalf("after up: %+v", s)
	}
	var tuning string
	if err := d.RawQueryRow(ctx, `SELECT concat_ws(',', security_ewma_alpha, security_anomaly_sigmas, security_band_elevated, security_band_high,
		security_band_critical, security_risk_fire, security_risk_clear, security_interval_s, ai_policy_level, ai_command_allowlist)
		FROM settings LIMIT 1`).Scan(&tuning); err == nil && tuning != "0.02,3,16,40,70,16,12,300,normal,[]" {
		t.Fatalf("defaults after up: %s", tuning)
	}
}

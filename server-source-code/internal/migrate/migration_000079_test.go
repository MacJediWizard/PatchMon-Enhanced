package migrate_test

import (
	"context"
	"testing"
)

func TestMigration000079UpDown(t *testing.T) {
	d, m, top := openAt000078(t)
	if top < 79 {
		t.Fatalf("top version %d", top)
	}
	ctx := context.Background()
	state := func() (tables, cols int) {
		t.Helper()
		if err := d.RawQueryRow(ctx, `SELECT count(*) FROM information_schema.tables WHERE table_name = 'host_security_config_diffs'`).Scan(&tables); err != nil {
			t.Fatal(err)
		}
		if err := d.RawQueryRow(ctx, `SELECT count(*) FROM information_schema.columns WHERE table_name = 'settings'
			AND column_name IN ('ai_config_explain_enabled', 'ai_incident_story_enabled', 'security_config_diffs_enabled')`).Scan(&cols); err != nil {
			t.Fatal(err)
		}
		return
	}
	if tb, c := state(); tb != 1 || c != 3 {
		t.Fatalf("before: tables %d columns %d", tb, c)
	}
	if err := m.Migrate(78); err != nil {
		t.Fatalf("down to 78: %v", err)
	}
	if tb, c := state(); tb != 0 || c != 0 {
		t.Fatalf("after down: tables %d columns %d", tb, c)
	}
	if _, err := d.Exec(ctx, `INSERT INTO ai_runs (id, feature, status) VALUES ('m79-down', 'config_explain', 'ok')`); err == nil {
		_, _ = d.Exec(ctx, `DELETE FROM ai_runs WHERE id = 'm79-down'`)
		t.Error("config_explain accepted after down")
	}
	if err := m.Migrate(79); err != nil {
		t.Fatalf("up to 79: %v", err)
	}
	if tb, c := state(); tb != 1 || c != 3 {
		t.Fatalf("after up: tables %d columns %d", tb, c)
	}
}

func TestMigration000079SettingsDefaults(t *testing.T) {
	d, _, _ := openAt000078(t)
	ctx := context.Background()
	rows, err := d.Raw(ctx, `SELECT column_name, column_default FROM information_schema.columns WHERE table_name = 'settings'
		AND column_name IN ('ai_config_explain_enabled', 'ai_incident_story_enabled', 'security_config_diffs_enabled')`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	got := map[string]string{}
	for rows.Next() {
		var name, def string
		if err := rows.Scan(&name, &def); err != nil {
			t.Fatal(err)
		}
		got[name] = def
	}
	want := map[string]string{"ai_config_explain_enabled": "false", "ai_incident_story_enabled": "false", "security_config_diffs_enabled": "true"}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s default %q, want %q", k, got[k], v)
		}
	}
}

func TestMigration000079FeatureCheck(t *testing.T) {
	d, _, _ := openAt000078(t)
	ctx := context.Background()
	t.Cleanup(func() { _, _ = d.Exec(ctx, `DELETE FROM ai_runs WHERE id LIKE 'm79-%'`) })
	for _, f := range []string{"config_explain", "incident_story", "accept_hint", "patch_priority", "triage", "brief", "correlation", "review"} {
		if _, err := d.Exec(ctx, `INSERT INTO ai_runs (id, feature, status, input_digest) VALUES ($1, $2, 'ok', 'abc')`, "m79-"+f, f); err != nil {
			t.Errorf("feature %s refused: %v", f, err)
		}
	}
	if _, err := d.Exec(ctx, `INSERT INTO ai_runs (id, feature, status) VALUES ('m79-bogus', 'bogus', 'ok')`); err == nil {
		t.Error("unknown feature accepted")
	}
}

func TestMigration000079DiffUniqueAndCascade(t *testing.T) {
	d, _, _ := openAt000078(t)
	ctx := context.Background()
	if _, err := d.Exec(ctx, `INSERT INTO hosts (id, friendly_name, os_type, os_version, updated_at, api_id, api_key)
		VALUES ('m79-host', 'm79', 'linux', '1', now(), 'm79-a', 'm79-k')`); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(ctx, `DELETE FROM hosts WHERE id = 'm79-host'`) })
	ins := func(id, before, after string) error {
		_, err := d.Exec(ctx, `INSERT INTO host_security_config_diffs (id, host_id, path, source, sha256_before, sha256_after, status)
			VALUES ($1, 'm79-host', '/etc/cron.d/x', 'config', $2, $3, 'ok')`, id, before, after)
		return err
	}
	if err := ins("m79-d1", "aa", "bb"); err != nil {
		t.Fatal(err)
	}
	if err := ins("m79-d2", "aa", "bb"); err == nil {
		t.Error("duplicate (before, after) accepted")
	}
	// A revert (B -> A after A -> B) is a different change.
	if err := ins("m79-d3", "bb", "aa"); err != nil {
		t.Errorf("revert refused: %v", err)
	}
	// Same after with a different before is a different change too.
	if err := ins("m79-d4", "cc", "bb"); err != nil {
		t.Errorf("different before refused: %v", err)
	}
	if _, err := d.Exec(ctx, `INSERT INTO host_security_config_diffs (id, host_id, path, source, sha256_after, status)
		VALUES ('m79-bad', 'm79-host', '/etc/x', 'config', 'zz', 'nope')`); err == nil {
		t.Error("unknown status accepted")
	}
	if _, err := d.Exec(ctx, `DELETE FROM hosts WHERE id = 'm79-host'`); err != nil {
		t.Fatal(err)
	}
	var n int
	if err := d.RawQueryRow(ctx, `SELECT count(*) FROM host_security_config_diffs WHERE host_id = 'm79-host'`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Errorf("%d diffs survived host delete", n)
	}
}

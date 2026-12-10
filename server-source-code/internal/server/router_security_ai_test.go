package server

import (
	"context"
	"strings"
	"testing"

	"github.com/google/uuid"
)

// aiRunFixture adds a host with an open new_outbound event, a stored accept
// hint and patch note, and turns both AI features on. It restores settings.
func aiRunFixture(t *testing.T, e *apiTokenEnv) (hostID, eventID string) {
	t.Helper()
	ctx := context.Background()
	hostID, eventID = uuid.NewString(), uuid.NewString()
	run := func(q string, args ...any) {
		t.Helper()
		if _, err := e.d.Exec(ctx, q, args...); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	var enabled, insightsOn, hints, notes bool
	var provider, key *string
	if err := e.d.RawQueryRow(ctx, `SELECT ai_enabled, ai_insights_enabled, ai_accept_hints_enabled, ai_patch_priority_enabled, ai_provider, ai_api_key FROM settings LIMIT 1`).
		Scan(&enabled, &insightsOn, &hints, &notes, &provider, &key); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = e.d.Exec(ctx, `UPDATE settings SET ai_enabled = $1, ai_insights_enabled = $2, ai_accept_hints_enabled = $3, ai_patch_priority_enabled = $4, ai_provider = $5, ai_api_key = $6`,
			enabled, insightsOn, hints, notes, provider, key)
		_, _ = e.d.Exec(ctx, `DELETE FROM ai_runs WHERE subject_id IN ($1, $2)`, hostID, eventID)
		_, _ = e.d.Exec(ctx, `DELETE FROM host_security_events WHERE host_id = $1`, hostID)
		_, _ = e.d.Exec(ctx, `DELETE FROM hosts WHERE id = $1`, hostID)
	})
	run(`UPDATE settings SET ai_enabled = true, ai_provider = 'openai', ai_api_key = 'stored', ai_insights_enabled = true,
		ai_accept_hints_enabled = true, ai_patch_priority_enabled = true`)
	run(`INSERT INTO hosts (id, friendly_name, os_type, os_version, updated_at, api_id, api_key, security_enabled)
		VALUES ($1, 'tok-ai', 'linux', '1', now(), $1, $1, true)`, hostID)
	run(`INSERT INTO host_security_events (id, host_id, type, severity, condition_key, evidence)
		VALUES ($1, $2, 'new_outbound', 'warning', $1, '{"ip":"93.184.216.34","port":443,"proto":"tcp","comm":"curl","exe":"/usr/bin/curl","key":"curl:443","count":1}')`, eventID, hostID)
	run(`INSERT INTO ai_runs (id, feature, status, subject_type, subject_id, output) VALUES
		($1, 'accept_hint', 'ok', 'security_event', $2, '{"verdict":"likely_expected","items":[]}'),
		($3, 'patch_priority', 'ok', 'host', $4, '{"items":[]}')`, uuid.NewString(), eventID, uuid.NewString(), hostID)
	return hostID, eventID
}

func TestEventContextOmitsAIForAPIToken(t *testing.T) {
	e := newApiTokenEnv(t)
	admin := e.user("superadmin")
	hostID, eventID := aiRunFixture(t, e)
	path := "/hosts/" + hostID + "/security/events/" + eventID + "/context"

	// A session sees the hint; this proves the token check below is not vacuous.
	e.want(e.do("GET", path, e.login(admin), ""), 200, `"ai_hint":{`)

	rec := e.do("GET", path, e.token(admin.ID, "can_view_hosts"), "")
	e.want(rec, 200, `"facts":[{`)
	if strings.Contains(rec.Body.String(), `"ai_`) || strings.Contains(rec.Body.String(), "likely_expected") {
		t.Fatalf("token body carries AI output: %s", rec.Body.String())
	}
}

func TestPatchPriorityOmitsAIForAPIToken(t *testing.T) {
	e := newApiTokenEnv(t)
	admin := e.user("superadmin")
	hostID, _ := aiRunFixture(t, e)
	path := "/hosts/" + hostID + "/security/patch-priority"

	e.want(e.do("GET", path, e.login(admin), ""), 200, `"ai_note_available":true`)

	rec := e.do("GET", path, e.token(admin.ID, "can_view_hosts"), "")
	e.want(rec, 200, `"items":`)
	if strings.Contains(rec.Body.String(), `"ai_`) {
		t.Fatalf("token body carries AI keys: %s", rec.Body.String())
	}
	fleet := e.do("GET", "/security/patch-priority", e.token(admin.ID, "can_view_hosts"), "")
	e.want(fleet, 200, `"items":`)
	if strings.Contains(fleet.Body.String(), `"ai_`) {
		t.Fatalf("fleet token body carries AI keys: %s", fleet.Body.String())
	}
}

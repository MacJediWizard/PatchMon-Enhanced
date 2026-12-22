package handler

import (
	"context"
	"encoding/json"
	"net/http"
	"slices"
	"testing"

	"github.com/PatchMon/PatchMon/server-source-code/internal/middleware"
	"github.com/PatchMon/PatchMon/server-source-code/internal/store"
	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
)

func (x *securityViewHarness) bulkRouter(role string) chi.Router {
	r := x.router(role)
	r.With(middleware.RequirePermission("can_view_hosts", x.perms)).Get("/security/hosts/settings", x.h.ListHostSettings)
	r.With(middleware.RequirePermission("can_manage_hosts", x.perms)).Put("/security/hosts/settings", x.h.BulkUpdateSettings)
	return r
}

type bulkHostRow struct {
	HostID     string   `json:"host_id"`
	Enabled    bool     `json:"enabled"`
	Collectors []string `json:"collectors"`
	IntervalS  *int     `json:"interval_s"`
}

func (x *securityViewHarness) hostSettings(t *testing.T, r http.Handler) map[string]bulkHostRow {
	t.Helper()
	w := do(r, http.MethodGet, "/security/hosts/settings", "", nil)
	if w.Code != http.StatusOK {
		t.Fatalf("list: %d %s", w.Code, w.Body)
	}
	var body struct {
		Hosts       []bulkHostRow `json:"hosts"`
		Recommended []string      `json:"recommended"`
		Available   []string      `json:"available"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if len(body.Recommended) == 0 || len(body.Available) == 0 {
		t.Fatalf("recommended/available missing: %s", w.Body)
	}
	out := map[string]bulkHostRow{}
	for _, h := range body.Hosts {
		out[h.HostID] = h
	}
	return out
}

func TestSecurityBulkSettings(t *testing.T) {
	x := newSecurityViewHarness(t)
	ctx := context.Background()
	other := "sec-" + uuid.NewString()
	if _, err := x.d.Exec(ctx, `INSERT INTO hosts (id, friendly_name, os_type, os_version, updated_at, api_id, api_key)
		VALUES ($1, $1, 'linux', '1', now(), $1, $1)`, other); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = x.d.Exec(ctx, `DELETE FROM hosts WHERE id = $1`, other) })
	admin, viewer := x.bulkRouter("admin"), x.bulkRouter("readonly")

	// Hosts with the watchdog off are listed, so it can be turned on here.
	got := x.hostSettings(t, viewer)
	if h, ok := got[x.host]; !ok || h.Enabled || len(h.Collectors) != 0 {
		t.Fatalf("host before: %+v %v", h, ok)
	}
	if _, ok := got[other]; !ok {
		t.Fatal("second host missing")
	}

	both := `"host_ids":["` + x.host + `","` + other + `"]`
	if w := do(viewer, http.MethodPut, "/security/hosts/settings", `{`+both+`,"enabled":true}`, nil); w.Code != http.StatusForbidden {
		t.Fatalf("viewer put: %d", w.Code)
	}
	for name, body := range map[string]string{
		"no hosts":      `{"host_ids":[],"enabled":true}`,
		"no checks":     `{` + both + `,"enabled":true}`,
		"unknown check": `{` + both + `,"collectors":{"nope":true}}`,
		"bad interval":  `{` + both + `,"interval_s":5}`,
		"text interval": `{` + both + `,"interval_s":"fast"}`,
		"nothing":       `{` + both + `}`,
		"bad json":      `{`,
	} {
		if w := do(admin, http.MethodPut, "/security/hosts/settings", body, nil); w.Code != http.StatusBadRequest {
			t.Fatalf("%s: %d %s", name, w.Code, w.Body)
		}
	}
	// A rejected change leaves every host as it was.
	if h := x.hostSettings(t, viewer)[x.host]; h.Enabled {
		t.Fatalf("rejected change applied: %+v", h)
	}

	w := do(admin, http.MethodPut, "/security/hosts/settings",
		`{`+both+`,"enabled":true,"collectors":{"auth":true,"listeners":true},"interval_s":600}`, nil)
	if w.Code != http.StatusOK {
		t.Fatalf("enable: %d %s", w.Code, w.Body)
	}
	got = x.hostSettings(t, viewer)
	for _, id := range []string{x.host, other} {
		h := got[id]
		if !h.Enabled || !slices.Equal(h.Collectors, []string{"auth", "listeners"}) || h.IntervalS == nil || *h.IntervalS != 600 {
			t.Fatalf("%s after enable: %+v", id, h)
		}
		rows, err := x.d.Raw(ctx, `SELECT 1 FROM host_security_salts WHERE host_id = $1`, id)
		if err != nil {
			t.Fatal(err)
		}
		hasSalt := rows.Next()
		rows.Close()
		if !hasSalt {
			t.Fatalf("%s: no salt after enable", id)
		}
	}
	// One audit row per host, with the interval before and after.
	bulkAudits := func() []map[string]any {
		var out []map[string]any
		for _, a := range x.audits(t) {
			if a.Event == auditEventSecuritySettings && a.Success && a.Details["bulk"] == true {
				out = append(out, a.Details)
			}
		}
		return out
	}
	rowsAudit := bulkAudits()
	if len(rowsAudit) != 2 {
		t.Fatalf("want an audit row per host, got %d", len(rowsAudit))
	}
	for _, a := range rowsAudit {
		if a["interval_s"] != float64(600) || a["before_interval_s"] != nil || a["before_enabled"] != false {
			t.Fatalf("enable audit %v", a)
		}
	}

	// A patch changes only the checks it names; unknown ids are reported.
	w = do(admin, http.MethodPut, "/security/hosts/settings",
		`{"host_ids":["`+x.host+`","missing-host"],"collectors":{"listeners":false,"ssh_keys":true},"interval_s":null}`, nil)
	if w.Code != http.StatusOK {
		t.Fatalf("patch: %d %s", w.Code, w.Body)
	}
	var res struct {
		Updated []store.SecurityBulkHost `json:"updated"`
		Skipped []string                 `json:"skipped"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &res); err != nil {
		t.Fatal(err)
	}
	if len(res.Updated) != 1 || !slices.Equal(res.Skipped, []string{"missing-host"}) {
		t.Fatalf("patch result: %s", w.Body)
	}
	got = x.hostSettings(t, viewer)
	if h := got[x.host]; !slices.Equal(h.Collectors, []string{"auth", "ssh_keys"}) || h.IntervalS != nil || !h.Enabled {
		t.Fatalf("host after patch: %+v", h)
	}
	if h := got[other]; !slices.Equal(h.Collectors, []string{"auth", "listeners"}) || h.IntervalS == nil {
		t.Fatalf("other host changed: %+v", h)
	}
	if rowsAudit = bulkAudits(); len(rowsAudit) != 3 {
		t.Fatalf("audit rows after patch %d, want 3", len(rowsAudit))
	}
	var patched map[string]any
	for _, a := range rowsAudit {
		if a["before_interval_s"] == float64(600) && a["host_id"] == x.host {
			patched = a
		}
	}
	if patched == nil || patched["interval_s"] != nil {
		t.Fatalf("patch audit %v", rowsAudit)
	}

	// Turning every check off while the watchdog stays on is refused.
	if w := do(admin, http.MethodPut, "/security/hosts/settings",
		`{"host_ids":["`+x.host+`"],"collectors":{"auth":false,"ssh_keys":false}}`, nil); w.Code != http.StatusBadRequest {
		t.Fatalf("empty checks: %d %s", w.Code, w.Body)
	}
	// Turning the watchdog off keeps the checks for next time.
	if w := do(admin, http.MethodPut, "/security/hosts/settings", `{"host_ids":["`+other+`"],"enabled":false}`, nil); w.Code != http.StatusOK {
		t.Fatalf("disable: %d %s", w.Code, w.Body)
	}
	if h := x.hostSettings(t, viewer)[other]; h.Enabled || len(h.Collectors) != 2 {
		t.Fatalf("other after disable: %+v", h)
	}
}

func TestSecuritySummaryOpenBreakdown(t *testing.T) {
	x := newSecurityViewHarness(t)
	ctx := context.Background()
	r := x.bulkRouter("admin")
	if w := do(r, http.MethodPut, "/hosts/"+x.host+"/security", `{"enabled":true,"collectors":{"auth":true}}`, nil); w.Code != http.StatusOK {
		t.Fatalf("enable: %d %s", w.Code, w.Body)
	}
	for i, ev := range [][2]string{{"new_listener", "warning"}, {"new_listener", "warning"}, {"new_listener", "critical"}, {"auth_burst", "info"}} {
		id := uuid.NewString()
		if _, err := x.d.Exec(ctx, `INSERT INTO host_security_events (id, host_id, type, severity, condition_key) VALUES ($1, $2, $3, $4, $5)`,
			id, x.host, ev[0], ev[1], id); err != nil {
			t.Fatal(i, err)
		}
	}
	resolved := uuid.NewString()
	if _, err := x.d.Exec(ctx, `INSERT INTO host_security_events (id, host_id, type, severity, condition_key, resolved_at) VALUES ($1, $2, 'auth_burst', 'info', $1, now())`,
		resolved, x.host); err != nil {
		t.Fatal(err)
	}
	before := func() map[[2]string]int {
		var sum store.FleetSecuritySummary
		w := do(r, http.MethodGet, "/security/summary", "", nil)
		if w.Code != http.StatusOK {
			t.Fatalf("summary: %d %s", w.Code, w.Body)
		}
		if err := json.Unmarshal(w.Body.Bytes(), &sum); err != nil {
			t.Fatal(err)
		}
		m := map[[2]string]int{}
		for _, c := range sum.OpenBreakdown {
			m[[2]string{c.Type, c.Severity}] = c.Events
		}
		return m
	}
	with := before()
	// Other tests share the database, so compare with the host's watchdog off.
	if w := do(r, http.MethodPut, "/hosts/"+x.host+"/security", `{"enabled":false,"collectors":{"auth":true}}`, nil); w.Code != http.StatusOK {
		t.Fatalf("disable: %d %s", w.Code, w.Body)
	}
	without := before()
	for k, want := range map[[2]string]int{{"new_listener", "warning"}: 2, {"new_listener", "critical"}: 1, {"auth_burst", "info"}: 1} {
		if got := with[k] - without[k]; got != want {
			t.Fatalf("%v: want %d more open, got %d", k, want, got)
		}
	}
}

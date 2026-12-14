package handler

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"testing"

	"github.com/PatchMon/PatchMon/server-source-code/internal/middleware"
	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
)

// detectRouter mounts the E1 detection routes with the permissions the real
// router uses.
func (x *securityViewHarness) detectRouter() chi.Router {
	r := chi.NewRouter()
	r.Use(func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			c := context.WithValue(req.Context(), middleware.UserIDKey, x.user)
			c = context.WithValue(c, middleware.UserRoleKey, "admin")
			next.ServeHTTP(w, req.WithContext(c))
		})
	})
	r.With(middleware.RequirePermission("can_manage_settings", x.perms)).Get("/settings/security/extra-paths", x.h.GetGlobalExtraPaths)
	r.With(middleware.RequirePermission("can_manage_settings", x.perms)).Put("/settings/security/extra-paths", x.h.UpdateGlobalExtraPaths)
	r.With(middleware.RequirePermission("can_manage_hosts", x.perms)).Post("/hosts/{hostId}/security/events/{eventId}/stop-expecting", x.h.StopExpecting)
	r.With(middleware.RequirePermission("can_view_hosts", x.perms)).Get("/hosts/{hostId}/security/extra-paths", x.h.GetHostExtraPaths)
	r.With(middleware.RequirePermission("can_manage_hosts", x.perms)).Put("/hosts/{hostId}/security/extra-paths", x.h.UpdateHostExtraPaths)
	r.With(middleware.RequirePermission("can_view_hosts", x.perms)).Get("/hosts/{hostId}/security/files", x.h.GetFiles)
	return r
}

type extraPathsBody struct {
	Paths     []string `json:"paths"`
	Global    []string `json:"global"`
	Effective []string `json:"effective"`
	Dropped   []string `json:"dropped"`
}

func TestSecurityDetectEndpoints(t *testing.T) {
	x := newSecurityViewHarness(t)
	r := x.detectRouter()
	ctx := context.Background()
	base := "/hosts/" + x.host + "/security"

	// Global paths: saved, read back, a bad path refused and audited.
	var old struct{ Paths []string }
	w := do(r, http.MethodGet, "/settings/security/extra-paths", "", nil)
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &old) != nil {
		t.Fatalf("get global: %d %s", w.Code, w.Body)
	}
	oldBody, _ := json.Marshal(map[string]any{"paths": old.Paths})
	t.Cleanup(func() { do(r, http.MethodPut, "/settings/security/extra-paths", string(oldBody), nil) })
	w = do(r, http.MethodPut, "/settings/security/extra-paths", `{"paths":["/opt/app/app.conf","/opt/app/app.conf"]}`, nil)
	if w.Code == http.StatusConflict {
		t.Skip("no settings row in this database")
	}
	var got extraPathsBody
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &got) != nil || !slices.Equal(got.Paths, []string{"/opt/app/app.conf"}) {
		t.Fatalf("put global: %d %s", w.Code, w.Body)
	}
	if a := x.lastAudit(t); a.Event != auditEventSecurityExtraPathsGlobal || !a.Success {
		t.Fatalf("global audit %+v", a)
	}
	for _, bad := range []string{`{"paths":["/home/alice/app.conf"]}`, `{"paths":["/etc/app/**.conf"]}`, `{"paths":["/etc/a\u001bb"]}`, `{"paths":["relative"]}`} {
		if w := do(r, http.MethodPut, "/settings/security/extra-paths", bad, nil); w.Code != http.StatusBadRequest {
			t.Errorf("global %s: %d %s", bad, w.Code, w.Body)
		}
		if a := x.lastAudit(t); a.Event != auditEventSecurityExtraPathsGlobal || a.Success {
			t.Errorf("refused global audit %+v", a)
		}
	}
	if w := do(r, http.MethodPut, "/settings/security/extra-paths", `not json`, nil); w.Code != http.StatusBadRequest {
		t.Errorf("not json: %d", w.Code)
	}

	// Host paths: unknown host 404, saved, merged view with effective and dropped.
	if w := do(r, http.MethodGet, "/hosts/missing/security/extra-paths", "", nil); w.Code != http.StatusNotFound {
		t.Errorf("unknown host get: %d", w.Code)
	}
	if w := do(r, http.MethodPut, "/hosts/missing/security/extra-paths", `{"paths":[]}`, nil); w.Code != http.StatusNotFound {
		t.Errorf("unknown host put: %d", w.Code)
	}
	var hostPaths []string
	for i := range 50 {
		hostPaths = append(hostPaths, fmt.Sprintf("/etc/h%02d.conf", i))
	}
	body, _ := json.Marshal(map[string]any{"paths": hostPaths})
	w = do(r, http.MethodPut, base+"/extra-paths", string(body), nil)
	got = extraPathsBody{}
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &got) != nil {
		t.Fatalf("put host: %d %s", w.Code, w.Body)
	}
	// The host's 50 fill the cap: every global path is reported as dropped.
	if len(got.Paths) != 50 || len(got.Effective) != 50 || got.Dropped == nil || got.Global == nil {
		t.Fatalf("host view %+v", got)
	}
	for _, g := range got.Global {
		if !slices.Contains(got.Dropped, g) {
			t.Errorf("global %s neither sent nor dropped", g)
		}
	}
	if a := x.lastAudit(t); a.Event != auditEventSecurityExtraPathsHost || !a.Success || a.Details["host_id"] != x.host {
		t.Fatalf("host audit %+v", a)
	}
	if w := do(r, http.MethodPut, base+"/extra-paths", `{"paths":["/var/lib/app/x.conf"]}`, nil); w.Code != http.StatusBadRequest {
		t.Errorf("path outside the roots: %d %s", w.Code, w.Body)
	}
	if a := x.lastAudit(t); a.Event != auditEventSecurityExtraPathsHost || a.Success {
		t.Errorf("refused host audit %+v", a)
	}
	w = do(r, http.MethodPut, base+"/extra-paths", `{"paths":["/srv/site/app.ini"]}`, nil)
	got = extraPathsBody{}
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &got) != nil || !slices.Contains(got.Effective, "/srv/site/app.ini") || len(got.Dropped) != 0 {
		t.Fatalf("small host list: %d %s", w.Code, w.Body)
	}

	// Files: unknown host 404, empty list, then a stored row.
	if w := do(r, http.MethodGet, "/hosts/missing/security/files", "", nil); w.Code != http.StatusNotFound {
		t.Errorf("unknown host files: %d", w.Code)
	}
	if w := do(r, http.MethodGet, base+"/files", "", nil); w.Code != http.StatusOK || w.Body.String() != "{\"files\":[]}\n" && w.Body.String() != `{"files":[]}` {
		t.Errorf("no files: %d %q", w.Code, w.Body)
	}
	if _, err := x.d.Exec(ctx, `INSERT INTO host_security_file_attrs (host_id, kind, path, sha256, mode, owner, mtime, updated_at)
		VALUES ($1, 'config', '/etc/ssh/sshd_config', 'abc', '0600', 'root:root', now(), now())`, x.host); err != nil {
		t.Fatal(err)
	}
	var files struct {
		Files []map[string]any `json:"files"`
	}
	w = do(r, http.MethodGet, base+"/files", "", nil)
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &files) != nil || len(files.Files) != 1 ||
		files.Files[0]["path"] != "/etc/ssh/sshd_config" || files.Files[0]["mode"] != "0600" || files.Files[0]["mtime"] == nil ||
		files.Files[0]["pkg"] != "" || files.Files[0]["state"] != "new" {
		t.Fatalf("files: %d %s", w.Code, w.Body)
	}

	// Stop expecting: only a listener_missing alert is accepted.
	addEvent := func(typ, key string) string {
		id := uuid.NewString()
		if _, err := x.d.Exec(ctx, `INSERT INTO host_security_events (id, host_id, type, severity, condition_key) VALUES ($1, $2, $3, 'warning', $4)`,
			id, x.host, typ, key); err != nil {
			t.Fatal(err)
		}
		return id
	}
	if _, err := x.d.Exec(ctx, `INSERT INTO host_security_baseline_keys (host_id, kind, key) VALUES ($1, 'listener', 'tcp:22')`, x.host); err != nil {
		t.Fatal(err)
	}
	newL := addEvent("new_listener", "listener:"+x.host+":tcp:4444")
	missing := addEvent("listener_missing", "lmiss:"+x.host+":tcp:22")
	if w := do(r, http.MethodPost, "/hosts/missing/security/events/"+missing+"/stop-expecting", "", nil); w.Code != http.StatusNotFound {
		t.Errorf("unknown host: %d", w.Code)
	}
	if w := do(r, http.MethodPost, base+"/events/"+uuid.NewString()+"/stop-expecting", "", nil); w.Code != http.StatusNotFound {
		t.Errorf("unknown event: %d", w.Code)
	}
	if w := do(r, http.MethodPost, base+"/events/"+newL+"/stop-expecting", "", nil); w.Code != http.StatusConflict {
		t.Errorf("new_listener: %d %s", w.Code, w.Body)
	}
	if a := x.lastAudit(t); a.Event != auditEventSecurityStopExpecting || a.Success || a.Details["event_id"] != newL {
		t.Errorf("refused stop audit %+v", a)
	}
	w = do(r, http.MethodPost, base+"/events/"+missing+"/stop-expecting", "", nil)
	if w.Code != http.StatusOK || w.Body.String() != "{\"key\":\"tcp:22\"}\n" && w.Body.String() != `{"key":"tcp:22"}` {
		t.Fatalf("stop expecting: %d %q", w.Code, w.Body)
	}
	if a := x.lastAudit(t); a.Event != auditEventSecurityStopExpecting || !a.Success || a.Details["key"] != "tcp:22" || a.Details["host_id"] != x.host {
		t.Errorf("stop audit %+v", a)
	}
	var keys, open int
	if err := x.d.RawQueryRow(ctx, `SELECT (SELECT count(*) FROM host_security_baseline_keys WHERE host_id = $1 AND kind = 'listener'),
		(SELECT count(*) FROM host_security_events WHERE id = $2 AND resolved_at IS NULL)`, x.host, missing).Scan(&keys, &open); err != nil {
		t.Fatal(err)
	}
	if keys != 0 || open != 0 {
		t.Errorf("after stop: %d listener keys, %d open", keys, open)
	}
}

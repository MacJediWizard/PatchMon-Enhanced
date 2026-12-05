package handler

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/PatchMon/PatchMon/server-source-code/internal/pgtest"
	"github.com/PatchMon/PatchMon/server-source-code/internal/store"
	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
)

func newSecurityRouter(t *testing.T) (chi.Router, string) {
	t.Helper()
	ctx := context.Background()
	d := pgtest.Open(t)
	id := "sec-" + uuid.NewString()
	if _, err := d.Exec(ctx, `INSERT INTO hosts (id, friendly_name, os_type, os_version, updated_at, api_id, api_key)
		VALUES ($1, $1, 'linux', '1', now(), $1, 'secret-key')`, id); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(ctx, `DELETE FROM hosts WHERE id = $1`, id) })
	h := NewSecurityHandler(store.NewSecurityStore(d), store.NewHostsStore(d), store.NewReportStore(d))
	r := chi.NewRouter()
	r.Post("/hosts/security/report", h.ReceiveReport)
	r.Get("/hosts/{hostId}/security", h.GetSettings)
	r.Put("/hosts/{hostId}/security", h.UpdateSettings)
	return r, id
}

func do(r http.Handler, method, path, body string, hdr map[string]string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	return w
}

func TestSecurityReportEndpoint(t *testing.T) {
	r, host := newSecurityRouter(t)
	agent := map[string]string{"X-API-ID": host, "X-API-KEY": "secret-key"}
	body := `{"schema":1,"collected_at":"` + time.Now().UTC().Format(time.RFC3339) + `","collectors":{"listeners":{"status":"ok","hash":"h1","data":[{"proto":"tcp","port":22,"proc":"sshd"}]}}}`

	if w := do(r, http.MethodPost, "/hosts/security/report", body, nil); w.Code != http.StatusUnauthorized {
		t.Fatalf("no credentials: %d", w.Code)
	}
	if w := do(r, http.MethodPost, "/hosts/security/report", body, map[string]string{"X-API-ID": host, "X-API-KEY": "wrong"}); w.Code != http.StatusUnauthorized {
		t.Fatalf("wrong key: %d", w.Code)
	}
	if w := do(r, http.MethodPost, "/hosts/security/report", body, agent); w.Code != http.StatusConflict {
		t.Fatalf("monitoring off must be 409, got %d %s", w.Code, w.Body)
	}

	if w := do(r, http.MethodPut, "/hosts/"+host+"/security", `{"enabled":true,"collectors":{"argv":true}}`, nil); w.Code != http.StatusBadRequest {
		t.Fatalf("unknown collector: %d", w.Code)
	}
	if w := do(r, http.MethodPut, "/hosts/missing/security", `{"enabled":true,"collectors":{"listeners":true}}`, nil); w.Code != http.StatusNotFound {
		t.Fatalf("unknown host: %d", w.Code)
	}
	w := do(r, http.MethodPut, "/hosts/"+host+"/security", `{"enabled":true,"collectors":{"listeners":true}}`, nil)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"listeners":true`) || !strings.Contains(w.Body.String(), `"recommended"`) {
		t.Fatalf("enable: %d %s", w.Code, w.Body)
	}

	if w := do(r, http.MethodPost, "/hosts/security/report", `{"schema":9}`, agent); w.Code != http.StatusBadRequest {
		t.Fatalf("bad schema: %d", w.Code)
	}
	if w := do(r, http.MethodPost, "/hosts/security/report", `{`, agent); w.Code != http.StatusBadRequest {
		t.Fatalf("bad json: %d", w.Code)
	}
	w = do(r, http.MethodPost, "/hosts/security/report", body, agent)
	if w.Code != http.StatusOK {
		t.Fatalf("report: %d %s", w.Code, w.Body)
	}
	var res map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &res); err != nil {
		t.Fatal(err)
	}
	if res["accepted"] != true || res["posture"] != "LEARNING" || res["expected_salt_id"] == "" || res["next_interval_s"] != float64(300) {
		t.Fatalf("response: %v", res)
	}
	if _, leaked := res["RecordActivity"]; leaked {
		t.Fatal("internal field leaked into the response")
	}
	if w := do(r, http.MethodGet, "/hosts/missing/security", "", nil); w.Code != http.StatusNotFound {
		t.Fatalf("get unknown host: %d", w.Code)
	}
}

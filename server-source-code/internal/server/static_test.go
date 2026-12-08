package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/go-chi/chi/v5"
)

// The SPA fallback is mounted as the root NotFound, and chi passes it down to
// the /api routers. Unknown API paths must still be JSON 404s.
func TestSPAHandlerAPIPathsAreJSON404(t *testing.T) {
	dist := fstest.MapFS{
		"index.html":    {Data: []byte("<!doctype html><title>app</title>")},
		"assets/app.js": {Data: []byte("console.log(1)")},
	}
	r := chi.NewRouter()
	r.Route("/api/v1", func(r chi.Router) {
		r.Get("/health", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })
	})
	r.NotFound(SPAHandler(dist).ServeHTTP)

	for _, p := range []string{"/api", "/api/", "/api/v1/nope", "/api/v1/hosts/x/nope", "/api/v2/anything"} {
		w := httptest.NewRecorder()
		r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, p, nil))
		if w.Code != http.StatusNotFound {
			t.Errorf("%s: status %d, want 404", p, w.Code)
		}
		if ct := w.Header().Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
			t.Errorf("%s: content type %q, want JSON", p, ct)
		}
		var body map[string]string
		if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil || body["error"] == "" {
			t.Errorf("%s: body %q is not a JSON error", p, w.Body.String())
		}
	}

	// The SPA keeps working: known routes, client-side routes and assets.
	cases := map[string]struct {
		code int
		body string
	}{
		"/api/v1/health":         {http.StatusOK, ""},
		"/":                      {http.StatusOK, "<title>app</title>"},
		"/compliance/frameworks": {http.StatusOK, "<title>app</title>"},
		"/api-docs":              {http.StatusOK, "<title>app</title>"}, // not under /api/
		"/assets/app.js":         {http.StatusOK, "console.log(1)"},
	}
	for p, want := range cases {
		w := httptest.NewRecorder()
		r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, p, nil))
		if w.Code != want.code || !strings.Contains(w.Body.String(), want.body) {
			t.Errorf("%s: got %d %q, want %d containing %q", p, w.Code, w.Body.String(), want.code, want.body)
		}
	}
}

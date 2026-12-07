package handler

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/PatchMon/PatchMon/server-source-code/internal/middleware"
	"github.com/PatchMon/PatchMon/server-source-code/internal/pgtest"
	"github.com/PatchMon/PatchMon/server-source-code/internal/store"
	"github.com/google/uuid"
)

// The account can be deactivated between authentication and the insert.
func TestCreateApiTokenForADeactivatedAccountIsRefused(t *testing.T) {
	ctx := context.Background()
	d := pgtest.Open(t)
	tokens := store.NewUserApiTokenStore(d)
	h := NewUserApiTokenHandler(tokens, store.NewPermissionsStore(d), nil, nil)

	id := uuid.NewString()
	if _, err := d.Exec(ctx, `INSERT INTO users (id, username, email, role, is_active, updated_at) VALUES ($1, $2, $3, 'admin', false, now())`, id, "u-"+id, id+"@example.test"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(ctx, `DELETE FROM users WHERE id = $1`, id) })

	rctx := context.WithValue(context.WithValue(ctx, middleware.UserIDKey, id), middleware.UserRoleKey, "admin")
	req := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(`{"name":"n","scopes":["can_view_hosts"]}`)).WithContext(rctx)
	rec := httptest.NewRecorder()
	h.Create(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403 (body %s)", rec.Code, rec.Body.String())
	}
	if items, err := tokens.List(ctx, id); err != nil || len(items) != 0 {
		t.Fatalf("tokens = %v, err = %v, want none", items, err)
	}
}

func TestConnectLink(t *testing.T) {
	const tok = "patchmon_abc+/="
	for _, tc := range []struct{ server, want string }{
		{"https://patchmon.example.com", "https://patchmon.example.com"},
		{" https://patchmon.example.com/ ", "https://patchmon.example.com"},
		{"http://10.0.0.5:3000//", "http://10.0.0.5:3000"},
		{"https://example.com/patchmon/", "https://example.com/patchmon"},
		{"", ""},
		{"ftp://example.com", ""},
		{"https://", ""},
		{"patchmon.example.com", ""},
		{"javascript:alert(1)", ""},
	} {
		link := connectLink(tc.server, tok)
		if tc.want == "" {
			if link != "" {
				t.Errorf("connectLink(%q) = %q, want none", tc.server, link)
			}
			continue
		}
		u, err := url.Parse(link)
		if err != nil || u.Scheme != "patchmon" || u.Host != "connect" {
			t.Fatalf("connectLink(%q) = %q, want patchmon://connect", tc.server, link)
		}
		if q := u.Query(); q.Get("server") != tc.want || q.Get("token") != tok {
			t.Errorf("connectLink(%q) query = %v, want server %q and the token intact", tc.server, q, tc.want)
		}
	}
}

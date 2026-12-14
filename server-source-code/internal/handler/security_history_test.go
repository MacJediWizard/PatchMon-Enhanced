package handler

import (
	"encoding/json"
	"net/http"
	"net/url"
	"testing"

	"github.com/PatchMon/PatchMon/server-source-code/internal/middleware"
	"github.com/PatchMon/PatchMon/server-source-code/internal/store"
)

func TestSecurityHistoryEndpoints(t *testing.T) {
	x := newSecurityViewHarness(t)
	r := x.router("admin")
	r.With(middleware.RequirePermission("can_view_hosts", x.perms)).Get("/hosts/{hostId}/security/history", x.h.GetHistory)
	r.With(middleware.RequirePermission("can_view_hosts", x.perms)).Get("/hosts/{hostId}/security/history/compare", x.h.CompareHistory)
	base := "/hosts/" + x.host + "/security"
	if w := do(r, http.MethodPut, base, `{"enabled":true,"collectors":{"listeners":true}}`, nil); w.Code != http.StatusOK {
		t.Fatalf("enable: %d %s", w.Code, w.Body)
	}
	x.sendReport(t, r, 0)
	x.sendReport(t, r, 4444)

	var h store.SecurityHistory
	w := do(r, http.MethodGet, base+"/history", "", nil)
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &h) != nil || len(h.Reports) != 2 || h.NextBefore != nil || h.Retention.Max == 0 {
		t.Fatalf("history: %d %s", w.Code, w.Body)
	}
	if !h.Reports[0].HasDetail || !h.Reports[1].HasDetail {
		t.Fatalf("both reports keep a snapshot: %s", w.Body)
	}
	var page store.SecurityHistory
	if w := do(r, http.MethodGet, base+"/history?limit=1", "", nil); w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &page) != nil ||
		len(page.Reports) != 1 || page.NextBefore == nil {
		t.Fatalf("page 1: %d %s", w.Code, w.Body)
	}
	before := url.QueryEscape(page.NextBefore.Format("2006-01-02T15:04:05.999999999Z07:00"))
	if w := do(r, http.MethodGet, base+"/history?limit=1&before="+before, "", nil); w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &page) != nil ||
		len(page.Reports) != 1 || page.Reports[0].ID != h.Reports[1].ID {
		t.Fatalf("page 2: %d %s", w.Code, w.Body)
	}
	for _, q := range []string{"?limit=0", "?limit=201", "?limit=x", "?before=yesterday"} {
		if w := do(r, http.MethodGet, base+"/history"+q, "", nil); w.Code != http.StatusBadRequest {
			t.Errorf("history%s: %d, want 400", q, w.Code)
		}
	}
	if w := do(r, http.MethodGet, "/hosts/missing/security/history", "", nil); w.Code != http.StatusNotFound {
		t.Errorf("unknown host: %d", w.Code)
	}

	var c store.SecurityReportCompare
	w = do(r, http.MethodGet, base+"/history/compare?from="+h.Reports[1].ID+"&to="+h.Reports[0].ID, "", nil)
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &c) != nil || !c.DetailCompared ||
		len(c.Listeners.Added) != 1 || c.Listeners.Added[0].Port != 4444 || len(c.Listeners.Removed) != 0 {
		t.Fatalf("compare: %d %s", w.Code, w.Body)
	}
	for q, code := range map[string]int{
		"?from=" + h.Reports[1].ID:              http.StatusBadRequest,
		"?to=" + h.Reports[0].ID:                http.StatusBadRequest,
		"?from=nope&to=" + h.Reports[0].ID:      http.StatusNotFound,
		"?from=" + h.Reports[1].ID + "&to=nope": http.StatusNotFound,
	} {
		if w := do(r, http.MethodGet, base+"/history/compare"+q, "", nil); w.Code != code {
			t.Errorf("compare%s: %d, want %d", q, w.Code, code)
		}
	}
	// Another host's report is not reachable through this host.
	if w := do(r, http.MethodGet, "/hosts/missing/security/history/compare?from=a&to=b", "", nil); w.Code != http.StatusNotFound {
		t.Errorf("unknown host compare: %d", w.Code)
	}
}

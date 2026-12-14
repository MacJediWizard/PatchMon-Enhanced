package handler

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"
)

func TestSecurityListenersEndpoint(t *testing.T) {
	x := newSecurityViewHarness(t)
	r := x.router("admin")
	base := "/hosts/" + x.host + "/security"
	if w := do(r, http.MethodGet, "/hosts/missing/security/listeners", "", nil); w.Code != http.StatusNotFound {
		t.Fatalf("unknown host: %d", w.Code)
	}
	if w := do(r, http.MethodPut, base, `{"enabled":true,"collectors":{"listeners":true}}`, nil); w.Code != http.StatusOK {
		t.Fatalf("enable: %d %s", w.Code, w.Body)
	}
	x.sendReport(t, r, 4444)
	var got struct {
		Listeners []struct {
			Proto, Addr, Proc, Pkg, Key, Source, State string
			Port                                       int
			LibPkgs                                    []string `json:"lib_pkgs"`
		} `json:"listeners"`
		Missing      []map[string]any `json:"missing"`
		MissingAfter int              `json:"missing_after"`
		Learning     bool             `json:"learning"`
	}
	w := do(r, http.MethodGet, base+"/listeners", "", nil)
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &got) != nil {
		t.Fatalf("listeners: %d %s", w.Code, w.Body)
	}
	if len(got.Listeners) != 2 || got.Missing == nil || len(got.Missing) != 0 || got.MissingAfter != 3 || !got.Learning {
		t.Fatalf("listeners body %s", w.Body)
	}
	for _, l := range got.Listeners {
		if l.Proto != "tcp" || l.Addr != "0.0.0.0" || l.Key == "" || l.Source != "learned" || l.State != "known" || l.LibPkgs == nil {
			t.Fatalf("listener %+v", l)
		}
	}
}

func TestSecurityAuditTimelineEndpoint(t *testing.T) {
	x := newSecurityViewHarness(t)
	r := x.router("admin")
	base := "/hosts/" + x.host + "/security"
	if w := do(r, http.MethodGet, "/hosts/missing/security/audit-timeline", "", nil); w.Code != http.StatusNotFound {
		t.Fatalf("unknown host: %d", w.Code)
	}
	for _, bad := range []string{"0", "721", "abc", "-1", "1.5"} {
		if w := do(r, http.MethodGet, base+"/audit-timeline?hours="+bad, "", nil); w.Code != http.StatusBadRequest {
			t.Fatalf("hours=%s: %d", bad, w.Code)
		}
	}
	if _, err := x.d.Exec(context.Background(), `INSERT INTO host_security_reports (id, host_id, collected_at, schema_version, posture, metrics) VALUES
		($1 || '-1', $1, now() - interval '2 hours', 1, 'HEALTHY', '{"privesc_count":3}'),
		($1 || '-2', $1, now() - interval '48 hours', 1, 'HEALTHY', '{"privesc_count":1}')`, x.host); err != nil {
		t.Fatal(err)
	}
	type point struct {
		ReportID string `json:"report_id"`
		Privesc  *int   `json:"privesc"`
		Su       *int   `json:"su"`
	}
	var got struct {
		Hours     int     `json:"hours"`
		Points    []point `json:"points"`
		Truncated bool    `json:"truncated"`
	}
	w := do(r, http.MethodGet, base+"/audit-timeline", "", nil)
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &got) != nil || got.Hours != 24 || got.Truncated ||
		len(got.Points) != 1 || got.Points[0].ReportID != x.host+"-1" || *got.Points[0].Privesc != 3 || got.Points[0].Su != nil {
		t.Fatalf("default: %d %s", w.Code, w.Body)
	}
	got.Points = nil
	w = do(r, http.MethodGet, base+"/audit-timeline?hours=720", "", nil)
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &got) != nil || got.Hours != 720 || len(got.Points) != 2 ||
		got.Points[0].ReportID != x.host+"-2" {
		t.Fatalf("720h: %d %s", w.Code, w.Body)
	}
}

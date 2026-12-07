package handler

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/PatchMon/PatchMon/server-source-code/internal/alerts"
	"github.com/PatchMon/PatchMon/server-source-code/internal/pgtest"
	"github.com/PatchMon/PatchMon/server-source-code/internal/store"
)

func TestHostHealthReport(t *testing.T) {
	ctx := context.Background()
	d := pgtest.OpenEmpty(t)
	h := NewHostHealthHandler(d, store.NewHostsStore(d))
	for _, q := range []string{
		`INSERT INTO hosts (id, friendly_name, os_type, os_version, updated_at, api_id, api_key, needs_reboot, needs_reboot_since)
			VALUES ('h1', 'web1', 'linux', '1', now(), 'a1', 'k1', true, now() - interval '30 days')`,
		`INSERT INTO hosts (id, friendly_name, os_type, os_version, updated_at, api_id, api_key)
			VALUES ('h2', 'web2', 'linux', '1', now(), 'a2', 'k2')`,
	} {
		if _, err := d.Exec(ctx, q); err != nil {
			t.Fatal(err)
		}
	}

	get := func(target string) (int, []alerts.HostHealthCheckReport) {
		t.Helper()
		rec := httptest.NewRecorder()
		h.Report(rec, httptest.NewRequest(http.MethodGet, target, nil))
		var body struct {
			Checks []alerts.HostHealthCheckReport `json:"checks"`
		}
		if rec.Code == http.StatusOK {
			if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
				t.Fatal(err)
			}
		}
		return rec.Code, body.Checks
	}
	reboot := func(checks []alerts.HostHealthCheckReport) []alerts.HostHealthFinding {
		t.Helper()
		if len(checks) != 7 {
			t.Fatalf("want 7 checks, got %d", len(checks))
		}
		for _, c := range checks {
			if c.Findings == nil {
				t.Fatalf("%s: findings must be [] not null", c.AlertType)
			}
			if c.AlertType == "host_reboot_overdue" {
				return c.Findings
			}
		}
		t.Fatal("no reboot check")
		return nil
	}

	code, checks := get("/api/v1/reports/host-health")
	if code != http.StatusOK {
		t.Fatalf("all hosts: status %d", code)
	}
	if f := reboot(checks); len(f) != 1 || f[0].HostID != "h1" {
		t.Fatalf("all hosts: reboot findings %+v", f)
	}

	code, checks = get("/api/v1/reports/host-health?host_id=h2")
	if code != http.StatusOK {
		t.Fatalf("h2: status %d", code)
	}
	if f := reboot(checks); len(f) != 0 {
		t.Fatalf("h2 has no reboot pending, got %+v", f)
	}

	if code, _ := get("/api/v1/reports/host-health?host_id=nope"); code != http.StatusNotFound {
		t.Fatalf("unknown host: want 404, got %d", code)
	}
}

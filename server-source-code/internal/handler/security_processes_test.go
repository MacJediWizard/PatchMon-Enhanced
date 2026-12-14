package handler

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"
)

// sendProcesses posts the n-th report, whose processes check carries this
// list (none when list is empty, as an older agent sends it) or fails. Each
// report is a second later, since the latest report is the latest collected.
func (x *securityViewHarness) sendProcesses(t *testing.T, r http.Handler, n int, list string, failed bool) {
	t.Helper()
	procs := `{"status":"ok","data":{"total":42,"zombies":0,"high_fd":[]` + list + `}}`
	if failed {
		procs = `{"status":"error","reason":"proc is not mounted"}`
	}
	body := `{"schema":1,"collected_at":"` + time.Now().UTC().Add(time.Duration(n-3)*time.Second).Format(time.RFC3339) + `","collectors":{"processes":` + procs + `}}`
	if w := do(r, http.MethodPost, "/hosts/security/report", body, map[string]string{"X-API-ID": x.host, "X-API-KEY": "secret-key"}); w.Code != http.StatusOK {
		t.Fatalf("report: %d %s", w.Code, w.Body)
	}
}

func TestSecurityProcessesEndpoint(t *testing.T) {
	x := newSecurityViewHarness(t)
	r := x.router("admin")
	base := "/hosts/" + x.host + "/security"
	if w := do(r, http.MethodGet, "/hosts/missing/security/processes", "", nil); w.Code != http.StatusNotFound {
		t.Fatalf("unknown host: %d", w.Code)
	}
	type resp struct {
		CollectedAt *time.Time `json:"collected_at"`
		Available   bool       `json:"available"`
		Reason      string     `json:"reason"`
		Total       int        `json:"total"`
		Truncated   bool       `json:"truncated"`
		Dropped     int        `json:"dropped"`
		Processes   []struct {
			PID, PPID   int
			Comm, Exe   string
			User, State string
			RSSMB       int `json:"rss_mb"`
		} `json:"processes"`
	}
	get := func() resp {
		t.Helper()
		w := do(r, http.MethodGet, base+"/processes", "", nil)
		var out resp
		if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &out) != nil || out.Processes == nil {
			t.Fatalf("processes: %d %s", w.Code, w.Body)
		}
		return out
	}
	if got := get(); got.Available || got.Reason == "" || got.CollectedAt != nil {
		t.Fatalf("before any report %+v", got)
	}
	if w := do(r, http.MethodPut, base, `{"enabled":true,"collectors":{"processes":true}}`, nil); w.Code != http.StatusOK {
		t.Fatalf("enable: %d %s", w.Code, w.Body)
	}

	x.sendProcesses(t, r, 1, `,"list_truncated":true,"list":[{"pid":1,"ppid":0,"comm":"init","rss_mb":3,"state":"S"},`+
		`{"pid":7,"ppid":1,"comm":"app","exe":"/usr/bin/app","user":"user_0a1b2c3d","rss_mb":90,"state":"R"},{"pid":-4,"ppid":1,"comm":"bad","rss_mb":1}]`, false)
	got := get()
	if !got.Available || got.Reason != "" || got.Total != 42 || !got.Truncated || got.Dropped != 1 || got.CollectedAt == nil ||
		len(got.Processes) != 2 || got.Processes[1].Comm != "app" || got.Processes[1].PPID != 1 || got.Processes[1].RSSMB != 90 {
		t.Fatalf("with a list %+v", got)
	}

	// An agent that sends no list: the same reason as every check it lacks.
	x.sendProcesses(t, r, 2, "", false)
	if got := get(); got.Available || !strings.HasPrefix(got.Reason, "update the PatchMon agent") || len(got.Processes) != 0 {
		t.Fatalf("older agent %+v", got)
	}

	x.sendProcesses(t, r, 3, `,"list":[{"pid":1,"ppid":0,"comm":"init","rss_mb":3}]`, true)
	if got := get(); got.Available || got.Reason == "" || strings.HasPrefix(got.Reason, "update") {
		t.Fatalf("failing check %+v", got)
	}
}

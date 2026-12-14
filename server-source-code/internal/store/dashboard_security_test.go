package store

import (
	"slices"
	"testing"
	"time"

	"github.com/PatchMon/PatchMon/server-source-code/internal/security"
)

func i32p(v int32) *int32 { return &v }

func TestHostListSecurity(t *testing.T) {
	now := time.Now().UTC()
	fresh, old := now.Add(-time.Minute), now.Add(-24*time.Hour)
	cases := []struct {
		name      string
		enabled   bool
		posture   *string
		risk      *int32
		last      time.Time
		interval  int32
		wantShown *string
		wantRisk  *int32
	}{
		{"watchdog off shows nothing, even with old state", false, strp(security.PostureHigh), i32p(40), fresh, 300, nil, nil},
		{"never reported is waiting with no score", true, nil, nil, time.Time{}, 300, strp(PostureWaiting), nil},
		{"fresh high keeps its score", true, strp(security.PostureHigh), i32p(40), fresh, 300, strp(security.PostureHigh), i32p(40)},
		{"fresh healthy keeps its score", true, strp(security.PostureHealthy), i32p(2), fresh, 300, strp(security.PostureHealthy), i32p(2)},
		{"old high is stale and loses its score", true, strp(security.PostureHigh), i32p(40), old, 300, strp(security.PostureStale), nil},
		{"old unsupported stays unsupported with no score", true, strp(security.PostureUnsupported), i32p(9), old, 300, strp(security.PostureUnsupported), nil},
		{"learning has no score yet", true, strp(security.PostureLearning), i32p(30), fresh, 300, strp(security.PostureLearning), nil},
		{"calibrating has no score yet", true, strp(security.PostureCalibrating), i32p(30), fresh, 300, strp(security.PostureCalibrating), nil},
		{"interval 0 uses the default interval", true, strp(security.PostureLow), i32p(5), now.Add(-20 * time.Minute), 0, strp(security.PostureStale), nil},
		{"a long interval keeps a late report current", true, strp(security.PostureLow), i32p(5), now.Add(-2 * time.Hour), 3600, strp(security.PostureLow), i32p(5)},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			shown, risk := hostListSecurity(c.enabled, c.posture, c.risk, c.last, c.interval, now)
			if (shown == nil) != (c.wantShown == nil) || (shown != nil && *shown != *c.wantShown) {
				t.Errorf("posture %v, want %v", showStr(shown), showStr(c.wantShown))
			}
			if (risk == nil) != (c.wantRisk == nil) || (risk != nil && *risk != *c.wantRisk) {
				t.Errorf("risk %v, want %v", risk, c.wantRisk)
			}
			// The list must agree with the Insights summary for watched hosts.
			if c.enabled {
				if want := FleetPosture(c.posture, c.last, c.interval, now); showStr(shown) != want {
					t.Errorf("posture %s disagrees with FleetPosture %s", showStr(shown), want)
				}
			}
		})
	}
}

func showStr(s *string) string {
	if s == nil {
		return "<nil>"
	}
	return *s
}

func TestHostsListSortKeySecurityRisk(t *testing.T) {
	if key, ok := HostsListSortKey("security_risk"); !ok || key != "security_risk" {
		t.Fatalf("security_risk: %q %v", key, ok)
	}
	if key, ok := HostsListSortKey(""); !ok || key != "last_update" {
		t.Fatalf("default: %q %v", key, ok)
	}
	for _, bad := range []string{"risk", "security_risk_score", "security_risk;drop"} {
		if _, ok := HostsListSortKey(bad); ok {
			t.Errorf("%q was accepted", bad)
		}
	}
}

func TestScoredPosturesAreTheBands(t *testing.T) {
	// Every band a score can land in is scored, and nothing else.
	for _, risk := range []int{0, 10, 20, 40, 60, 80, 100} {
		if b := security.Band(risk); !slices.Contains(ScoredPostures, b) {
			t.Errorf("band %s for risk %d is not in ScoredPostures", b, risk)
		}
	}
	for _, p := range []string{security.PostureLearning, security.PostureCalibrating, security.PostureStale, security.PostureUnsupported, PostureWaiting} {
		if slices.Contains(ScoredPostures, p) {
			t.Errorf("%s should not be scored", p)
		}
	}
}

// The hosts list and the Insights summary must show the same posture for
// every host, on both query paths, and sort by risk only while it is current.
func TestHostsListSecurityMatchesFleetSummary(t *testing.T) {
	ctx, d, s, high := newIngestHost(t)
	_, _, _, low := newIngestHost(t)
	_, _, _, stale := newIngestHost(t)
	_, _, _, waiting := newIngestHost(t)
	_, _, _, unsupported := newIngestHost(t)
	_, _, _, learning := newIngestHost(t)
	_, _, _, slow := newIngestHost(t)     // long interval: a late report is still current
	_, _, _, lateFast := newIngestHost(t) // short interval: the same lateness is stale
	_, _, _, off := newIngestHost(t)

	for _, h := range []string{high, low, stale, unsupported, learning, slow, lateFast, off} {
		ingestOne(t, ctx, d, s, h)
	}
	set := func(host, sql string, args ...any) {
		t.Helper()
		if _, err := d.Exec(ctx, sql, append([]any{host}, args...)...); err != nil {
			t.Fatal(err)
		}
	}
	const state = `UPDATE host_security_state SET posture = $2, risk_score = $3, last_report_at = now() - make_interval(mins => $4) WHERE host_id = $1`
	set(high, state, security.PostureHigh, 40, 1)
	set(low, state, security.PostureLow, 5, 1)
	// A stale host with a big old score must not sort above the current ones.
	set(stale, state, security.PostureCritical, 95, 24*60)
	set(unsupported, state, security.PostureUnsupported, 70, 24*60)
	set(learning, state, security.PostureLearning, 60, 1)
	set(slow, state, security.PostureElevated, 20, 120)
	set(slow, `UPDATE hosts SET security_interval_s = 3600 WHERE id = $1`)
	set(lateFast, state, security.PostureHigh, 50, 40)
	set(lateFast, `UPDATE hosts SET security_interval_s = 600 WHERE id = $1`)
	set(off, state, security.PostureCritical, 99, 1)
	if err := s.UpdateSettings(ctx, off, SecuritySettings{Enabled: false}); err != nil {
		t.Fatal(err)
	}

	sum, err := s.FleetSummary(ctx, 7, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	ids := []string{high, low, stale, waiting, unsupported, learning, slow, lateFast, off}
	dash := NewDashboardStore(d)
	list := func(sort, order string) []map[string]interface{} {
		t.Helper()
		res, err := dash.GetHostsWithCounts(ctx, HostsListParams{Filter: "selected", SelectedIDs: ids, Sort: sort, Order: order, Limit: 50})
		if err != nil {
			t.Fatal(err)
		}
		if len(res.Items) != len(ids) {
			t.Fatalf("sort %s: %d hosts, want %d", sort, len(res.Items), len(ids))
		}
		return res.Items
	}

	// security_risk takes the page path; updates takes the full path.
	for _, path := range []struct{ sort, order string }{{"security_risk", "desc"}, {"updates", "desc"}} {
		for _, item := range list(path.sort, path.order) {
			id := item["id"].(string)
			posture, _ := item["security_posture"].(*string)
			risk, _ := item["security_risk_score"].(*int32)
			enabled, _ := item["security_enabled"].(bool)
			if id == off {
				if enabled || posture != nil || risk != nil {
					t.Errorf("%s: watchdog off host shows %v %v %v", path.sort, enabled, showStr(posture), risk)
				}
				continue
			}
			fh := fleetHost(t, sum, id)
			if fh == nil || !enabled || posture == nil || *posture != fh.Posture {
				t.Errorf("%s: host %s posture %s, Insights says %+v", path.sort, id, showStr(posture), fh)
				continue
			}
			if scored := slices.Contains(ScoredPostures, *posture); scored != (risk != nil) {
				t.Errorf("%s: host %s posture %s risk %v", path.sort, id, *posture, risk)
			}
		}
	}

	order := func(items []map[string]interface{}) []string {
		out := make([]string, 0, len(items))
		for _, it := range items {
			out = append(out, it["id"].(string))
		}
		return out
	}
	// Current scores first in the asked direction; everything else after.
	scoredFirst := func(got []string, want []string) {
		t.Helper()
		for i, id := range want {
			if got[i] != id {
				t.Fatalf("order %v, want %v first", got, want)
			}
		}
	}
	scoredFirst(order(list("security_risk", "desc")), []string{high, slow, low})
	scoredFirst(order(list("security_risk", "asc")), []string{low, slow, high})

	pos := map[string]string{}
	for _, it := range list("security_risk", "desc") {
		if p, ok := it["security_posture"].(*string); ok && p != nil {
			pos[it["id"].(string)] = *p
		}
	}
	want := map[string]string{
		high: security.PostureHigh, low: security.PostureLow, stale: security.PostureStale,
		waiting: PostureWaiting, unsupported: security.PostureUnsupported, learning: security.PostureLearning,
		slow: security.PostureElevated, lateFast: security.PostureStale,
	}
	for id, p := range want {
		if pos[id] != p {
			t.Errorf("host %s: posture %q, want %q", id, pos[id], p)
		}
	}
}

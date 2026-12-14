package store

import (
	"testing"
	"time"
)

func TestSecurityCheckNowSupported(t *testing.T) {
	cases := []struct {
		name    string
		version *string
		want    bool
	}{
		{"missing", nil, false},
		{"empty", strp(""), false},
		{"older", strp("2.1.20"), false},
		{"pre-release of older", strp("2.1.20-rc.9"), false},
		{"much older", strp("2.0.9"), false},
		{"pre-release of minimum", strp("2.1.21-rc.1"), true},
		{"numeric pre-release of minimum", strp("2.1.21-1"), true},
		{"minimum", strp(MinSecurityCheckNowAgentVersion), true},
		{"v prefix", strp("v" + MinSecurityCheckNowAgentVersion), true},
		{"v prefix older", strp("v2.1.20"), false},
		{"newer patch", strp("2.1.22"), true},
		{"newer minor", strp("2.2.0"), true},
	}
	for _, c := range cases {
		if got := SecurityCheckNowSupported(c.version); got != c.want {
			t.Errorf("%s: got %v, want %v", c.name, got, c.want)
		}
	}
}

// The summary and the check-now targets both carry what decides whether a
// host can be asked to check now.
func TestCheckNowCapabilityFromAgentVersion(t *testing.T) {
	ctx, d, s, current := newIngestHost(t)
	_, _, _, old := newIngestHost(t)
	_, _, _, unknown := newIngestHost(t)
	for host, v := range map[string]any{current: MinSecurityCheckNowAgentVersion, old: "2.1.20", unknown: nil} {
		if _, err := d.Exec(ctx, `UPDATE hosts SET agent_version = $2 WHERE id = $1`, host, v); err != nil {
			t.Fatal(err)
		}
	}

	sum, err := s.FleetSummary(ctx, 7, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	for host, want := range map[string]bool{current: true, old: false, unknown: false} {
		h := fleetHost(t, sum, host)
		if h == nil || h.CheckNowSupported != want || h.ApiID != host || h.AgentOnline {
			t.Errorf("host %s: %+v, want check_now_supported %v", host, h, want)
		}
	}

	targets, err := s.CheckTargets(ctx, []string{current, old, unknown}, false)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]*string{}
	for _, tg := range targets {
		got[tg.HostID] = tg.AgentVersion
	}
	if len(targets) != 3 || showStr(got[current]) != MinSecurityCheckNowAgentVersion || showStr(got[old]) != "2.1.20" || got[unknown] != nil {
		t.Fatalf("targets %+v", targets)
	}
}

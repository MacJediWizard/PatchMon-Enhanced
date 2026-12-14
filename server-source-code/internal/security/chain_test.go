package security

import (
	"slices"
	"testing"
	"time"
)

// storeEventTypes mirrors every event type the store raises (the secEvent
// literals in internal/store).
var storeEventTypes = []string{
	"attacker_contact", "brute_force", "config_drift", "config_perm_change", "config_world_writable",
	"kernel_taint", "listener_missing", "mac_denial", "new_auth_source", "new_kernel_module",
	"new_listener", "new_outbound", "password_change", "persistence_note", "privesc_anomaly",
	"salt_rotated", "sensitive_file_change", "setuid_change", "ssh_key_change", "suspicious_process",
	"tmp_exec", "unit_change", "process_surge", "connection_surge", "audit_anomaly",
}

func TestEventStageTable(t *testing.T) {
	for _, typ := range storeEventTypes {
		s := EventStage(typ, "")
		if s == "" || StageLabels[s] == "" {
			t.Errorf("%s: stage %q", typ, s)
		}
	}
	for _, typ := range []string{"brute_force", "new_outbound", "new_listener", "password_change", "kernel_taint"} {
		switch EventStage(typ, "") {
		case StageAccess, StageStartup, StageBadContact:
			t.Errorf("%s: %s", typ, EventStage(typ, ""))
		}
	}
	want := map[string]string{
		"brute_force": StageAttempt, "new_auth_source": StageAccess, "tmp_exec": StageExecution,
		"suspicious_process": StageExecution, "privesc_anomaly": StagePrivEsc, "setuid_change": StagePrivEsc,
		"ssh_key_change": StageStartup, "unit_change": StageStartup, "new_kernel_module": StageStartup,
		"password_change": StageAccount, "new_listener": StageExposure, "new_outbound": StageOutbound,
		"attacker_contact": StageBadContact, "config_world_writable": StageContext, "kernel_taint": StageContext,
		"persistence_note": StageContext, "salt_rotated": StageContext, "something_new": StageContext,
		"listener_missing": StageContext, "mac_denial": StageContext, "config_perm_change": StageContext,
		"sensitive_file_change": StageContext,
	}
	for typ, s := range want {
		if got := EventStage(typ, ""); got != s {
			t.Errorf("%s: %s want %s", typ, got, s)
		}
	}
}

func TestEventStageConfigDriftByPath(t *testing.T) {
	want := map[string]string{
		"/etc/resolv.conf":           StageContext,
		"/etc/hosts":                 StageContext,
		"/etc/passwd":                StageContext,
		"/etc/group":                 StageContext,
		"/etc/crontab":               StageStartup,
		"/etc/cron.d/x":              StageStartup,
		"/var/spool/cron/crontabs/a": StageStartup,
		"/etc/ld.so.preload":         StageStartup,
		"/etc/ssh/sshd_config":       StageLoginRules,
		"/etc/sudoers.d/a":           StageLoginRules,
		"/usr/local/etc/doas.conf":   StageLoginRules,
		"/etc/pam.d/sshd":            StageLoginRules,
	}
	for p, s := range want {
		for _, typ := range []string{"config_drift", "config_perm_change", "sensitive_file_change"} {
			if got := EventStage(typ, p); got != s {
				t.Errorf("%s %s: %s want %s", typ, p, got, s)
			}
		}
	}
}

var t0 = time.Date(2026, 1, 2, 3, 0, 0, 0, time.UTC)

func ce(id, host, typ, ip string, min int) ChainEntry {
	return ChainEntry{ID: id, HostID: host, Type: typ, Stage: EventStage(typ, ""), IP: ip, At: t0.Add(time.Duration(min) * time.Minute)}
}

func patternCodes(ps []ChainPattern) []string {
	out := []string{}
	for _, p := range ps {
		out = append(out, p.Code)
	}
	return out
}

func TestMatchPatternsSameHostOrderAndWindow(t *testing.T) {
	ps := MatchPatterns([]ChainEntry{ce("login", "h1", "new_auth_source", "1.2.3.4", 0), ce("exec", "h1", "tmp_exec", "", 10)})
	if len(ps) != 1 || ps[0].Code != PatternLoginThenExecution || !slices.Equal(ps[0].EventIDs, []string{"login", "exec"}) || ps[0].HostID != "h1" {
		t.Fatalf("%+v", ps)
	}
	// Wrong order.
	if ps := MatchPatterns([]ChainEntry{ce("exec", "h1", "tmp_exec", "", 0), ce("login", "h1", "new_auth_source", "1.2.3.4", 10)}); len(ps) != 0 {
		t.Errorf("reverse order: %+v", ps)
	}
	// Other host.
	if ps := MatchPatterns([]ChainEntry{ce("login", "h1", "new_auth_source", "1.2.3.4", 0), ce("exec", "h2", "tmp_exec", "", 10)}); len(ps) != 0 {
		t.Errorf("cross host: %+v", ps)
	}
	// Past 24h.
	if ps := MatchPatterns([]ChainEntry{ce("login", "h1", "new_auth_source", "1.2.3.4", 0), ce("exec", "h1", "tmp_exec", "", 24*60+1)}); len(ps) != 0 {
		t.Errorf("past 24h: %+v", ps)
	}
	// Exactly 24h and the same instant both count.
	if ps := MatchPatterns([]ChainEntry{ce("login", "h1", "new_auth_source", "1.2.3.4", 0), ce("exec", "h1", "tmp_exec", "", 24*60)}); len(ps) != 1 {
		t.Errorf("24h: %+v", ps)
	}
	ps = MatchPatterns([]ChainEntry{
		ce("login", "h1", "new_auth_source", "1.2.3.4", 0), ce("unit", "h1", "unit_change", "", 0),
		ce("suid", "h1", "setuid_change", "", 5), ce("exec", "h1", "tmp_exec", "", 6), ce("bad", "h1", "attacker_contact", "9.9.9.9", 7),
	})
	if got := patternCodes(ps); !slices.Equal(got, []string{PatternLoginThenExecution, PatternLoginThenPrivilege, PatternLoginThenStartup, PatternExecutionThenBad}) {
		t.Errorf("codes %v", got)
	}
	// Login rules then login.
	rules := ChainEntry{ID: "rules", HostID: "h1", Type: "config_drift", Stage: EventStage("config_drift", "/etc/ssh/sshd_config"), At: t0}
	ps = MatchPatterns([]ChainEntry{rules, ce("login", "h1", "new_auth_source", "1.2.3.4", 3)})
	if got := patternCodes(ps); !slices.Equal(got, []string{PatternLoginRulesThenLogin}) {
		t.Errorf("rules: %v", got)
	}
}

func TestMatchPatternsFailedThenLoginSameIPCrossHost(t *testing.T) {
	ps := MatchPatterns([]ChainEntry{
		ce("bf", "h1", "brute_force", "5.6.7.8", 0),
		ce("login-other", "h2", "new_auth_source", "1.1.1.1", 5),
		ce("login", "h2", "new_auth_source", "5.6.7.8", 10),
	})
	if len(ps) != 1 || ps[0].Code != PatternFailedThenLogin || ps[0].HostID != "h2" || !slices.Equal(ps[0].EventIDs, []string{"bf", "login"}) {
		t.Fatalf("%+v", ps)
	}
	// Same host works too; a later brute force does not.
	if ps := MatchPatterns([]ChainEntry{ce("login", "h1", "new_auth_source", "5.6.7.8", 0), ce("bf", "h1", "brute_force", "5.6.7.8", 5)}); len(ps) != 0 {
		t.Errorf("login before brute force: %+v", ps)
	}
	if ps := MatchPatterns([]ChainEntry{ce("bf", "h1", "brute_force", "5.6.7.8", 0), ce("login", "h1", "new_auth_source", "5.6.7.9", 5)}); len(ps) != 0 {
		t.Errorf("different ip: %+v", ps)
	}
}

func TestMatchPatternsAccessRequiresNewAuthSource(t *testing.T) {
	ps := MatchPatterns([]ChainEntry{ce("bf", "h1", "brute_force", "5.6.7.8", 0), ce("exec", "h1", "tmp_exec", "", 5)})
	if len(ps) != 0 {
		t.Errorf("%+v", ps)
	}
	// An entry tagged access but of another type does not count as a login.
	odd := ChainEntry{ID: "odd", HostID: "h1", Type: "persistence_note", Stage: StageAccess, At: t0}
	if ps := MatchPatterns([]ChainEntry{odd, ce("exec", "h1", "tmp_exec", "", 5)}); len(ps) != 0 {
		t.Errorf("odd access: %+v", ps)
	}
}

func TestMatchPatternsNoPatternFromOutboundOrListener(t *testing.T) {
	ps := MatchPatterns([]ChainEntry{
		ce("login", "h1", "new_auth_source", "1.2.3.4", 0),
		ce("out", "h1", "new_outbound", "", 1), ce("lis", "h1", "new_listener", "", 2),
		ce("pw", "h1", "password_change", "", 3), ce("bf", "h1", "brute_force", "", 4),
		ce("out2", "h2", "new_outbound", "", 5), ce("lis2", "h2", "new_listener", "", 6),
	})
	if len(ps) != 0 {
		t.Errorf("%+v", ps)
	}
}

func TestMatchPatternsSameChangeMultiHost(t *testing.T) {
	ps := MatchPatterns([]ChainEntry{
		ce("u1", "h1", "unit_change", "", 5), ce("u1b", "h1", "unit_change", "", 1),
		ce("k2", "h2", "ssh_key_change", "", 3),
	})
	if len(ps) != 1 || ps[0].Code != PatternSameChangeMultiHost || ps[0].HostID != "" || !slices.Equal(ps[0].EventIDs, []string{"u1b", "k2"}) {
		t.Fatalf("%+v", ps)
	}
	if ps := MatchPatterns([]ChainEntry{ce("u1", "h1", "unit_change", "", 0), ce("u2", "h1", "unit_change", "", 1)}); len(ps) != 0 {
		t.Errorf("one host: %+v", ps)
	}
}

func TestMatchPatternsDeterministicIDs(t *testing.T) {
	in := []ChainEntry{
		ce("bf", "h1", "brute_force", "5.6.7.8", 0),
		ce("login", "h1", "new_auth_source", "5.6.7.8", 1),
		ce("exec", "h1", "tmp_exec", "", 2),
		ce("u2", "h2", "unit_change", "", 3),
		ce("u1", "h1", "unit_change", "", 4),
	}
	first := MatchPatterns(in)
	rev := slices.Clone(in)
	slices.Reverse(rev)
	second := MatchPatterns(rev)
	if len(first) == 0 || len(first) != len(second) {
		t.Fatalf("%v / %v", first, second)
	}
	for i := range first {
		if first[i].ID != second[i].ID || !slices.Equal(first[i].EventIDs, second[i].EventIDs) {
			t.Errorf("%d: %+v / %+v", i, first[i], second[i])
		}
		want := "pattern:" + first[i].Code + ":" + string(rune('1'+i))
		if first[i].ID != want {
			t.Errorf("id %s want %s", first[i].ID, want)
		}
		if PatternLabels[first[i].Code] == "" {
			t.Errorf("no label for %s", first[i].Code)
		}
	}
	if first[0].Code != PatternFailedThenLogin {
		t.Errorf("order %v", patternCodes(first))
	}
}

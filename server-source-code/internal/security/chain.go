package security

import (
	"cmp"
	"slices"
	"strconv"
	"time"
)

// Stages say what kind of event an entry is on an incident timeline, not an
// attack step: many changes are planned work.
const (
	StageAttempt    = "attempted_access"
	StageAccess     = "access"
	StageExecution  = "execution"
	StagePrivEsc    = "privilege"
	StageStartup    = "startup_change"
	StageExposure   = "exposure"
	StageLoginRules = "login_rules"
	StageAccount    = "account_change"
	StageOutbound   = "outbound"
	StageBadContact = "known_bad_contact"
	StageContext    = "context"
)

// StageLabels is the fixed copy for each stage.
var StageLabels = map[string]string{
	StageAttempt:    "Failed logins",
	StageAccess:     "New login source",
	StageExecution:  "Unusual program run",
	StagePrivEsc:    "Root rights change",
	StageStartup:    "Startup or key change",
	StageExposure:   "New open port",
	StageLoginRules: "Login rules changed",
	StageAccount:    "Account change",
	StageOutbound:   "New outbound connection",
	StageBadContact: "Contact with a known bad address",
	StageContext:    "Background",
}

// EventStage returns the stage of an event type; config_drift and the other
// file events depend on the file that changed.
func EventStage(eventType, path string) string {
	switch eventType {
	case "brute_force":
		return StageAttempt
	case "new_auth_source":
		return StageAccess
	case "tmp_exec", "suspicious_process":
		return StageExecution
	case "privesc_anomaly", "setuid_change":
		return StagePrivEsc
	case "ssh_key_change", "unit_change", "new_kernel_module":
		return StageStartup
	case "config_drift", "config_perm_change", "sensitive_file_change":
		switch PathKind(path, false) {
		case KindCron, KindPreload:
			return StageStartup
		case KindSSHD, KindSudoers, KindPAM:
			return StageLoginRules
		}
		return StageContext
	case "password_change":
		return StageAccount
	case "new_listener":
		return StageExposure
	case "new_outbound":
		return StageOutbound
	case "attacker_contact":
		return StageBadContact
	}
	return StageContext
}

// Pattern codes.
const (
	PatternFailedThenLogin      = "failed_then_login"
	PatternLoginThenExecution   = "login_then_execution"
	PatternLoginThenStartup     = "login_then_startup_change"
	PatternLoginThenPrivilege   = "login_then_privilege"
	PatternExecutionThenBad     = "execution_then_bad_contact"
	PatternLoginRulesThenLogin  = "login_rules_then_login"
	PatternSameChangeMultiHost  = "same_change_multi_host"
	maxChainPatterns            = 10
	chainPatternGap             = 24 * time.Hour
	chainPatternIDPrefix        = "pattern:"
	chainSameChangeMinimumHosts = 2
)

// PatternLabels is the fixed copy shown for each pattern. The badge people
// see always comes from here, never from AI text.
var PatternLabels = map[string]string{
	PatternFailedThenLogin:     "Failed logins, then a login from the same address",
	PatternLoginThenExecution:  "New login, then an unusual program ran",
	PatternLoginThenStartup:    "New login, then a startup or key change",
	PatternLoginThenPrivilege:  "New login, then a root rights change",
	PatternExecutionThenBad:    "Unusual program, then contact with a known bad address",
	PatternLoginRulesThenLogin: "Login rules changed, then a new login",
	PatternSameChangeMultiHost: "Same kind of change on several hosts (often a planned rollout)",
}

// ChainEntry is one event on a timeline. IP is the evidence "ip" of
// brute_force and new_auth_source events.
type ChainEntry struct {
	ID, HostID, Type, Stage, IP string
	At                          time.Time
}

// ChainPattern is a deterministic sequence of events PatchMon's rules found.
type ChainPattern struct {
	ID, Code string
	HostID   string // "" for same_change_multi_host
	EventIDs []string
}

func within(a, b ChainEntry) bool {
	return !b.At.Before(a.At) && b.At.Sub(a.At) <= chainPatternGap
}

// precedes reports whether a comes before b on the same host within 24h.
func precedes(a, b ChainEntry) bool {
	return a.HostID == b.HostID && a.ID != b.ID && within(a, b)
}

// MatchPatterns finds the fixed patterns in entries. For each code and host
// it keeps the earliest matching pair. Patterns are sorted by their earliest
// event and numbered from 1; at most 10.
func MatchPatterns(entries []ChainEntry) []ChainPattern {
	es := make([]ChainEntry, 0, len(entries))
	for _, e := range entries {
		if e.ID != "" {
			es = append(es, e)
		}
	}
	slices.SortStableFunc(es, func(a, b ChainEntry) int {
		return cmp.Or(a.At.Compare(b.At), cmp.Compare(a.ID, b.ID))
	})
	type found struct {
		p     ChainPattern
		first time.Time
	}
	var out []found
	have := map[string]bool{}
	pair := func(code string, isA, isB func(ChainEntry) bool, ok func(a, b ChainEntry) bool, host func(a, b ChainEntry) string) {
		for _, a := range es {
			if !isA(a) {
				continue
			}
			for _, b := range es {
				if !isB(b) || !ok(a, b) {
					continue
				}
				h := host(a, b)
				if have[code+"\x00"+h] {
					break
				}
				have[code+"\x00"+h] = true
				out = append(out, found{ChainPattern{Code: code, HostID: h, EventIDs: []string{a.ID, b.ID}}, a.At})
				break
			}
		}
	}
	stage := func(s string) func(ChainEntry) bool { return func(e ChainEntry) bool { return e.Stage == s } }
	login := func(e ChainEntry) bool { return e.Type == "new_auth_source" && e.Stage == StageAccess }
	sameHost := func(a, _ ChainEntry) string { return a.HostID }

	pair(PatternFailedThenLogin,
		func(e ChainEntry) bool { return e.Type == "brute_force" && e.IP != "" }, login,
		func(a, b ChainEntry) bool { return a.IP == b.IP && within(a, b) },
		func(_, b ChainEntry) string { return b.HostID })
	pair(PatternLoginThenExecution, login, stage(StageExecution), precedes, sameHost)
	pair(PatternLoginThenStartup, login, stage(StageStartup), precedes, sameHost)
	pair(PatternLoginThenPrivilege, login, stage(StagePrivEsc), precedes, sameHost)
	pair(PatternExecutionThenBad, stage(StageExecution),
		func(e ChainEntry) bool { return e.Type == "attacker_contact" }, precedes, sameHost)
	pair(PatternLoginRulesThenLogin, stage(StageLoginRules), login, precedes, sameHost)

	// Same kind of change on several hosts: the earliest per host.
	var multi []ChainEntry
	seenHost := map[string]bool{}
	for _, e := range es {
		if (e.Stage == StageStartup || e.Stage == StageLoginRules) && !seenHost[e.HostID] {
			seenHost[e.HostID] = true
			multi = append(multi, e)
		}
	}
	if len(multi) >= chainSameChangeMinimumHosts {
		ids := make([]string, len(multi))
		for i, e := range multi {
			ids[i] = e.ID
		}
		out = append(out, found{ChainPattern{Code: PatternSameChangeMultiHost, EventIDs: ids}, multi[0].At})
	}

	slices.SortStableFunc(out, func(a, b found) int {
		return cmp.Or(a.first.Compare(b.first), cmp.Compare(a.p.Code, b.p.Code), cmp.Compare(a.p.HostID, b.p.HostID))
	})
	if len(out) > maxChainPatterns {
		out = out[:maxChainPatterns]
	}
	ps := make([]ChainPattern, len(out))
	for i, f := range out {
		f.p.ID = chainPatternIDPrefix + f.p.Code + ":" + strconv.Itoa(i+1)
		ps[i] = f.p
	}
	return ps
}

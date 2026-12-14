package ai

import (
	"fmt"
	"strings"
	"unicode/utf8"
)

// Command policy levels an admin can choose. Blocked commands stay blocked
// at every level.
const (
	PolicyLevelStrict     = "strict"
	PolicyLevelNormal     = "normal"
	PolicyLevelPermissive = "permissive"
)

// Allow list match kinds.
const (
	AllowMatchExact  = "exact"
	AllowMatchPrefix = "prefix"
)

// Allow list limits, shared by the server check and the settings page.
const (
	MaxAllowlistEntries    = 100
	MaxAllowlistPatternLen = 200
)

// AllowEntry is one admin allow list entry: the whole command (exact) or its
// start up to a space (prefix).
type AllowEntry struct {
	Pattern string `json:"pattern"`
	Match   string `json:"match"`
}

// PolicyConfig is the admin's command policy: settings.ai_policy_level and
// settings.ai_command_allowlist. It lives here, not in store, so the policy
// code can use it without importing store.
type PolicyConfig struct {
	Level     string       `json:"level"`
	Allowlist []AllowEntry `json:"allowlist"`
}

// DefaultPolicyConfig is the behaviour before command policy settings
// existed: normal level, no allow list.
func DefaultPolicyConfig() PolicyConfig {
	return PolicyConfig{Level: PolicyLevelNormal, Allowlist: []AllowEntry{}}
}

// PolicyConfigError is a policy setting an admin must fix. Msg is shown as is.
type PolicyConfigError struct{ Msg string }

func (e *PolicyConfigError) Error() string { return e.Msg }

func policyConfigErrorf(format string, args ...any) error {
	return &PolicyConfigError{Msg: fmt.Sprintf(format, args...)}
}

// ValidatePolicyConfig checks an admin's policy and returns it cleaned up:
// patterns trimmed, an empty match read as exact, and the allow list never
// nil. Patterns are 1 to 200 characters on one line, at most 100 entries,
// and no pattern appears twice.
func ValidatePolicyConfig(cfg PolicyConfig) (PolicyConfig, error) {
	switch cfg.Level {
	case PolicyLevelStrict, PolicyLevelNormal, PolicyLevelPermissive:
	default:
		return PolicyConfig{}, policyConfigErrorf("Level must be strict, normal or permissive")
	}
	if len(cfg.Allowlist) > MaxAllowlistEntries {
		return PolicyConfig{}, policyConfigErrorf("The allow list can have at most %d entries", MaxAllowlistEntries)
	}
	out := PolicyConfig{Level: cfg.Level, Allowlist: make([]AllowEntry, 0, len(cfg.Allowlist))}
	seen := map[string]bool{}
	for _, e := range cfg.Allowlist {
		p := strings.TrimSpace(e.Pattern)
		switch {
		case p == "":
			return PolicyConfig{}, policyConfigErrorf("An allow list entry is empty")
		case !utf8.ValidString(p) || utf8.RuneCountInString(p) > MaxAllowlistPatternLen:
			return PolicyConfig{}, policyConfigErrorf("Allow list entries can be at most %d characters", MaxAllowlistPatternLen)
		case strings.ContainsAny(p, "\r\n") || strings.ContainsFunc(p, isControl):
			return PolicyConfig{}, policyConfigErrorf("Allow list entries must be one line of plain text")
		}
		m := e.Match
		if m == "" {
			m = AllowMatchExact
		}
		if m != AllowMatchExact && m != AllowMatchPrefix {
			return PolicyConfig{}, policyConfigErrorf("Allow list match must be exact or prefix")
		}
		if seen[p] {
			return PolicyConfig{}, policyConfigErrorf("%q is on the allow list twice", p)
		}
		seen[p] = true
		out.Allowlist = append(out.Allowlist, AllowEntry{Pattern: p, Match: m})
	}
	return out, nil
}

func isControl(r rune) bool { return r < 0x20 || r == 0x7f }

// Reasons the admin policy adds, shown to the user next to the classifier's.
const (
	reasonAllowlisted = "On the admin allow list"
	reasonStrict      = "Strict policy: only read-only commands"
	reasonPermissive  = "Allowed by permissive policy"
)

// What changed a verdict, for the audit log.
const (
	AdjustedByAllowlist = "allowlist"
	AdjustedByLevel     = "level"
)

// ApplyPolicy applies the admin's policy to the classifier's verdict for
// cmd. Blocked is never relaxed and safe is never tightened; only a warning
// can change. The allow list is checked first, then the level. Reasons are
// kept so the user still sees why the classifier was wary.
func ApplyPolicy(cmd string, base Policy, cfg PolicyConfig) Policy {
	p, _ := applyPolicy(cmd, base, cfg)
	return p
}

func applyPolicy(cmd string, base Policy, cfg PolicyConfig) (Policy, string) {
	p := Policy{Verdict: base.Verdict, BaseVerdict: base.Verdict, Reasons: append([]string{}, base.Reasons...)}
	if p.Verdict != VerdictWarning {
		return p, ""
	}
	if allowlisted(cmd, cfg.Allowlist) {
		p.Verdict = VerdictSafe
		p.Reasons = append(p.Reasons, reasonAllowlisted)
		return p, AdjustedByAllowlist
	}
	switch cfg.Level {
	case PolicyLevelStrict:
		p.Verdict = VerdictBlocked
		p.Reasons = append(p.Reasons, reasonStrict)
		return p, AdjustedByLevel
	case PolicyLevelPermissive:
		p.Verdict = VerdictSafe
		p.Reasons = append(p.Reasons, reasonPermissive)
		return p, AdjustedByLevel
	}
	// Normal, or a level this server does not know: no change.
	return p, ""
}

// allowlisted reports whether the whole command, with a copied prompt
// dropped and runs of spaces collapsed, equals an exact entry or starts
// with a prefix entry followed by a space. A command that chains, pipes,
// redirects or substitutes never matches: an entry vouches for one simple
// command, not for whatever is attached to it.
func allowlisted(cmd string, list []AllowEntry) bool {
	if len(list) == 0 {
		return false
	}
	raw := strings.TrimSpace(normaliseCommand(cmd))
	if raw == "" || hasShellOperator(raw) {
		return false
	}
	c := strings.Join(strings.Fields(raw), " ")
	for _, e := range list {
		p := strings.Join(strings.Fields(e.Pattern), " ")
		if p == "" {
			continue
		}
		switch e.Match {
		case AllowMatchExact, "":
			if c == p {
				return true
			}
		case AllowMatchPrefix:
			if c == p || strings.HasPrefix(c, p+" ") {
				return true
			}
		}
	}
	return false
}

// hasShellOperator reports shell syntax that could attach a second command
// or change what the first one touches: ; & && | || ` $( > < and line
// breaks or other control characters.
func hasShellOperator(s string) bool {
	if strings.ContainsAny(s, ";&|`<>") || strings.Contains(s, "$(") {
		return true
	}
	return strings.ContainsFunc(s, func(r rune) bool { return r != '\t' && isControl(r) })
}

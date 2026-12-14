package ai

import (
	"errors"
	"strings"
	"testing"
)

func TestValidatePolicyConfig(t *testing.T) {
	got, err := ValidatePolicyConfig(PolicyConfig{Level: PolicyLevelStrict, Allowlist: []AllowEntry{
		{Pattern: "  systemctl restart nginx  "}, {Pattern: "journalctl -u", Match: AllowMatchPrefix},
	}})
	if err != nil || got.Level != PolicyLevelStrict || len(got.Allowlist) != 2 ||
		got.Allowlist[0] != (AllowEntry{Pattern: "systemctl restart nginx", Match: AllowMatchExact}) ||
		got.Allowlist[1] != (AllowEntry{Pattern: "journalctl -u", Match: AllowMatchPrefix}) {
		t.Fatalf("clean %+v %v", got, err)
	}
	if got, err := ValidatePolicyConfig(PolicyConfig{Level: PolicyLevelNormal}); err != nil || got.Allowlist == nil {
		t.Fatalf("nil list: %#v %v", got, err)
	}
	if d := DefaultPolicyConfig(); d.Level != PolicyLevelNormal || d.Allowlist == nil || len(d.Allowlist) != 0 {
		t.Fatalf("default %#v", d)
	}

	tooMany := make([]AllowEntry, MaxAllowlistEntries+1)
	for i := range tooMany {
		tooMany[i] = AllowEntry{Pattern: strings.Repeat("a", i+1)}
	}
	cases := map[string]PolicyConfig{
		"bad level":     {Level: "loose"},
		"empty level":   {},
		"too many":      {Level: PolicyLevelNormal, Allowlist: tooMany},
		"empty pattern": {Level: PolicyLevelNormal, Allowlist: []AllowEntry{{Pattern: "   "}}},
		"too long":      {Level: PolicyLevelNormal, Allowlist: []AllowEntry{{Pattern: strings.Repeat("x", MaxAllowlistPatternLen+1)}}},
		"newline":       {Level: PolicyLevelNormal, Allowlist: []AllowEntry{{Pattern: "ls\nuptime"}}},
		"control":       {Level: PolicyLevelNormal, Allowlist: []AllowEntry{{Pattern: "ls\x1b[2J"}}},
		"bad utf8":      {Level: PolicyLevelNormal, Allowlist: []AllowEntry{{Pattern: "ls \xff"}}},
		"bad match":     {Level: PolicyLevelNormal, Allowlist: []AllowEntry{{Pattern: "ls", Match: "regex"}}},
		"duplicate":     {Level: PolicyLevelNormal, Allowlist: []AllowEntry{{Pattern: "ls"}, {Pattern: " ls ", Match: AllowMatchPrefix}}},
	}
	for name, cfg := range cases {
		var invalid *PolicyConfigError
		if _, err := ValidatePolicyConfig(cfg); !errors.As(err, &invalid) || invalid.Msg == "" {
			t.Errorf("%s: got %v", name, err)
		}
	}
	// Exactly at the limits is fine.
	atLimit := tooMany[:MaxAllowlistEntries]
	atLimit[0] = AllowEntry{Pattern: strings.Repeat("é", MaxAllowlistPatternLen)}
	if _, err := ValidatePolicyConfig(PolicyConfig{Level: PolicyLevelPermissive, Allowlist: atLimit}); err != nil {
		t.Errorf("at the limits: %v", err)
	}
}

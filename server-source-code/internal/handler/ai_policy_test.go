package handler

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/PatchMon/PatchMon/server-source-code/internal/ai"
	"github.com/PatchMon/PatchMon/server-source-code/internal/middleware"
	"github.com/PatchMon/PatchMon/server-source-code/internal/store"
)

// policyAudit is one ai_command_policy audit row, decoded.
type policyAudit struct {
	Success bool
	Meta    struct {
		Endpoint    string `json:"endpoint"`
		Level       string `json:"level"`
		Verdict     string `json:"verdict"`
		BaseVerdict string `json:"base_verdict"`
		Blocked     int    `json:"blocked"`
		Warning     int    `json:"warning"`
		Adjusted    int    `json:"adjusted"`
		Allowlisted int    `json:"allowlisted"`
		Commands    []struct {
			Command     string   `json:"command"`
			Verdict     string   `json:"verdict"`
			BaseVerdict string   `json:"base_verdict"`
			Reasons     []string `json:"reasons"`
			AdjustedBy  string   `json:"adjusted_by"`
		} `json:"commands"`
	}
}

func policyTestRequest(e *aiTestEnv) *http.Request {
	return httptest.NewRequest("POST", "/ai/assist", nil).
		WithContext(context.WithValue(e.ctx, middleware.UserIDKey, "u1"))
}

// policyAudits returns the ai_command_policy rows and clears them, so each
// step of a test sees only its own.
func policyAudits(t *testing.T, e *aiTestEnv) []policyAudit {
	t.Helper()
	rows, err := e.d.Raw(e.ctx, `SELECT success, coalesce(details, '') FROM audit_logs WHERE event = 'ai_command_policy' ORDER BY created_at`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []policyAudit
	for rows.Next() {
		var a policyAudit
		var details string
		if err := rows.Scan(&a.Success, &details); err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal([]byte(details), &a.Meta); err != nil {
			t.Fatalf("details %q: %v", details, err)
		}
		out = append(out, a)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	e.sql(`DELETE FROM audit_logs WHERE event = 'ai_command_policy'`)
	return out
}

// A reply with only safe commands writes nothing; one with a blocked command
// writes one unsuccessful ai_command_policy record. Policies built without a
// base verdict (older callers) log the verdict as the base.
func TestRecordCommandPolicy(t *testing.T) {
	e := newAITestEnv(t)
	e.h.WithAuditLog(store.NewAuditLogsStore(e.d))
	req := policyTestRequest(e)

	e.h.recordCommandPolicy(req, "assist", ai.DefaultPolicyConfig(), []ai.SuggestedCommand{
		{Command: "uptime", Policy: ai.Policy{Verdict: ai.VerdictSafe, Reasons: []string{}}},
	})
	if got := policyAudits(t, e); len(got) != 0 {
		t.Fatalf("safe reply wrote %d records", len(got))
	}

	e.h.recordCommandPolicy(req, "assist", ai.DefaultPolicyConfig(), []ai.SuggestedCommand{
		{Command: "rm -rf /", Policy: ai.Policy{Verdict: ai.VerdictBlocked, Reasons: []string{"deletes the root file system"}}},
		{Command: "systemctl restart nginx", Policy: ai.Policy{Verdict: ai.VerdictWarning, Reasons: []string{"restarts a service"}}},
		{Command: "uptime", Policy: ai.Policy{Verdict: ai.VerdictSafe, Reasons: []string{}}},
	})
	got := policyAudits(t, e)
	if len(got) != 1 || got[0].Success {
		t.Fatalf("records %+v; want 1 unsuccessful", got)
	}
	m := got[0].Meta
	if m.Level != ai.PolicyLevelNormal || m.Verdict != "blocked" || m.BaseVerdict != "blocked" || m.Blocked != 1 || m.Warning != 1 || m.Adjusted != 0 || len(m.Commands) != 2 {
		t.Fatalf("meta %+v", m)
	}
	if c := m.Commands[1]; c.Command != "systemctl restart nginx" || c.BaseVerdict != "warning" || c.AdjustedBy != "" {
		t.Errorf("command %+v", c)
	}
}

// The assistant and completion paths load the saved policy, apply it, and
// log what it changed, including commands it made safe.
func TestCommandPolicyAppliedFromSettings(t *testing.T) {
	e := newAITestEnv(t)
	e.h.WithAuditLog(store.NewAuditLogsStore(e.d))
	req := policyTestRequest(e)
	save := func(cfg ai.PolicyConfig) {
		t.Helper()
		if _, err := e.h.settings.SetAICommandPolicy(e.ctx, cfg); err != nil {
			t.Fatalf("save policy: %v", err)
		}
	}

	// Default: today's behaviour, normal and no allow list.
	if got := e.h.reviewLine(req, "systemctl restart nginx"); got.Verdict != ai.VerdictWarning || got.BaseVerdict != ai.VerdictWarning {
		t.Fatalf("default policy: %+v", got)
	}
	if a := policyAudits(t, e); len(a) != 1 || a[0].Meta.Level != ai.PolicyLevelNormal || a[0].Meta.Adjusted != 0 {
		t.Fatalf("default audit %+v", a)
	}

	save(ai.PolicyConfig{Level: ai.PolicyLevelStrict, Allowlist: []ai.AllowEntry{
		{Pattern: "systemctl restart nginx", Match: ai.AllowMatchExact},
		{Pattern: "rm -rf", Match: ai.AllowMatchPrefix},
	}})
	reply := "Try these:\n```\ndf -h\n```\n```\nsystemctl restart nginx\n```\n```\nsystemctl restart redis\n```\n```\nsudo rm -rf /\n```"
	cmds := e.h.reviewReply(req, reply)
	want := []struct{ verdict, base ai.Verdict }{
		{ai.VerdictSafe, ai.VerdictSafe},
		{ai.VerdictSafe, ai.VerdictWarning},    // allow list
		{ai.VerdictBlocked, ai.VerdictWarning}, // strict level
		{ai.VerdictBlocked, ai.VerdictBlocked}, // never relaxed, even with the rm -rf prefix entry
	}
	if len(cmds) != len(want) {
		t.Fatalf("got %d commands: %+v", len(cmds), cmds)
	}
	for i, w := range want {
		if cmds[i].Policy.Verdict != w.verdict || cmds[i].Policy.BaseVerdict != w.base {
			t.Errorf("%q: %+v, want %s from %s", cmds[i].Command, cmds[i].Policy, w.verdict, w.base)
		}
	}
	a := policyAudits(t, e)
	if len(a) != 1 || a[0].Success {
		t.Fatalf("strict audit %+v", a)
	}
	m := a[0].Meta
	if m.Endpoint != "assist" || m.Level != ai.PolicyLevelStrict || m.Verdict != "blocked" || m.BaseVerdict != "blocked" ||
		m.Blocked != 2 || m.Warning != 0 || m.Adjusted != 2 || m.Allowlisted != 1 || len(m.Commands) != 3 {
		t.Fatalf("strict meta %+v", m)
	}
	if c := m.Commands[0]; c.Command != "systemctl restart nginx" || c.Verdict != "safe" || c.BaseVerdict != "warning" || c.AdjustedBy != ai.AdjustedByAllowlist {
		t.Errorf("allow listed entry %+v", c)
	}
	if c := m.Commands[1]; c.Verdict != "blocked" || c.BaseVerdict != "warning" || c.AdjustedBy != ai.AdjustedByLevel {
		t.Errorf("strict entry %+v", c)
	}
	if c := m.Commands[2]; c.Verdict != "blocked" || c.AdjustedBy != "" {
		t.Errorf("blocked entry %+v", c)
	}

	// Permissive: a warning is made safe and still logged, with reasons.
	save(ai.PolicyConfig{Level: ai.PolicyLevelPermissive, Allowlist: []ai.AllowEntry{}})
	got := e.h.reviewLine(req, "systemctl restart redis")
	if got.Verdict != ai.VerdictSafe || got.BaseVerdict != ai.VerdictWarning || len(got.Reasons) < 2 {
		t.Fatalf("permissive: %+v", got)
	}
	a = policyAudits(t, e)
	if len(a) != 1 || !a[0].Success || a[0].Meta.Endpoint != "complete" || a[0].Meta.Verdict != "safe" || a[0].Meta.BaseVerdict != "warning" ||
		len(a[0].Meta.Commands) != 1 || a[0].Meta.Commands[0].AdjustedBy != ai.AdjustedByLevel || len(a[0].Meta.Commands[0].Reasons) < 2 {
		t.Fatalf("permissive audit %+v", a)
	}
	if got := e.h.reviewLine(req, "sudo rm -rf /etc"); got.Verdict != ai.VerdictBlocked {
		t.Fatalf("permissive relaxed a blocked command: %+v", got)
	}
	policyAudits(t, e)

	// A safe command nobody changed is not logged.
	if got := e.h.reviewLine(req, "uptime"); got.Verdict != ai.VerdictSafe {
		t.Fatalf("uptime: %+v", got)
	}
	if a := policyAudits(t, e); len(a) != 0 {
		t.Fatalf("plain safe command logged: %+v", a)
	}
}

// When the policy cannot be read, warnings are blocked rather than allowed.
func TestCommandPolicyLoadFailureIsStrict(t *testing.T) {
	e := newAITestEnv(t)
	if _, err := e.h.settings.SetAICommandPolicy(e.ctx, ai.PolicyConfig{Level: ai.PolicyLevelPermissive}); err != nil {
		t.Fatal(err)
	}
	e.sql(`ALTER TABLE settings DROP COLUMN ai_command_allowlist`)
	if cfg := e.h.commandPolicy(e.ctx); cfg.Level != ai.PolicyLevelStrict || cfg.Allowlist == nil {
		t.Fatalf("fallback %+v", cfg)
	}
	if got := e.h.reviewLine(policyTestRequest(e), "systemctl restart redis"); got.Verdict != ai.VerdictBlocked {
		t.Fatalf("got %+v, want blocked", got)
	}
}

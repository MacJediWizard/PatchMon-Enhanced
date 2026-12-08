package commands

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
)

func stubAuditRules(t *testing.T, install func(context.Context) error) *[]map[string]any {
	t.Helper()
	oldInstall, oldSend := installAuditRules, sendAuditRulesResult
	t.Cleanup(func() { installAuditRules, sendAuditRulesResult = oldInstall, oldSend })
	installAuditRules = install
	var sent []map[string]any
	sendAuditRulesResult = func(id string, result error) error {
		b, err := auditRulesResultMessage(id, result)
		if err != nil {
			return err
		}
		var m map[string]any
		if err := json.Unmarshal(b, &m); err != nil {
			return err
		}
		sent = append(sent, m)
		return nil
	}
	return &sent
}

func TestHandleInstallAuditRules(t *testing.T) {
	sent := stubAuditRules(t, func(context.Context) error { return nil })
	handleInstallAuditRules("req-1", false)
	if len(*sent) != 1 {
		t.Fatalf("sent %v", *sent)
	}
	m := (*sent)[0]
	if m["type"] != "audit_rules_result" || m["request_id"] != "req-1" || m["ok"] != true {
		t.Fatalf("message %v", m)
	}
	if _, ok := m["error"]; ok {
		t.Fatalf("success carries an error: %v", m)
	}
}

func TestHandleInstallAuditRulesFailure(t *testing.T) {
	sent := stubAuditRules(t, func(context.Context) error { return errors.New("auditd is not installed") })
	handleInstallAuditRules("req-2", false)
	m := (*sent)[0]
	if m["ok"] != false || m["error"] != "auditd is not installed" {
		t.Fatalf("message %v", m)
	}
}

func TestHandleInstallAuditRulesOneAtATime(t *testing.T) {
	sent := stubAuditRules(t, func(context.Context) error { return nil })
	auditRulesMu.Lock()
	handleInstallAuditRules("req-3", true)
	auditRulesMu.Unlock()
	m := (*sent)[0]
	if m["ok"] != false || m["error"] != errAuditRulesBusy.Error() {
		t.Fatalf("message %v", m)
	}
}

func TestHandleInstallAuditRulesWithAuditd(t *testing.T) {
	var order []string
	sent := stubAuditRules(t, func(context.Context) error { order = append(order, "rules"); return nil })
	oldAuditd := installAuditd
	t.Cleanup(func() { installAuditd = oldAuditd })
	installAuditd = func(context.Context) error { order = append(order, "auditd"); return nil }

	handleInstallAuditRules("req-4", true)
	if len(order) != 2 || order[0] != "auditd" || order[1] != "rules" || (*sent)[0]["ok"] != true {
		t.Fatalf("order %v, sent %v", order, *sent)
	}

	// Without the flag the package is never touched.
	order = nil
	handleInstallAuditRules("req-5", false)
	if len(order) != 1 || order[0] != "rules" {
		t.Fatalf("order %v", order)
	}

	// A failed package install stops before the rules and reports why.
	order = nil
	installAuditd = func(context.Context) error {
		order = append(order, "auditd")
		return errors.New("no supported package manager")
	}
	handleInstallAuditRules("req-6", true)
	m := (*sent)[len(*sent)-1]
	if len(order) != 1 || m["ok"] != false || m["error"] != "no supported package manager" {
		t.Fatalf("order %v, message %v", order, m)
	}
}

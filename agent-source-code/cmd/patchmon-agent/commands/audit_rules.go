package commands

import (
	"context"
	"encoding/json"
	"errors"
	"sync"

	"patchmon-agent/internal/integrations/security"
	"patchmon-agent/internal/logutil"
)

var (
	// auditRulesMu lets one install run at a time.
	auditRulesMu sync.Mutex

	installAuditRules    = security.InstallAuditRules
	installAuditd        = security.InstallAuditd
	sendAuditRulesResult = writeAuditRulesResult
)

var errAuditRulesBusy = errors.New("the audit rules are already being installed on this host")

// handleInstallAuditRules installs the agent's built-in audit rules and
// reports the outcome. With withAuditd it first installs and starts the auditd
// package when missing. The request carries no rules or commands: only the
// fixed set compiled into the agent is ever written or run.
func handleInstallAuditRules(requestID string, withAuditd bool) {
	var err error
	if auditRulesMu.TryLock() {
		if withAuditd {
			err = installAuditd(context.Background())
		}
		if err == nil {
			err = installAuditRules(context.Background())
		}
		auditRulesMu.Unlock()
	} else {
		err = errAuditRulesBusy
	}
	if err != nil {
		logger.WithField("error", logutil.Sanitize(err.Error())).Warn("Installing the audit rules failed")
	} else {
		logger.WithField("file", security.AuditRulesFile).Info("Audit rules installed")
	}
	if sendErr := sendAuditRulesResult(requestID, err); sendErr != nil {
		logger.WithError(sendErr).Warn("Failed to report the audit rules result to the server")
	}
}

func auditRulesResultMessage(requestID string, result error) ([]byte, error) {
	msg := map[string]any{"type": "audit_rules_result", "request_id": requestID, "ok": result == nil}
	if result != nil {
		msg["error"] = result.Error()
	}
	return json.Marshal(msg)
}

func writeAuditRulesResult(requestID string, result error) error {
	payload, err := auditRulesResultMessage(requestID, result)
	if err != nil {
		return err
	}
	globalWsConnMu.RLock()
	conn := globalWsConn
	globalWsConnMu.RUnlock()
	if conn == nil {
		return errors.New("not connected to the server")
	}
	return writeWebSocketTextMessage(conn, payload)
}

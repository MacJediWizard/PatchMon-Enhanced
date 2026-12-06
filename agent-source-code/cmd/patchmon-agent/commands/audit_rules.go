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
	sendAuditRulesResult = writeAuditRulesResult
)

var errAuditRulesBusy = errors.New("the audit rules are already being installed on this host")

// handleInstallAuditRules installs the agent's built-in audit rules and
// reports the outcome. The request carries no rules: only the fixed set
// compiled into the agent is ever written.
func handleInstallAuditRules(requestID string) {
	var err error
	if auditRulesMu.TryLock() {
		err = installAuditRules(context.Background())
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

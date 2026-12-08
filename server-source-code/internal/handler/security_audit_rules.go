package handler

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"time"

	"github.com/PatchMon/PatchMon/server-source-code/internal/auditrules"
	"github.com/PatchMon/PatchMon/server-source-code/internal/middleware"
	"github.com/PatchMon/PatchMon/server-source-code/internal/store"
	"github.com/go-chi/chi/v5"
)

const auditEventInstallAuditRules = "security_audit_rules_install"

// WithAuditRules enables the one-click audit rules install.
func (h *SecurityHandler) WithAuditRules(svc *auditrules.Service, audit *store.AuditLogsStore) *SecurityHandler {
	h.auditRules = svc
	h.audit = audit
	return h
}

// InstallAuditRules handles POST /hosts/{hostId}/security/audit-rules/install.
// It asks the host's agent to install its built-in auditd rules. The optional
// body {"install_auditd": true} also has the agent install and start the auditd
// package when it is missing. Nothing else is accepted: the rules and package
// commands are fixed in the agent, never sent from here. When the package
// install outlasts the wait, the answer is 202 with code "pending" and a
// request_id for AuditRulesInstallStatus. Every attempt, whatever its outcome,
// is written to the audit log.
func (h *SecurityHandler) InstallAuditRules(w http.ResponseWriter, r *http.Request) {
	if h.auditRules == nil {
		Error(w, http.StatusServiceUnavailable, "Installing audit rules is unavailable without Redis")
		return
	}
	var body struct {
		InstallAuditd bool `json:"install_auditd"`
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1024))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&body); err != nil && !errors.Is(err, io.EOF) {
		Error(w, http.StatusBadRequest, "Invalid request body")
		return
	}
	hostID := chi.URLParam(r, "hostId")
	host, ok := loadHost(w, r, h.hosts, hostID)
	if !ok {
		return
	}
	res := h.auditRules.Request(r.Context(), host, body.InstallAuditd)
	h.recordAuditRules(r, host.ID, host.FriendlyName, res, map[string]any{"install_auditd": body.InstallAuditd})
	writeAuditRulesResult(w, res)
}

// AuditRulesInstallStatus handles
// GET /hosts/{hostId}/security/audit-rules/install/{requestId}: the outcome of
// an install that came back pending. The final outcome is audited once, when
// it is first read.
func (h *SecurityHandler) AuditRulesInstallStatus(w http.ResponseWriter, r *http.Request) {
	if h.auditRules == nil {
		Error(w, http.StatusServiceUnavailable, "Installing audit rules is unavailable without Redis")
		return
	}
	host, ok := loadHost(w, r, h.hosts, chi.URLParam(r, "hostId"))
	if !ok {
		return
	}
	requestID := chi.URLParam(r, "requestId")
	res := h.auditRules.Status(r.Context(), host, requestID)
	if res.Code == auditrules.CodeInstalled || res.Code == auditrules.CodeFailed {
		h.recordAuditRules(r, host.ID, host.FriendlyName, res, map[string]any{"install_auditd": true, "request_id": requestID})
	}
	writeAuditRulesResult(w, res)
}

func (h *SecurityHandler) recordAuditRules(r *http.Request, hostID, hostName string, res auditrules.Result, extra map[string]any) {
	actorID, _ := r.Context().Value(middleware.UserIDKey).(string)
	slog.Info("audit rules install requested", "host_id", hostID, "actor_id", actorID, "outcome", res.Code)
	if h.audit != nil {
		// The rules may already be in place, so a client that went away must not lose the record.
		ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 5*time.Second)
		defer cancel()
		meta := map[string]any{"host_id": hostID, "host_name": hostName, "outcome": res.Code}
		for k, v := range extra {
			meta[k] = v
		}
		if res.Code != auditrules.CodeInstalled {
			meta["message"] = res.Message
		}
		if err := h.audit.Record(ctx, newAuditEntry(r, auditEventInstallAuditRules, actorID, "", res.Code == auditrules.CodeInstalled, meta)); err != nil {
			slog.Error("audit rules install: audit write failed", "host_id", hostID, "error", err)
		}
	}
}

func writeAuditRulesResult(w http.ResponseWriter, res auditrules.Result) {
	switch res.Code {
	case auditrules.CodeInstalled:
		JSON(w, http.StatusOK, map[string]any{"success": true, "message": res.Message, "code": res.Code})
	case auditrules.CodePending:
		JSON(w, http.StatusAccepted, map[string]any{"message": res.Message, "code": res.Code, "request_id": res.RequestID})
	default:
		JSON(w, auditRulesStatus(res.Code), map[string]any{"error": res.Message, "code": res.Code})
	}
}

func auditRulesStatus(code auditrules.Code) int {
	switch code {
	case auditrules.CodeWatchdogOff, auditrules.CodeFailed:
		return http.StatusConflict
	case auditrules.CodeNotConnected:
		return http.StatusServiceUnavailable
	case auditrules.CodeNoResponse:
		return http.StatusGatewayTimeout
	default:
		return http.StatusInternalServerError
	}
}

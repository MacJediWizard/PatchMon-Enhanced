package handler

import (
	"context"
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
// It asks the host's agent to install its built-in auditd rules. The request
// takes no body: the rules are fixed in the agent, never sent from here.
// Every attempt, whatever its outcome, is written to the audit log.
func (h *SecurityHandler) InstallAuditRules(w http.ResponseWriter, r *http.Request) {
	if h.auditRules == nil {
		Error(w, http.StatusServiceUnavailable, "Installing audit rules is unavailable without Redis")
		return
	}
	hostID := chi.URLParam(r, "hostId")
	host, ok := loadHost(w, r, h.hosts, hostID)
	if !ok {
		return
	}
	res := h.auditRules.Request(r.Context(), host)
	actorID, _ := r.Context().Value(middleware.UserIDKey).(string)
	slog.Info("audit rules install requested", "host_id", host.ID, "actor_id", actorID, "outcome", res.Code)
	if h.audit != nil {
		// The rules may already be in place, so a client that went away must not lose the record.
		ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 5*time.Second)
		defer cancel()
		meta := map[string]any{"host_id": host.ID, "host_name": host.FriendlyName, "outcome": res.Code}
		if res.Code != auditrules.CodeInstalled {
			meta["message"] = res.Message
		}
		if err := h.audit.Record(ctx, newAuditEntry(r, auditEventInstallAuditRules, actorID, "", res.Code == auditrules.CodeInstalled, meta)); err != nil {
			slog.Error("audit rules install: audit write failed", "host_id", host.ID, "error", err)
		}
	}
	if res.Code != auditrules.CodeInstalled {
		JSON(w, auditRulesStatus(res.Code), map[string]any{"error": res.Message, "code": res.Code})
		return
	}
	JSON(w, http.StatusOK, map[string]any{"success": true, "message": res.Message, "code": res.Code})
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

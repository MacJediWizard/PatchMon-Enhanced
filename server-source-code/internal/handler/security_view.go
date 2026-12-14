package handler

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"slices"
	"strconv"
	"time"

	"github.com/PatchMon/PatchMon/server-source-code/internal/middleware"
	"github.com/PatchMon/PatchMon/server-source-code/internal/store"
	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5"
)

// Audit log event names for changes made on a host's Security tab.
const (
	auditEventSecuritySettings = "security_settings_update"
	auditEventSecurityAccept   = "security_baseline_accept"
	auditEventSecurityResolve  = "security_event_resolve"
	auditEventSecurityBaseline = "security_baseline_change"
	auditEventSecurityReset    = "security_baseline_reset"
)

// WithAuditLog records Security tab changes in the audit log.
func (h *SecurityHandler) WithAuditLog(audit *store.AuditLogsStore) *SecurityHandler {
	h.audit = audit
	return h
}

// recordAudit writes one Security tab change to the audit log. A client
// that went away must not lose the record, so it does not use the request's
// cancellation.
func (h *SecurityHandler) recordAudit(r *http.Request, event string, success bool, meta map[string]any) {
	if h.audit == nil {
		return
	}
	actorID, _ := r.Context().Value(middleware.UserIDKey).(string)
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 5*time.Second)
	defer cancel()
	if err := h.audit.Record(ctx, newAuditEntry(r, event, actorID, "", success, meta)); err != nil {
		slog.Error("security: audit write failed", "event", event, "error", err)
	}
}

// GetOverview handles GET /api/v1/hosts/{hostId}/security/overview: the
// settings, state, latest report, events, baseline and 30-day trend.
func (h *SecurityHandler) GetOverview(w http.ResponseWriter, r *http.Request) {
	hostID := chi.URLParam(r, "hostId")
	ov, err := h.security.Overview(r.Context(), hostID, time.Now().UTC())
	if errors.Is(err, pgx.ErrNoRows) {
		Error(w, http.StatusNotFound, "Host not found")
		return
	}
	if err != nil {
		slog.Error("security: overview failed", "host_id", hostID, "error", err)
		Error(w, http.StatusInternalServerError, "Failed to load security overview")
		return
	}
	JSON(w, http.StatusOK, map[string]any{
		"overview":    ov,
		"available":   store.SecurityCollectors,
		"recommended": store.RecommendedSecurityCollectors,
	})
}

// GetFleetSummary handles GET /api/v1/security/summary?days=30: posture
// counts, coverage, hosts by risk, open events and the trend across every
// host with the watchdog on. days is 7, 30 or 90.
func (h *SecurityHandler) GetFleetSummary(w http.ResponseWriter, r *http.Request) {
	days := 30
	if v := r.URL.Query().Get("days"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || !slices.Contains(store.FleetSecurityDays, n) {
			Error(w, http.StatusBadRequest, "days must be 7, 30 or 90")
			return
		}
		days = n
	}
	sum, err := h.security.FleetSummary(r.Context(), days, time.Now().UTC())
	if err != nil {
		slog.Error("security: fleet summary failed", "error", err)
		Error(w, http.StatusInternalServerError, "Failed to load security summary")
		return
	}
	if !aiTextAllowed(r.Context()) {
		stripIncidentAI(sum.Incidents)
	}
	// Connections are known only where check-now is wired up (with Redis).
	// Without it every host reads as not online, and check-now is off anyway.
	if h.checkNow != nil {
		for i := range sum.Hosts {
			sum.Hosts[i].AgentOnline = h.checkNow.connected(sum.Hosts[i].ApiID)
		}
	}
	JSON(w, http.StatusOK, sum)
}

// AcceptEvent handles POST /api/v1/hosts/{hostId}/security/events/{eventId}/accept.
// What gets added to the baseline is read from the stored event, not the request.
func (h *SecurityHandler) AcceptEvent(w http.ResponseWriter, r *http.Request) {
	hostID, eventID := chi.URLParam(r, "hostId"), chi.URLParam(r, "eventId")
	host, ok := loadHost(w, r, h.hosts, hostID)
	if !ok {
		return
	}
	actorID, _ := r.Context().Value(middleware.UserIDKey).(string)
	res, err := h.security.AcceptEvent(r.Context(), hostID, eventID, actorID)
	meta := map[string]any{"host_id": hostID, "host_name": host.FriendlyName, "event_id": eventID}
	if res != nil {
		meta["kind"], meta["key"] = res.Kind, res.Key
	}
	if !h.securityChangeFailed(w, r, err, auditEventSecurityAccept, meta) {
		h.recordAudit(r, auditEventSecurityAccept, true, meta)
		JSON(w, http.StatusOK, res)
	}
}

// ResolveEvent handles POST /api/v1/hosts/{hostId}/security/events/{eventId}/resolve.
func (h *SecurityHandler) ResolveEvent(w http.ResponseWriter, r *http.Request) {
	hostID, eventID := chi.URLParam(r, "hostId"), chi.URLParam(r, "eventId")
	host, ok := loadHost(w, r, h.hosts, hostID)
	if !ok {
		return
	}
	err := h.security.ResolveEvent(r.Context(), hostID, eventID)
	meta := map[string]any{"host_id": hostID, "host_name": host.FriendlyName, "event_id": eventID}
	if !h.securityChangeFailed(w, r, err, auditEventSecurityResolve, meta) {
		h.recordAudit(r, auditEventSecurityResolve, true, meta)
		JSON(w, http.StatusOK, map[string]any{"success": true})
	}
}

type baselineChangeRequest struct {
	Kind   string `json:"kind"`
	Key    string `json:"key"`
	Action string `json:"action"`
}

// ChangeBaseline handles POST /api/v1/hosts/{hostId}/security/baseline with
// {"kind", "key", "action": "pin" | "unpin" | "remove"}.
func (h *SecurityHandler) ChangeBaseline(w http.ResponseWriter, r *http.Request) {
	hostID := chi.URLParam(r, "hostId")
	var req baselineChangeRequest
	if err := decodeJSON(r, &req); err != nil {
		Error(w, http.StatusBadRequest, "Invalid request body")
		return
	}
	host, ok := loadHost(w, r, h.hosts, hostID)
	if !ok {
		return
	}
	actorID, _ := r.Context().Value(middleware.UserIDKey).(string)
	err := h.security.ChangeBaselineKey(r.Context(), hostID, req.Kind, req.Key, req.Action, actorID)
	meta := map[string]any{
		"host_id": hostID, "host_name": host.FriendlyName,
		"kind": truncateForLog(req.Kind, 32), "key": truncateForLog(req.Key, 256), "action": truncateForLog(req.Action, 16),
	}
	if !h.securityChangeFailed(w, r, err, auditEventSecurityBaseline, meta) {
		h.recordAudit(r, auditEventSecurityBaseline, true, meta)
		JSON(w, http.StatusOK, map[string]any{"success": true})
	}
}

type baselineResetRequest struct {
	KeepAccepted *bool `json:"keep_accepted"`
}

// ResetBaseline handles POST /api/v1/hosts/{hostId}/security/baseline/reset
// with {"keep_accepted": bool}: the host learns its baseline again. Keys the
// operator accepted or pinned are kept unless keep_accepted is false; left
// out means keep, so an operator's choices are never lost by accident.
func (h *SecurityHandler) ResetBaseline(w http.ResponseWriter, r *http.Request) {
	hostID := chi.URLParam(r, "hostId")
	var req baselineResetRequest
	if err := decodeJSON(r, &req); err != nil && !errors.Is(err, io.EOF) {
		Error(w, http.StatusBadRequest, "Invalid request body")
		return
	}
	keep := req.KeepAccepted == nil || *req.KeepAccepted
	host, ok := loadHost(w, r, h.hosts, hostID)
	if !ok {
		return
	}
	err := h.security.ResetHostSecurityBaseline(r.Context(), hostID, keep)
	meta := map[string]any{"host_id": hostID, "host_name": host.FriendlyName, "keep_accepted": keep}
	if !h.securityChangeFailed(w, r, err, auditEventSecurityReset, meta) {
		h.recordAudit(r, auditEventSecurityReset, true, meta)
		JSON(w, http.StatusOK, map[string]any{"reset": true})
	}
}

// securityChangeFailed writes the error response for a failed Security tab
// change and reports whether there was one. Refused changes are audited too.
func (h *SecurityHandler) securityChangeFailed(w http.ResponseWriter, r *http.Request, err error, event string, meta map[string]any) bool {
	if err == nil {
		return false
	}
	var invalid *store.SecurityValidationError
	switch {
	case errors.As(err, &invalid):
		Error(w, http.StatusBadRequest, invalid.Msg)
	case errors.Is(err, store.ErrSecurityNotFound), errors.Is(err, pgx.ErrNoRows):
		Error(w, http.StatusNotFound, "Not found on this host")
		return true // nothing changed and nothing was refused: not audited
	case errors.Is(err, store.ErrSecurityNotAcceptable):
		Error(w, http.StatusConflict, store.ErrSecurityNotAcceptable.Error())
	default:
		slog.Error("security: change failed", "event", event, "error", err)
		Error(w, http.StatusInternalServerError, "Failed to save the change")
	}
	if invalid != nil || errors.Is(err, store.ErrSecurityNotAcceptable) {
		meta["error"] = err.Error()
	} else {
		meta["error"] = "internal error"
	}
	h.recordAudit(r, event, false, meta)
	return true
}

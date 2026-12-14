package handler

import (
	"errors"
	"log/slog"
	"net/http"

	"github.com/PatchMon/PatchMon/server-source-code/internal/store"
	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5"
)

// Audit log event names for the detection settings.
const (
	auditEventSecurityExtraPathsGlobal = "security_extra_paths_global_update"
	auditEventSecurityExtraPathsHost   = "security_extra_paths_host_update"
	auditEventSecurityStopExpecting    = "security_listener_stop_expecting"
)

type extraPathsRequest struct {
	Paths []string `json:"paths"`
}

// pathList keeps a JSON list a list, never null.
func pathList(p []string) []string {
	if p == nil {
		return []string{}
	}
	return p
}

// GetGlobalExtraPaths handles GET /api/v1/settings/security/extra-paths.
func (h *SecurityHandler) GetGlobalExtraPaths(w http.ResponseWriter, r *http.Request) {
	paths, err := h.security.GlobalExtraPaths(r.Context())
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		slog.Error("security: load extra paths failed", "error", err)
		Error(w, http.StatusInternalServerError, "Failed to load extra watch paths")
		return
	}
	JSON(w, http.StatusOK, map[string]any{"paths": pathList(paths)})
}

// UpdateGlobalExtraPaths handles PUT /api/v1/settings/security/extra-paths
// with {"paths": [...]}. Every host with the configs check watches them.
func (h *SecurityHandler) UpdateGlobalExtraPaths(w http.ResponseWriter, r *http.Request) {
	var req extraPathsRequest
	if err := decodeJSON(r, &req); err != nil {
		Error(w, http.StatusBadRequest, "Invalid request body")
		return
	}
	clean, err := h.security.SetGlobalExtraPaths(r.Context(), req.Paths)
	meta := map[string]any{"count": len(req.Paths)}
	if errors.Is(err, store.ErrNoSettingsRow) {
		Error(w, http.StatusConflict, "Settings are not initialised yet")
		return
	}
	if !h.securityChangeFailed(w, r, err, auditEventSecurityExtraPathsGlobal, meta) {
		meta["paths"] = clean
		h.recordAudit(r, auditEventSecurityExtraPathsGlobal, true, meta)
		JSON(w, http.StatusOK, map[string]any{"paths": pathList(clean)})
	}
}

// GetHostExtraPaths handles GET /api/v1/hosts/{hostId}/security/extra-paths:
// the host's own paths, the fleet-wide ones, the merged list the agent gets
// and any global paths left out because the merge is capped at 50.
func (h *SecurityHandler) GetHostExtraPaths(w http.ResponseWriter, r *http.Request) {
	hostID := chi.URLParam(r, "hostId")
	paths, err := h.security.HostExtraPaths(r.Context(), hostID)
	if errors.Is(err, pgx.ErrNoRows) {
		Error(w, http.StatusNotFound, "Host not found")
		return
	}
	if err != nil {
		slog.Error("security: load host extra paths failed", "host_id", hostID, "error", err)
		Error(w, http.StatusInternalServerError, "Failed to load extra watch paths")
		return
	}
	global, err := h.security.GlobalExtraPaths(r.Context())
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		slog.Error("security: load extra paths failed", "error", err)
		Error(w, http.StatusInternalServerError, "Failed to load extra watch paths")
		return
	}
	// effective is what the agent is sent (host paths first, at most 50);
	// dropped are the global paths that did not fit.
	effective, dropped := store.MergeExtraPaths(paths, global)
	JSON(w, http.StatusOK, map[string]any{
		"paths": pathList(paths), "global": pathList(global),
		"effective": effective, "dropped": dropped,
	})
}

// UpdateHostExtraPaths handles PUT /api/v1/hosts/{hostId}/security/extra-paths
// with {"paths": [...]}.
func (h *SecurityHandler) UpdateHostExtraPaths(w http.ResponseWriter, r *http.Request) {
	hostID := chi.URLParam(r, "hostId")
	var req extraPathsRequest
	if err := decodeJSON(r, &req); err != nil {
		Error(w, http.StatusBadRequest, "Invalid request body")
		return
	}
	host, ok := loadHost(w, r, h.hosts, hostID)
	if !ok {
		return
	}
	clean, err := h.security.SetHostExtraPaths(r.Context(), hostID, req.Paths)
	meta := map[string]any{"host_id": hostID, "host_name": host.FriendlyName, "count": len(req.Paths)}
	if !h.securityChangeFailed(w, r, err, auditEventSecurityExtraPathsHost, meta) {
		meta["paths"] = clean
		h.recordAudit(r, auditEventSecurityExtraPathsHost, true, meta)
		h.GetHostExtraPaths(w, r)
	}
}

// GetFiles handles GET /api/v1/hosts/{hostId}/security/files: watched config
// files and units with mode, owner and modified time.
func (h *SecurityHandler) GetFiles(w http.ResponseWriter, r *http.Request) {
	hostID := chi.URLParam(r, "hostId")
	if _, ok := loadHost(w, r, h.hosts, hostID); !ok {
		return
	}
	files, err := h.security.Files(r.Context(), hostID)
	if err != nil {
		slog.Error("security: list files failed", "host_id", hostID, "error", err)
		Error(w, http.StatusInternalServerError, "Failed to load watched files")
		return
	}
	JSON(w, http.StatusOK, map[string]any{"files": files})
}

// GetListeners handles GET /api/v1/hosts/{hostId}/security/listeners: the
// ports table, with what is listening now (program, package, address and
// whether the baseline expects it) and the expected ports that went away.
func (h *SecurityHandler) GetListeners(w http.ResponseWriter, r *http.Request) {
	hostID := chi.URLParam(r, "hostId")
	if _, ok := loadHost(w, r, h.hosts, hostID); !ok {
		return
	}
	out, err := h.security.Listeners(r.Context(), hostID)
	if err != nil {
		slog.Error("security: list listeners failed", "host_id", hostID, "error", err)
		Error(w, http.StatusInternalServerError, "Failed to load listening ports")
		return
	}
	JSON(w, http.StatusOK, out)
}

// GetProcesses handles GET /api/v1/hosts/{hostId}/security/processes: the
// process explorer's list from the latest report, or available:false with a
// plain reason (no report yet, the check is off, or the agent is too old to
// send one).
func (h *SecurityHandler) GetProcesses(w http.ResponseWriter, r *http.Request) {
	hostID := chi.URLParam(r, "hostId")
	if _, ok := loadHost(w, r, h.hosts, hostID); !ok {
		return
	}
	out, err := h.security.ProcessList(r.Context(), hostID)
	if err != nil {
		slog.Error("security: list processes failed", "host_id", hostID, "error", err)
		Error(w, http.StatusInternalServerError, "Failed to load the process list")
		return
	}
	JSON(w, http.StatusOK, out)
}

// StopExpecting handles POST
// /api/v1/hosts/{hostId}/security/events/{eventId}/stop-expecting: the port
// of a listener_missing alert is forgotten and the alert closed.
func (h *SecurityHandler) StopExpecting(w http.ResponseWriter, r *http.Request) {
	hostID, eventID := chi.URLParam(r, "hostId"), chi.URLParam(r, "eventId")
	host, ok := loadHost(w, r, h.hosts, hostID)
	if !ok {
		return
	}
	key, err := h.security.StopExpectingListener(r.Context(), hostID, eventID)
	meta := map[string]any{"host_id": hostID, "host_name": host.FriendlyName, "event_id": eventID}
	if key != "" {
		meta["key"] = key
	}
	if !h.securityChangeFailed(w, r, err, auditEventSecurityStopExpecting, meta) {
		h.recordAudit(r, auditEventSecurityStopExpecting, true, meta)
		JSON(w, http.StatusOK, map[string]any{"key": key})
	}
}

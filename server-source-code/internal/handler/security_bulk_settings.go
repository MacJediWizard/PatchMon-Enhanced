package handler

import (
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"

	"github.com/PatchMon/PatchMon/server-source-code/internal/middleware"
	"github.com/PatchMon/PatchMon/server-source-code/internal/store"
)

// maxBulkSettingsHosts caps one bulk settings change.
const maxBulkSettingsHosts = 1000

// hostSettingsView is one host in GET /security/hosts/settings.
type hostSettingsView struct {
	store.HostSecuritySettingsRow
	AgentOnline bool `json:"agent_online"`
}

// ListHostSettings handles GET /api/v1/security/hosts/settings: every host's
// watchdog switch, checks and interval, watchdog on or off.
func (h *SecurityHandler) ListHostSettings(w http.ResponseWriter, r *http.Request) {
	rows, err := h.security.ListHostSettings(r.Context())
	if err != nil {
		slog.Error("security: list host settings failed", "error", err)
		Error(w, http.StatusInternalServerError, "Failed to load host security settings")
		return
	}
	tuning, err := h.security.Tuning(r.Context())
	if err != nil {
		slog.Error("security: load tuning failed", "error", err)
		Error(w, http.StatusInternalServerError, "Failed to load host security settings")
		return
	}
	hosts := make([]hostSettingsView, 0, len(rows))
	for _, row := range rows {
		v := hostSettingsView{HostSecuritySettingsRow: row}
		if h.checkNow != nil {
			v.AgentOnline = h.checkNow.connected(row.ApiID)
		}
		hosts = append(hosts, v)
	}
	JSON(w, http.StatusOK, map[string]any{
		"hosts":             hosts,
		"available":         store.SecurityCollectors,
		"recommended":       store.RecommendedSecurityCollectors,
		"global_interval_s": tuning.IntervalS,
	})
}

// bulkSettingsRequest is the PUT /security/hosts/settings body. Every field
// but host_ids is optional and left-out fields keep each host's own value.
// collectors is a patch (true on, false off); interval_s is three-way like
// the single-host PUT: left out keeps, null uses the global one, a number sets.
type bulkSettingsRequest struct {
	HostIDs    []string        `json:"host_ids"`
	Enabled    *bool           `json:"enabled"`
	Collectors map[string]bool `json:"collectors"`
	IntervalS  json.RawMessage `json:"interval_s"`
}

// BulkUpdateSettings handles PUT /api/v1/security/hosts/settings: one change
// to several hosts at once, all or nothing, with an audit entry per host
// written in the same transaction.
func (h *SecurityHandler) BulkUpdateSettings(w http.ResponseWriter, r *http.Request) {
	var req bulkSettingsRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 256<<10)).Decode(&req); err != nil {
		Error(w, http.StatusBadRequest, "Invalid request body")
		return
	}
	ids := dedupeIDs(req.HostIDs)
	switch {
	case len(ids) == 0:
		Error(w, http.StatusBadRequest, "host_ids is required")
		return
	case len(ids) > maxBulkSettingsHosts:
		Error(w, http.StatusBadRequest, "Too many hosts in one request")
		return
	}
	interval, intervalSet, err := securitySettingsRequest{IntervalS: req.IntervalS}.intervalChange()
	if err == nil {
		change := store.SecurityBulkChange{
			HostIDs: ids, Enabled: req.Enabled, Collectors: req.Collectors,
			IntervalSet: intervalSet, IntervalS: interval,
		}
		if h.audit != nil {
			actorID, _ := r.Context().Value(middleware.UserIDKey).(string)
			change.Audit = func(c store.SecurityBulkHost) store.AuditEntry {
				return newAuditEntry(r, auditEventSecuritySettings, actorID, "", true, map[string]any{
					"host_id": c.HostID, "host_name": c.Name, "bulk": true,
					"enabled": c.Enabled, "collectors": c.Collectors, "interval_s": c.IntervalS,
					"before_enabled": c.BeforeEnabled, "before_collectors": c.BeforeCollectors,
					"before_interval_s": c.BeforeIntervalS,
				})
			}
		}
		var changed []store.SecurityBulkHost
		var missing []string
		changed, missing, err = h.security.BulkUpdateSettings(r.Context(), change)
		if err == nil {
			JSON(w, http.StatusOK, map[string]any{"updated": changed, "skipped": missing})
			return
		}
	}
	var invalid *store.SecurityValidationError
	if errors.As(err, &invalid) {
		h.recordAudit(r, auditEventSecuritySettings, false, map[string]any{"bulk": true, "hosts": len(ids), "error": invalid.Msg})
		Error(w, http.StatusBadRequest, invalid.Msg)
		return
	}
	slog.Error("security: bulk settings update failed", "hosts", len(ids), "error", err)
	Error(w, http.StatusInternalServerError, "Failed to save security settings")
}

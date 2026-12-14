package handler

import (
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"

	"github.com/PatchMon/PatchMon/server-source-code/internal/store"
)

// auditEventSecurityTuning is the audit log event for a scoring and
// baseline tuning change.
const auditEventSecurityTuning = "security_tuning_update"

// GetTuning handles GET /api/v1/settings/security/tuning: the scoring and
// baseline tuning and the global check interval.
func (h *SecurityHandler) GetTuning(w http.ResponseWriter, r *http.Request) {
	t, err := h.security.Tuning(r.Context())
	if err != nil {
		slog.Error("security: load tuning failed", "error", err)
		Error(w, http.StatusInternalServerError, "Failed to load scoring settings")
		return
	}
	JSON(w, http.StatusOK, t)
}

// UpdateTuning handles PUT /api/v1/settings/security/tuning. Fields left out
// keep their current value. Scoring changes apply to later reports only;
// switching peer_ip_storage to redacted also rewrites the stored peers.
func (h *SecurityHandler) UpdateTuning(w http.ResponseWriter, r *http.Request) {
	old, err := h.security.Tuning(r.Context())
	if err != nil {
		slog.Error("security: load tuning failed", "error", err)
		Error(w, http.StatusInternalServerError, "Failed to load scoring settings")
		return
	}
	next := old
	if err := decodeJSON(r, &next); err != nil {
		// Name the field when a value has the wrong type, e.g. 40.5 for a band.
		var typeErr *json.UnmarshalTypeError
		if errors.As(err, &typeErr) && typeErr.Field != "" {
			want := " must be a number"
			if typeErr.Type != nil {
				switch typeErr.Type.String() {
				case "int":
					want = " must be a whole number"
				case "string":
					want = " must be text"
				}
			}
			Error(w, http.StatusBadRequest, typeErr.Field+want)
			return
		}
		Error(w, http.StatusBadRequest, "Invalid request body")
		return
	}
	err = h.security.SetTuning(r.Context(), next)
	meta := map[string]any{"old": old, "new": next}
	if errors.Is(err, store.ErrNoSettingsRow) {
		Error(w, http.StatusConflict, "Settings are not initialised yet")
		return
	}
	if !h.securityChangeFailed(w, r, err, auditEventSecurityTuning, meta) {
		h.recordAudit(r, auditEventSecurityTuning, true, meta)
		JSON(w, http.StatusOK, next)
	}
}

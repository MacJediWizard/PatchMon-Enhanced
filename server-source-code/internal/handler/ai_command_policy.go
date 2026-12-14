package handler

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"slices"
	"time"

	"github.com/PatchMon/PatchMon/server-source-code/internal/ai"
	"github.com/PatchMon/PatchMon/server-source-code/internal/middleware"
	"github.com/PatchMon/PatchMon/server-source-code/internal/store"
)

// auditEventAICommandPolicyUpdate is the audit log event for a change to the
// command policy level or allow list.
const auditEventAICommandPolicyUpdate = "ai_command_policy_update"

// GetCommandPolicy handles GET /api/v1/settings/ai/command-policy: the policy
// level and the admin allow list for suggested commands.
func (h *AIHandler) GetCommandPolicy(w http.ResponseWriter, r *http.Request) {
	cfg, err := h.settings.AICommandPolicy(r.Context())
	if err != nil {
		slog.Error("ai: load command policy failed", "error", err)
		Error(w, http.StatusInternalServerError, "Failed to load the command policy")
		return
	}
	JSON(w, http.StatusOK, cfg)
}

// UpdateCommandPolicy handles PUT /api/v1/settings/ai/command-policy with
// {"level": ..., "allowlist": [...]}. A missing level keeps the current one.
// Blocked commands stay blocked whatever is saved here.
func (h *AIHandler) UpdateCommandPolicy(w http.ResponseWriter, r *http.Request) {
	old, err := h.settings.AICommandPolicy(r.Context())
	if err != nil {
		slog.Error("ai: load command policy failed", "error", err)
		Error(w, http.StatusInternalServerError, "Failed to load the command policy")
		return
	}
	req := ai.PolicyConfig{Level: old.Level}
	if err := decodeJSON(r, &req); err != nil {
		Error(w, http.StatusBadRequest, "Invalid request body")
		return
	}
	clean, err := h.settings.SetAICommandPolicy(r.Context(), req)
	var invalid *ai.PolicyConfigError
	switch {
	case errors.As(err, &invalid):
		h.recordPolicyUpdate(r, false, map[string]any{"old": old, "error": invalid.Msg})
		Error(w, http.StatusBadRequest, invalid.Msg)
		return
	case errors.Is(err, store.ErrNoSettingsRow):
		Error(w, http.StatusConflict, "Settings are not initialised yet")
		return
	case err != nil:
		slog.Error("ai: save command policy failed", "error", err)
		Error(w, http.StatusInternalServerError, "Failed to save the command policy")
		return
	}
	// Only a real change is worth an audit row.
	if clean.Level != old.Level || !slices.Equal(clean.Allowlist, old.Allowlist) {
		h.recordPolicyUpdate(r, true, map[string]any{"old": old, "new": clean})
	}
	JSON(w, http.StatusOK, clean)
}

// recordPolicyUpdate writes one command policy change to the audit log. A
// client that went away must not lose the record.
func (h *AIHandler) recordPolicyUpdate(r *http.Request, success bool, meta map[string]any) {
	audit := h.auditLog()
	if audit == nil {
		return
	}
	actorID, _ := r.Context().Value(middleware.UserIDKey).(string)
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 5*time.Second)
	defer cancel()
	if err := audit.Record(ctx, newAuditEntry(r, auditEventAICommandPolicyUpdate, actorID, "", success, meta)); err != nil {
		slog.Error("ai: command policy update audit write failed", "error", err)
	}
}

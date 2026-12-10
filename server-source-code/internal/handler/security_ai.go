package handler

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"strconv"

	"github.com/PatchMon/PatchMon/server-source-code/internal/ai/insights"
	hostctx "github.com/PatchMon/PatchMon/server-source-code/internal/context"
	"github.com/PatchMon/PatchMon/server-source-code/internal/middleware"
	"github.com/PatchMon/PatchMon/server-source-code/internal/store"
	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5"
)

// WithAIRuns lets the event context and patch priority reads carry the
// latest AI hint or note. Without it they return PatchMon's facts only.
func (h *SecurityHandler) WithAIRuns(st *store.AIInsightsStore, settings *store.SettingsStore) *SecurityHandler {
	h.aiRuns, h.settings = st, settings
	return h
}

// aiAttachment is the AI part of a read: whether the feature is usable, and
// the latest stored run for the subject when it is.
type aiAttachment struct {
	show      bool // false: omit every ai_* key
	available bool
	run       *store.AIRunView
	stale     bool
}

// latestAI finds the latest AI run for a subject. API token callers never
// get one, so a script cannot act on a verdict; nor do callers without the
// ai module. With the feature switch off the run is not returned at all.
func (h *SecurityHandler) latestAI(ctx context.Context, feature, subjectType, subjectID, digest string, offerRun bool) aiAttachment {
	if h.aiRuns == nil || h.settings == nil || !hostctx.HasModule(ctx, "ai") {
		return aiAttachment{}
	}
	if _, token := middleware.ApiTokenID(ctx); token {
		return aiAttachment{}
	}
	s, err := h.settings.GetFirst(ctx)
	if err != nil {
		slog.Error("security: ai settings failed", "error", err)
		return aiAttachment{}
	}
	a := aiAttachment{show: true, available: insights.Enabled(s, feature)}
	if !a.available || !offerRun {
		return a
	}
	run, err := h.aiRuns.LatestRun(ctx, feature, subjectType, subjectID)
	if err != nil {
		slog.Error("security: latest ai run failed", "feature", feature, "error", err)
		return a
	}
	if run != nil {
		a.run, a.stale = run, run.InputDigest != digest
	}
	return a
}

// eventContextResponse is an event's context plus, for session callers with
// the ai module, the latest accept hint.
type eventContextResponse struct {
	*store.SecurityEventContext
	AIHintAvailable *bool            `json:"ai_hint_available,omitempty"`
	AIHintStale     *bool            `json:"ai_hint_stale,omitempty"`
	AIHint          *store.AIRunView `json:"ai_hint,omitempty"`
}

// EventContext handles GET /api/v1/hosts/{hostId}/security/events/{eventId}/context:
// what PatchMon knows about an event, worked out without AI.
func (h *SecurityHandler) EventContext(w http.ResponseWriter, r *http.Request) {
	hostID, eventID := chi.URLParam(r, "hostId"), chi.URLParam(r, "eventId")
	c, err := h.security.EventContext(r.Context(), hostID, eventID)
	if errors.Is(err, store.ErrSecurityNotFound) || errors.Is(err, pgx.ErrNoRows) {
		Error(w, http.StatusNotFound, "Not found on this host")
		return
	}
	if err != nil {
		slog.Error("security: event context failed", "host_id", hostID, "event_id", eventID, "error", err)
		Error(w, http.StatusInternalServerError, "Failed to load event context")
		return
	}
	resp := eventContextResponse{SecurityEventContext: c}
	a := h.latestAI(r.Context(), insights.FeatureAcceptHint, insights.SubjectEvent, c.EventID, c.Digest, c.HintEligible)
	if a.show {
		resp.AIHintAvailable = &a.available
		if a.run != nil {
			resp.AIHint, resp.AIHintStale = a.run, &a.stale
		} else {
			resp.AIHintStale = new(bool)
		}
	}
	JSON(w, http.StatusOK, resp)
}

// patchPriorityResponse is a host's ranked updates plus, for session callers
// with the ai module, the latest patch note.
type patchPriorityResponse struct {
	*store.HostPatchPriority
	AINoteAvailable *bool            `json:"ai_note_available,omitempty"`
	AINoteStale     *bool            `json:"ai_note_stale,omitempty"`
	AINote          *store.AIRunView `json:"ai_note,omitempty"`
}

// PatchPriority handles GET /api/v1/hosts/{hostId}/security/patch-priority:
// the host's pending updates ordered by exposure. The order never comes from AI.
func (h *SecurityHandler) PatchPriority(w http.ResponseWriter, r *http.Request) {
	hostID := chi.URLParam(r, "hostId")
	p, err := h.security.HostPatchPriority(r.Context(), hostID)
	if errors.Is(err, pgx.ErrNoRows) {
		Error(w, http.StatusNotFound, "Host not found")
		return
	}
	if err != nil {
		slog.Error("security: patch priority failed", "host_id", hostID, "error", err)
		Error(w, http.StatusInternalServerError, "Failed to load patch priority")
		return
	}
	resp := patchPriorityResponse{HostPatchPriority: p}
	a := h.latestAI(r.Context(), insights.FeaturePatchPriority, insights.SubjectHost, p.HostID, p.Digest, true)
	if a.show {
		resp.AINoteAvailable = &a.available
		if a.run != nil {
			resp.AINote, resp.AINoteStale = a.run, &a.stale
		} else {
			resp.AINoteStale = new(bool)
		}
	}
	JSON(w, http.StatusOK, resp)
}

// FleetPatchPriority handles GET /api/v1/security/patch-priority?limit=50:
// the most exposed pending updates across watchdog hosts. limit is 1..200.
func (h *SecurityHandler) FleetPatchPriority(w http.ResponseWriter, r *http.Request) {
	limit := store.FleetPatchDefaultLimit
	if v := r.URL.Query().Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > store.FleetPatchMaxLimit {
			Error(w, http.StatusBadRequest, "limit must be between 1 and 200")
			return
		}
		limit = n
	}
	p, err := h.security.FleetPatchPriority(r.Context(), limit)
	if err != nil {
		slog.Error("security: fleet patch priority failed", "error", err)
		Error(w, http.StatusInternalServerError, "Failed to load patch priority")
		return
	}
	JSON(w, http.StatusOK, p)
}

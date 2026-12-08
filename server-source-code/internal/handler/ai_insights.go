package handler

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"slices"
	"strconv"
	"time"

	"github.com/PatchMon/PatchMon/server-source-code/internal/ai/insights"
	hostctx "github.com/PatchMon/PatchMon/server-source-code/internal/context"
	"github.com/PatchMon/PatchMon/server-source-code/internal/database"
	"github.com/PatchMon/PatchMon/server-source-code/internal/middleware"
	"github.com/PatchMon/PatchMon/server-source-code/internal/store"
	"github.com/go-chi/chi/v5"
)

// SecurityBriefer writes an AI security brief and saves the run. It returns
// nil when the brief is off. *queue.AIInsights satisfies it.
type SecurityBriefer interface {
	Brief(ctx context.Context, d *database.DB, tenantHost string, b *store.SecurityBrief, subjectType, subjectID string) *insights.Run
}

// WithInsights adds the AI Insights routes. briefer may be nil, which turns
// off "brief now".
func (h *AIHandler) WithInsights(st *store.AIInsightsStore, security *store.SecurityStore, dbs database.DBProvider, briefer SecurityBriefer) *AIHandler {
	h.insights, h.security, h.dbs, h.briefer = st, security, dbs, briefer
	return h
}

var (
	aiFeatures = []string{insights.FeatureTriage, insights.FeatureBrief, insights.FeatureCorrelation, insights.FeatureReview}
	aiStatuses = []string{insights.StatusOK, insights.StatusDropped, insights.StatusFailed, insights.StatusBudget, insights.StatusDisabled}
	aiSubjects = []string{insights.SubjectHost, insights.SubjectIncident, insights.SubjectReport, insights.SubjectBrief}
)

func queryLimit(r *http.Request) (int, bool) {
	v := r.URL.Query().Get("limit")
	if v == "" {
		return 0, true
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < 1 || n > store.AIRunsMaxLimit {
		return 0, false
	}
	return n, true
}

// ListRuns handles GET /api/v1/ai/runs: past AI calls, newest first, with
// optional feature, subject_type, subject_id, status and limit filters.
func (h *AIHandler) ListRuns(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	f := store.AIRunFilter{Feature: q.Get("feature"), SubjectType: q.Get("subject_type"), SubjectID: q.Get("subject_id"), Status: q.Get("status")}
	switch {
	case f.Feature != "" && !slices.Contains(aiFeatures, f.Feature):
		Error(w, http.StatusBadRequest, "Unknown feature")
		return
	case f.Status != "" && !slices.Contains(aiStatuses, f.Status):
		Error(w, http.StatusBadRequest, "Unknown status")
		return
	case f.SubjectType != "" && !slices.Contains(aiSubjects, f.SubjectType):
		Error(w, http.StatusBadRequest, "Unknown subject type")
		return
	case len(f.SubjectID) > 64:
		Error(w, http.StatusBadRequest, "subject_id is too long")
		return
	}
	limit, ok := queryLimit(r)
	if !ok {
		Error(w, http.StatusBadRequest, "limit must be between 1 and 200")
		return
	}
	f.Limit = limit
	runs, err := h.insights.ListRuns(r.Context(), f)
	if err != nil {
		slog.Error("ai insights: list runs failed", "error", err)
		Error(w, http.StatusInternalServerError, "Failed to load AI history")
		return
	}
	JSON(w, http.StatusOK, map[string]any{"runs": runs})
}

// GetUsage handles GET /api/v1/ai/usage: today's budget use per feature and
// the calls of the last 24 hours.
func (h *AIHandler) GetUsage(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	s, err := h.settings.GetFirst(ctx)
	if err != nil {
		Error(w, http.StatusInternalServerError, "Failed to load settings")
		return
	}
	totals, err := h.insights.RunTotalsSince(ctx, time.Now().Add(-24*time.Hour))
	if err != nil {
		slog.Error("ai insights: usage totals failed", "error", err)
		Error(w, http.StatusInternalServerError, "Failed to load AI usage")
		return
	}
	out := map[string]any{"daily_token_budget": s.AiDailyTokenBudget, "last_24h": totals, "budget": nil}
	if c := h.rdb.RDB(ctx); c != nil {
		if u, err := insights.NewBudget(c, hostctx.TenantHostKey(ctx)).Usage(ctx, s); err == nil {
			out["budget"] = u
		}
	}
	JSON(w, http.StatusOK, out)
}

// ListSecurityReviews handles GET /api/v1/security/ai-reviews. Dismissed
// observations are included with include_dismissed=true.
func (h *AIHandler) ListSecurityReviews(w http.ResponseWriter, r *http.Request) {
	limit, ok := queryLimit(r)
	if !ok {
		Error(w, http.StatusBadRequest, "limit must be between 1 and 200")
		return
	}
	all := r.URL.Query().Get("include_dismissed") == "true"
	reviews, err := h.insights.ListReviews(r.Context(), all, limit)
	if err != nil {
		slog.Error("ai insights: list reviews failed", "error", err)
		Error(w, http.StatusInternalServerError, "Failed to load AI observations")
		return
	}
	JSON(w, http.StatusOK, map[string]any{"reviews": reviews})
}

// DismissSecurityReview handles POST /api/v1/security/ai-reviews/{id}/dismiss.
func (h *AIHandler) DismissSecurityReview(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	userID, _ := r.Context().Value(middleware.UserIDKey).(string)
	ok, err := h.insights.DismissReview(r.Context(), id, userID, time.Now())
	if err != nil {
		slog.Error("ai insights: dismiss review failed", "error", err)
		Error(w, http.StatusInternalServerError, "Failed to dismiss observation")
		return
	}
	if !ok {
		Error(w, http.StatusNotFound, "Observation not found or already dismissed")
		return
	}
	JSON(w, http.StatusOK, map[string]any{"dismissed": true})
}

// BriefNow handles POST /api/v1/security/ai-brief: an AI summary of the
// security watchdog for the last hours (default 24, at most 168). The call
// is saved in AI history whatever its outcome.
func (h *AIHandler) BriefNow(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Hours int `json:"hours"`
	}
	if r.ContentLength != 0 {
		if err := decodeJSON(r, &req); err != nil {
			Error(w, http.StatusBadRequest, "Invalid request body")
			return
		}
	}
	if req.Hours < 0 || req.Hours > store.BriefMaxHours {
		Error(w, http.StatusBadRequest, "hours must be between 1 and 168")
		return
	}
	ctx := r.Context()
	userID, _ := ctx.Value(middleware.UserIDKey).(string)
	if !h.checkRateLimit(ctx, userID) {
		Error(w, http.StatusTooManyRequests, "Too many AI requests. Please wait a minute.")
		return
	}
	if h.briefer == nil {
		Error(w, http.StatusConflict, "AI security brief is off")
		return
	}
	b, err := h.security.Brief(ctx, req.Hours, nil, time.Now().UTC())
	if err != nil {
		slog.Error("ai insights: brief data failed", "error", err)
		Error(w, http.StatusInternalServerError, "Failed to load security data")
		return
	}
	if b.Input.WatchedHosts == 0 {
		Error(w, http.StatusConflict, "The security watchdog is not on for any host")
		return
	}
	run := h.briefer.Brief(ctx, h.dbs.DB(ctx), hostctx.TenantHostKey(ctx), b, insights.SubjectBrief, userID)
	if run == nil {
		Error(w, http.StatusConflict, "AI security brief is off. Turn on AI Insights and the brief in AI settings.")
		return
	}
	JSON(w, http.StatusOK, map[string]any{"run": runView(*run), "hours": b.Hours})
}

// aiOverviewReviews is how many open AI observations the overview carries.
const aiOverviewReviews = 20

// AIOverview handles GET /api/v1/security/ai-overview: one read for clients
// that may not call /ai/* (the mobile apps hold API tokens, and /ai/* stays
// closed to them). It has no module gate, so a caller can always learn that
// AI is unavailable. Only booleans, the latest brief and the open
// observations go out: never the key, provider or token budget.
func (h *AIHandler) AIOverview(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	if !hostctx.HasModule(ctx, "ai") {
		JSON(w, http.StatusOK, map[string]any{"ai": map[string]any{"available": false}})
		return
	}
	s, err := h.settings.GetFirst(ctx)
	if err != nil {
		slog.Error("ai insights: overview settings failed", "error", err)
		Error(w, http.StatusInternalServerError, "Failed to load settings")
		return
	}
	runs, err := h.insights.ListRuns(ctx, store.AIRunFilter{Feature: insights.FeatureBrief, Limit: 1})
	if err != nil {
		slog.Error("ai insights: overview brief failed", "error", err)
		Error(w, http.StatusInternalServerError, "Failed to load AI history")
		return
	}
	reviews, err := h.insights.ListReviews(ctx, false, aiOverviewReviews)
	if err != nil {
		slog.Error("ai insights: overview reviews failed", "error", err)
		Error(w, http.StatusInternalServerError, "Failed to load AI observations")
		return
	}
	var latest *store.AIRunView
	if len(runs) > 0 {
		latest = &runs[0]
	}
	JSON(w, http.StatusOK, map[string]any{
		"ai": map[string]any{
			"available":           true,
			"enabled":             s.AiEnabled,
			"configured":          aiReady(s, h.enc),
			"insights_enabled":    s.AiInsightsEnabled,
			"triage_enabled":      s.AiTriageEnabled,
			"brief_enabled":       s.AiBriefEnabled,
			"correlation_enabled": s.AiCorrelationEnabled,
			"review_enabled":      s.AiReviewEnabled,
		},
		"latest_brief": latest,
		"reviews":      reviews,
	})
}

func runView(r insights.Run) store.AIRunView {
	v := store.AIRunView{
		ID: r.ID, Feature: r.Feature, Status: r.Status, Provider: r.Provider, Model: r.Model,
		PromptTokens: r.PromptTokens, CompletionTokens: r.CompletionTokens,
		DurationMs: int(r.Duration.Milliseconds()), CreatedAt: r.CreatedAt,
	}
	if r.SubjectType != "" {
		v.SubjectType = &r.SubjectType
	}
	if r.SubjectID != "" {
		v.SubjectID = &r.SubjectID
	}
	if r.Error != "" {
		v.Error = &r.Error
	}
	if out := r.OutputJSON(); out != nil {
		v.Output = json.RawMessage(out)
	}
	return v
}

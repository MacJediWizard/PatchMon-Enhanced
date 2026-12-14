package handler

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/PatchMon/PatchMon/server-source-code/internal/ai"
	hostctx "github.com/PatchMon/PatchMon/server-source-code/internal/context"
	"github.com/PatchMon/PatchMon/server-source-code/internal/database"
	"github.com/PatchMon/PatchMon/server-source-code/internal/middleware"
	"github.com/PatchMon/PatchMon/server-source-code/internal/models"
	"github.com/PatchMon/PatchMon/server-source-code/internal/store"
	"github.com/PatchMon/PatchMon/server-source-code/internal/util"
)

const (
	rateLimitWindow = 60 * time.Second
	rateLimitMax    = 30
)

// AIHandler handles AI-related routes.
type AIHandler struct {
	settings *store.SettingsStore
	aiSvc    *ai.Service
	enc      *util.Encryption
	rdb      *hostctx.RedisResolver

	// AI Insights; nil until WithInsights.
	insights *store.AIInsightsStore
	security *store.SecurityStore
	dbs      database.DBProvider
	briefer  SecurityBriefer
	advisor  SecurityAdvisor

	// audit records command policy decisions; see WithAuditLog.
	audit *store.AuditLogsStore
}

// NewAIHandler creates a new AI handler.
func NewAIHandler(settings *store.SettingsStore, aiSvc *ai.Service, enc *util.Encryption, rdb *hostctx.RedisResolver) *AIHandler {
	return &AIHandler{
		settings: settings,
		aiSvc:    aiSvc,
		enc:      enc,
		rdb:      rdb,
	}
}

// WithAuditLog records the terminal assistant's command policy decisions
// (every blocked or warning command) in the audit log. Without it the
// handler falls back to an audit store on the AI Insights database provider.
func (h *AIHandler) WithAuditLog(audit *store.AuditLogsStore) *AIHandler {
	h.audit = audit
	return h
}

// auditEventAICommandPolicy is the audit log event for an assistant reply
// or completion that held a blocked or warning command.
const auditEventAICommandPolicy = "ai_command_policy"

// maxAuditedCommandLen caps each command stored in the audit record.
const maxAuditedCommandLen = 500

func (h *AIHandler) auditLog() *store.AuditLogsStore {
	if h.audit == nil && h.dbs != nil {
		h.audit = store.NewAuditLogsStore(h.dbs)
	}
	return h.audit
}

// commandPolicy loads the admin's command policy. If it cannot be read the
// strict level is used, so a failed read never lets a warning through as
// safe.
func (h *AIHandler) commandPolicy(ctx context.Context) ai.PolicyConfig {
	cfg, err := h.settings.AICommandPolicy(ctx)
	if err != nil {
		slog.Error("ai: load command policy failed, using strict", "error", err)
		return ai.PolicyConfig{Level: ai.PolicyLevelStrict, Allowlist: []ai.AllowEntry{}}
	}
	return cfg
}

// reviewReply gives every command in an assistant reply its verdict under
// the admin's policy and records the decisions.
func (h *AIHandler) reviewReply(r *http.Request, reply string) []ai.SuggestedCommand {
	cfg := h.commandPolicy(r.Context())
	cmds := ai.ReviewResponse(reply, cfg)
	h.recordCommandPolicy(r, "assist", cfg, cmds)
	return cmds
}

// reviewLine gives a completed command line its verdict under the admin's
// policy and records the decision.
func (h *AIHandler) reviewLine(r *http.Request, line string) ai.Policy {
	cfg := h.commandPolicy(r.Context())
	c := ai.ReviewCommand(line, cfg)
	h.recordCommandPolicy(r, "complete", cfg, []ai.SuggestedCommand{c})
	return c.Policy
}

// recordCommandPolicy writes one audit record for the commands in an
// assistant reply or completion that are blocked or warned, or whose
// verdict the admin policy changed (including ones it made safe). Plain
// safe commands are not recorded. The record is marked unsuccessful when a
// command was blocked. A client that went away must not lose the record,
// so it does not use the request's cancellation.
func (h *AIHandler) recordCommandPolicy(r *http.Request, endpoint string, cfg ai.PolicyConfig, cmds []ai.SuggestedCommand) {
	var logged []map[string]any
	blocked, warned, adjusted, allowlisted := 0, 0, 0, 0
	for _, c := range cmds {
		switch c.Policy.Verdict {
		case ai.VerdictBlocked:
			blocked++
		case ai.VerdictWarning:
			warned++
		}
		if c.AdjustedBy != "" {
			adjusted++
			if c.AdjustedBy == ai.AdjustedByAllowlist {
				allowlisted++
			}
		}
		if c.Policy.Verdict == ai.VerdictSafe && c.AdjustedBy == "" {
			continue
		}
		entry := map[string]any{
			"command":      truncateForLog(c.Command, maxAuditedCommandLen),
			"verdict":      c.Policy.Verdict,
			"base_verdict": ai.WorstBase([]ai.SuggestedCommand{c}),
			"reasons":      c.Policy.Reasons,
		}
		if c.AdjustedBy != "" {
			entry["adjusted_by"] = c.AdjustedBy
		}
		logged = append(logged, entry)
	}
	audit := h.auditLog()
	if len(logged) == 0 || audit == nil {
		return
	}
	actorID, _ := r.Context().Value(middleware.UserIDKey).(string)
	meta := map[string]any{
		"endpoint":     endpoint,
		"level":        cfg.Level,
		"verdict":      ai.Worst(cmds),
		"base_verdict": ai.WorstBase(cmds),
		"blocked":      blocked,
		"warning":      warned,
		"adjusted":     adjusted,
		"allowlisted":  allowlisted,
		"commands":     logged,
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 5*time.Second)
	defer cancel()
	if err := audit.Record(ctx, newAuditEntry(r, auditEventAICommandPolicy, actorID, "", blocked == 0, meta)); err != nil {
		slog.Error("ai: command policy audit write failed", "endpoint", endpoint, "error", err)
	}
}

// checkRateLimit returns true if the request is allowed (under limit).
func (h *AIHandler) checkRateLimit(ctx context.Context, userID string) bool {
	rdb := h.rdb.RDB(ctx)
	if rdb == nil || userID == "" {
		return true
	}
	key := hostctx.TenantKey(ctx, "ratelimit:ai:"+userID)
	count, err := rdb.Incr(ctx, key).Result()
	if err != nil {
		return true // fail open
	}
	if count == 1 {
		_ = rdb.Expire(ctx, key, rateLimitWindow).Err()
	}
	return count <= rateLimitMax
}

// GetProviders returns available AI providers and models.
func (h *AIHandler) GetProviders(w http.ResponseWriter, r *http.Request) {
	providers := h.aiSvc.GetProviders()
	JSON(w, http.StatusOK, map[string]interface{}{"providers": providers})
}

// AI Insights daily token budget limits.
const (
	minAIDailyTokenBudget = 10_000
	maxAIDailyTokenBudget = 50_000_000
)

// aiReady reports whether the provider can be called: the settings hold what
// it needs and any saved key can be decrypted.
func aiReady(s *models.Settings, enc *util.Encryption) bool {
	if !ai.Configured(s) {
		return false
	}
	if s.AiAPIKey == nil || *s.AiAPIKey == "" {
		return true
	}
	if enc == nil {
		return false
	}
	_, err := enc.Decrypt(*s.AiAPIKey)
	return err == nil
}

// aiInsightsSettings is the AI Insights part of the settings reply.
func aiInsightsSettings(s *models.Settings) map[string]interface{} {
	return map[string]interface{}{
		"ai_base_url":               s.AiBaseURL,
		"ai_insights_enabled":       s.AiInsightsEnabled,
		"ai_triage_enabled":         s.AiTriageEnabled,
		"ai_brief_enabled":          s.AiBriefEnabled,
		"ai_correlation_enabled":    s.AiCorrelationEnabled,
		"ai_review_enabled":         s.AiReviewEnabled,
		"ai_accept_hints_enabled":   s.AiAcceptHintsEnabled,
		"ai_patch_priority_enabled": s.AiPatchPriorityEnabled,
		"ai_config_explain_enabled": s.AiConfigExplainEnabled,
		"ai_incident_story_enabled": s.AiIncidentStoryEnabled,
		"ai_security_ask_enabled":   s.AiSecurityAskEnabled,
		"ai_daily_token_budget":     s.AiDailyTokenBudget,
	}
}

// GetSettings returns AI settings (admin only).
func (h *AIHandler) GetSettings(w http.ResponseWriter, r *http.Request) {
	s, err := h.settings.GetFirst(r.Context())
	if err != nil {
		JSON(w, http.StatusOK, map[string]interface{}{
			"ai_enabled":         false,
			"ai_provider":        "openrouter",
			"ai_model":           nil,
			"ai_api_key_set":     false,
			"ai_api_key_invalid": false,
			"ai_configured":      false,
		})
		return
	}

	apiKeyValid := false
	apiKeyInvalid := false
	if s.AiAPIKey != nil && *s.AiAPIKey != "" {
		_, err := h.enc.Decrypt(*s.AiAPIKey)
		apiKeyValid = err == nil
		apiKeyInvalid = !apiKeyValid
	}

	if s.AiProvider == "" {
		s.AiProvider = "openrouter"
	}
	aiModel := s.AiModel
	if aiModel != nil {
		resolved := ai.ResolveModel(s.AiProvider, *aiModel)
		aiModel = &resolved
	}

	out := aiInsightsSettings(s)
	out["ai_enabled"] = s.AiEnabled
	out["ai_provider"] = s.AiProvider
	out["ai_model"] = aiModel
	out["ai_api_key_set"] = apiKeyValid
	out["ai_api_key_invalid"] = apiKeyInvalid
	out["ai_configured"] = aiReady(s, h.enc)
	JSON(w, http.StatusOK, out)
}

// UpdateSettingsRequest is the body for PUT /ai/settings.
type UpdateSettingsRequest struct {
	AiEnabled  *bool   `json:"ai_enabled"`
	AiProvider *string `json:"ai_provider"`
	AiModel    *string `json:"ai_model"`
	AiAPIKey   *string `json:"ai_api_key"`
	// AiAPIKeyClear removes the saved key, for a self-hosted server that
	// needs none.
	AiAPIKeyClear          *bool   `json:"ai_api_key_clear"`
	AiBaseURL              *string `json:"ai_base_url"`
	AiInsightsEnabled      *bool   `json:"ai_insights_enabled"`
	AiTriageEnabled        *bool   `json:"ai_triage_enabled"`
	AiBriefEnabled         *bool   `json:"ai_brief_enabled"`
	AiCorrelationEnabled   *bool   `json:"ai_correlation_enabled"`
	AiReviewEnabled        *bool   `json:"ai_review_enabled"`
	AiAcceptHintsEnabled   *bool   `json:"ai_accept_hints_enabled"`
	AiPatchPriorityEnabled *bool   `json:"ai_patch_priority_enabled"`
	AiConfigExplainEnabled *bool   `json:"ai_config_explain_enabled"`
	AiIncidentStoryEnabled *bool   `json:"ai_incident_story_enabled"`
	AiSecurityAskEnabled   *bool   `json:"ai_security_ask_enabled"`
	AiDailyTokenBudget     *int    `json:"ai_daily_token_budget"`
}

var allowedProviders = map[string]bool{
	"openrouter": true, "anthropic": true, "openai": true, "gemini": true, ai.OpenAICompatible: true,
}

// UpdateSettings updates AI settings (admin only).
func (h *AIHandler) UpdateSettings(w http.ResponseWriter, r *http.Request) {
	s, err := h.settings.GetFirst(r.Context())
	if err != nil {
		Error(w, http.StatusInternalServerError, "Failed to load settings")
		return
	}

	var req UpdateSettingsRequest
	if err := decodeJSON(r, &req); err != nil {
		Error(w, http.StatusBadRequest, "Invalid request body")
		return
	}

	if req.AiEnabled != nil {
		s.AiEnabled = *req.AiEnabled
	}
	if req.AiProvider != nil {
		if !allowedProviders[*req.AiProvider] {
			Error(w, http.StatusBadRequest, "Unknown AI provider")
			return
		}
		s.AiProvider = *req.AiProvider
	}
	if req.AiBaseURL != nil {
		if strings.TrimSpace(*req.AiBaseURL) == "" {
			s.AiBaseURL = nil
		} else {
			u, err := h.aiSvc.NormalizeBaseURL(*req.AiBaseURL)
			if err != nil {
				Error(w, http.StatusBadRequest, err.Error())
				return
			}
			s.AiBaseURL = &u
		}
	}
	if req.AiDailyTokenBudget != nil {
		b := *req.AiDailyTokenBudget
		if b < minAIDailyTokenBudget || b > maxAIDailyTokenBudget {
			Error(w, http.StatusBadRequest, fmt.Sprintf("Daily token budget must be between %d and %d", minAIDailyTokenBudget, maxAIDailyTokenBudget))
			return
		}
		s.AiDailyTokenBudget = b
	}
	for _, f := range []struct {
		in  *bool
		out *bool
	}{
		{req.AiInsightsEnabled, &s.AiInsightsEnabled},
		{req.AiTriageEnabled, &s.AiTriageEnabled},
		{req.AiBriefEnabled, &s.AiBriefEnabled},
		{req.AiCorrelationEnabled, &s.AiCorrelationEnabled},
		{req.AiReviewEnabled, &s.AiReviewEnabled},
		{req.AiAcceptHintsEnabled, &s.AiAcceptHintsEnabled},
		{req.AiPatchPriorityEnabled, &s.AiPatchPriorityEnabled},
		{req.AiConfigExplainEnabled, &s.AiConfigExplainEnabled},
		{req.AiIncidentStoryEnabled, &s.AiIncidentStoryEnabled},
		{req.AiSecurityAskEnabled, &s.AiSecurityAskEnabled},
	} {
		if f.in != nil {
			*f.out = *f.in
		}
	}
	if req.AiAPIKeyClear != nil && *req.AiAPIKeyClear {
		s.AiAPIKey = nil
	}
	if req.AiModel != nil {
		s.AiModel = req.AiModel
		if *req.AiModel == "" {
			s.AiModel = nil
		}
	}
	if req.AiAPIKey != nil && *req.AiAPIKey != "" {
		if util.IsEncrypted(*req.AiAPIKey) {
			s.AiAPIKey = req.AiAPIKey
		} else {
			encrypted, err := h.enc.Encrypt(*req.AiAPIKey)
			if err != nil {
				Error(w, http.StatusInternalServerError, "Failed to encrypt API key")
				return
			}
			s.AiAPIKey = &encrypted
		}
	}

	if s.AiProvider == ai.OpenAICompatible && s.AiBaseURL == nil && (s.AiEnabled || s.AiInsightsEnabled) {
		Error(w, http.StatusBadRequest, "A self-hosted provider needs its server address")
		return
	}

	if err := h.settings.UpdateAI(r.Context(), s); err != nil {
		Error(w, http.StatusInternalServerError, "Failed to update settings")
		return
	}

	out := aiInsightsSettings(s)
	out["message"] = "AI settings updated successfully"
	out["ai_enabled"] = s.AiEnabled
	out["ai_provider"] = s.AiProvider
	out["ai_model"] = s.AiModel
	out["ai_api_key_set"] = s.AiAPIKey != nil && *s.AiAPIKey != ""
	out["ai_configured"] = aiReady(s, h.enc)
	JSON(w, http.StatusOK, out)
}

// GetDebug returns encryption debug info (admin only).
func (h *AIHandler) GetDebug(w http.ResponseWriter, r *http.Request) {
	s, err := h.settings.GetFirst(r.Context())
	if err != nil {
		Error(w, http.StatusInternalServerError, "Failed to load settings")
		return
	}

	// Round-trip test
	testVal := "test-" + time.Now().Format("20060102150405")
	encrypted, encErr := h.enc.Encrypt(testVal)
	roundTripOk := false
	if encErr == nil {
		decrypted, decErr := h.enc.Decrypt(encrypted)
		roundTripOk = decErr == nil && decrypted == testVal
	}

	existingKeyStatus := "not_set"
	if s.AiAPIKey != nil && *s.AiAPIKey != "" {
		_, err := h.enc.Decrypt(*s.AiAPIKey)
		if err == nil {
			existingKeyStatus = "valid"
		} else {
			existingKeyStatus = "invalid_cannot_decrypt"
		}
	}

	roundTripResult := "failed"
	if roundTripOk {
		roundTripResult = "passed"
	}

	recommendation := "Configuration looks good"
	// We don't have getEncryptionStatus in Go - use a simple message
	JSON(w, http.StatusOK, map[string]interface{}{
		"encryption":     "configured",
		"roundTripTest":  roundTripResult,
		"existingApiKey": existingKeyStatus,
		"recommendation": recommendation,
	})
}

// TestConnection tests the AI connection (admin only).
func (h *AIHandler) TestConnection(w http.ResponseWriter, r *http.Request) {
	s, err := h.settings.GetFirst(r.Context())
	if err != nil {
		Error(w, http.StatusInternalServerError, "Failed to load settings")
		return
	}
	if !ai.Configured(s) {
		Error(w, http.StatusBadRequest, "AI provider is not configured")
		return
	}

	response, err := h.aiSvc.GetAssistance(s, "Respond with exactly: 'Connection successful!' - nothing else.", "", nil)
	if err != nil {
		Error(w, http.StatusBadRequest, "Connection test failed: "+err.Error())
		return
	}

	if strings.Contains(strings.ToLower(response), "connection successful") {
		JSON(w, http.StatusOK, map[string]interface{}{"success": true, "message": "AI connection test successful"})
		return
	}
	JSON(w, http.StatusOK, map[string]interface{}{
		"success":  true,
		"message":  "AI responded",
		"response": response,
	})
}

// AssistRequest is the body for POST /ai/assist.
type AssistRequest struct {
	Question string       `json:"question"`
	Context  string       `json:"context"`
	History  []ai.Message `json:"history"`
}

// Assist handles terminal assistance requests.
func (h *AIHandler) Assist(w http.ResponseWriter, r *http.Request) {
	userID, _ := r.Context().Value(middleware.UserIDKey).(string)
	if !h.checkRateLimit(r.Context(), userID) {
		Error(w, http.StatusTooManyRequests, "Rate limit exceeded. Please wait a moment.")
		return
	}

	s, err := h.settings.GetFirst(r.Context())
	if err != nil {
		Error(w, http.StatusInternalServerError, "Failed to load settings")
		return
	}
	if !s.AiEnabled {
		Error(w, http.StatusBadRequest, "AI assistant is not enabled")
		return
	}
	if !ai.Configured(s) {
		Error(w, http.StatusBadRequest, "AI provider is not configured")
		return
	}

	var req AssistRequest
	if err := decodeJSON(r, &req); err != nil {
		Error(w, http.StatusBadRequest, "Invalid request body")
		return
	}
	req.Question = strings.TrimSpace(req.Question)
	if len(req.Question) < 1 || len(req.Question) > 2000 {
		Error(w, http.StatusBadRequest, "question must be 1-2000 characters")
		return
	}
	if len(req.Context) > 10000 {
		req.Context = req.Context[:10000]
	}

	// Sanitize history: last 10 messages, role+content required, max 2000 chars each
	sanitized := make([]ai.Message, 0, 10)
	start := len(req.History) - 10
	if start < 0 {
		start = 0
	}
	for i := start; i < len(req.History) && len(sanitized) < 10; i++ {
		m := req.History[i]
		if m.Role == "" || m.Content == "" {
			continue
		}
		role := "user"
		if m.Role == "assistant" {
			role = "assistant"
		}
		content := m.Content
		if len(content) > 2000 {
			content = content[:2000]
		}
		sanitized = append(sanitized, ai.Message{Role: role, Content: content})
	}

	response, err := h.aiSvc.GetAssistance(s, req.Question, req.Context, sanitized)
	if err != nil {
		Error(w, http.StatusInternalServerError, "AI request failed: "+err.Error())
		return
	}
	// Every command the reply offers carries its policy decision; the
	// terminal must not offer a blocked one for insertion.
	commands := h.reviewReply(r, response)
	JSON(w, http.StatusOK, map[string]interface{}{"response": response, "commands": commands})
}

// CompleteRequest is the body for POST /ai/complete.
type CompleteRequest struct {
	Input   string `json:"input"`
	Context string `json:"context"`
}

// Complete handles command completion requests.
func (h *AIHandler) Complete(w http.ResponseWriter, r *http.Request) {
	userID, _ := r.Context().Value(middleware.UserIDKey).(string)
	if !h.checkRateLimit(r.Context(), userID) {
		Error(w, http.StatusTooManyRequests, "Rate limit exceeded")
		return
	}

	s, err := h.settings.GetFirst(r.Context())
	if err != nil {
		Error(w, http.StatusInternalServerError, "Failed to load settings")
		return
	}
	if !s.AiEnabled {
		Error(w, http.StatusBadRequest, "AI assistant is not enabled")
		return
	}
	if !ai.Configured(s) {
		Error(w, http.StatusBadRequest, "AI provider is not configured")
		return
	}

	var req CompleteRequest
	if err := decodeJSON(r, &req); err != nil {
		Error(w, http.StatusBadRequest, "Invalid request body")
		return
	}
	req.Input = strings.TrimLeft(req.Input, " \t")
	if len(strings.TrimSpace(req.Input)) < 2 || len(req.Input) > 500 {
		Error(w, http.StatusBadRequest, "input must be 2-500 characters")
		return
	}
	if len(req.Context) > 5000 {
		req.Context = req.Context[:5000]
	}

	completion, err := h.aiSvc.GetCompletion(s, req.Input, req.Context)
	if err != nil {
		Error(w, http.StatusInternalServerError, "Completion request failed: "+err.Error())
		return
	}
	if completion == "" {
		JSON(w, http.StatusOK, map[string]interface{}{"completion": ""})
		return
	}
	// The policy covers the whole line the completion would produce. A
	// blocked completion is withheld; the policy says why.
	line := req.Input + completion
	policy := h.reviewLine(r, line)
	if policy.Verdict == ai.VerdictBlocked {
		completion = ""
	}
	JSON(w, http.StatusOK, map[string]interface{}{"completion": completion, "policy": policy})
}

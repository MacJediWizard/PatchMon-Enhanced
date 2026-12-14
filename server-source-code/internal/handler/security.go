package handler

import (
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"time"

	"github.com/PatchMon/PatchMon/server-source-code/internal/auditrules"
	hostctx "github.com/PatchMon/PatchMon/server-source-code/internal/context"
	"github.com/PatchMon/PatchMon/server-source-code/internal/store"
	"github.com/PatchMon/PatchMon/server-source-code/internal/util"
	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5"
)

// SecurityHandler serves the host security watchdog endpoints.
type SecurityHandler struct {
	security   *store.SecurityStore
	hosts      *store.HostsStore
	reports    *store.ReportStore
	auditRules *auditrules.Service
	audit      *store.AuditLogsStore

	// AI runs for the event context and patch priority reads; see WithAIRuns.
	aiRuns   *store.AIInsightsStore
	settings *store.SettingsStore

	// rdb limits Ask runs per caller; see WithRedis.
	rdb *hostctx.RedisResolver

	// checkNow queues agent check-now commands; see WithCheckNow.
	checkNow *checkNowQueue
}

// NewSecurityHandler creates a SecurityHandler. reports is optional; when set,
// the first report of each hour is recorded in Agent Activity.
func NewSecurityHandler(security *store.SecurityStore, hosts *store.HostsStore, reports *store.ReportStore) *SecurityHandler {
	return &SecurityHandler{security: security, hosts: hosts, reports: reports}
}

// ReceiveReport handles POST /api/v1/hosts/security/report (agent, API key auth).
func (h *SecurityHandler) ReceiveReport(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	apiID := r.Header.Get("X-API-ID")
	apiKey := r.Header.Get("X-API-KEY")
	if apiID == "" || apiKey == "" {
		JSON(w, http.StatusUnauthorized, map[string]string{"error": "API credentials required"})
		return
	}
	host, err := h.hosts.GetByApiID(r.Context(), apiID)
	if err != nil || host == nil {
		JSON(w, http.StatusUnauthorized, map[string]string{"error": "Invalid API credentials"})
		return
	}
	if ok, err := util.VerifyAPIKey(apiKey, host.ApiKey); err != nil || !ok {
		JSON(w, http.StatusUnauthorized, map[string]string{"error": "Invalid API credentials"})
		return
	}

	raw, err := io.ReadAll(r.Body)
	if err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			JSON(w, http.StatusRequestEntityTooLarge, map[string]string{"error": "Security report is too large"})
			return
		}
		JSON(w, http.StatusBadRequest, map[string]string{"error": "Could not read request body"})
		return
	}
	var rep store.SecurityReport
	if err := json.Unmarshal(raw, &rep); err != nil {
		JSON(w, http.StatusBadRequest, map[string]string{"error": "Invalid JSON body"})
		return
	}

	res, err := h.security.Ingest(r.Context(), host.ID, &rep)
	if err != nil {
		var invalid *store.SecurityValidationError
		switch {
		case errors.As(err, &invalid):
			JSON(w, http.StatusBadRequest, map[string]string{"error": invalid.Msg})
		case errors.Is(err, store.ErrSecurityDisabled):
			// 409 tells the agent to stop its collectors until the next config fetch.
			JSON(w, http.StatusConflict, map[string]string{"error": err.Error()})
		default:
			slog.Error("security: ingest failed", "host_id", host.ID, "error", err)
			JSON(w, http.StatusInternalServerError, map[string]string{"error": "Failed to store security report"})
		}
		return
	}

	if h.reports != nil && res.RecordActivity {
		kb := float64(len(raw)) / 1024
		proc := time.Since(start).Seconds()
		if err := h.reports.InsertActivityRow(r.Context(), store.AgentActivityInsert{
			HostID:            host.ID,
			ReportType:        "security",
			SectionsSent:      []string{"security"},
			SectionsUnchanged: []string{},
			PayloadSizeKb:     &kb,
			ServerProcessing:  &proc,
			Status:            "success",
		}); err != nil {
			slog.Warn("security: failed to record agent activity row", "host_id", host.ID, "error", err)
		}
	}
	JSON(w, http.StatusOK, res)
}

// GetSettings handles GET /api/v1/hosts/{hostId}/security.
func (h *SecurityHandler) GetSettings(w http.ResponseWriter, r *http.Request) {
	settings, err := h.security.GetSettings(r.Context(), chi.URLParam(r, "hostId"))
	if errors.Is(err, pgx.ErrNoRows) {
		Error(w, http.StatusNotFound, "Host not found")
		return
	}
	if err != nil {
		Error(w, http.StatusInternalServerError, "Failed to load security settings")
		return
	}
	JSON(w, http.StatusOK, map[string]any{
		"enabled":              settings.Enabled,
		"collectors":           settings.Collectors,
		"available":            store.SecurityCollectors,
		"recommended":          store.RecommendedSecurityCollectors,
		"interval_s":           settings.IntervalS,
		"effective_interval_s": settings.EffectiveIntervalS,
	})
}

// securitySettingsRequest is the PUT /hosts/{hostId}/security body.
// interval_s is three-way: left out keeps the host's interval, null clears
// it (the host uses the global one), a number sets it.
type securitySettingsRequest struct {
	Enabled    bool            `json:"enabled"`
	Collectors map[string]bool `json:"collectors"`
	IntervalS  json.RawMessage `json:"interval_s"`
}

// intervalChange reads interval_s: set reports whether it was sent at all,
// and v is nil for null.
func (req securitySettingsRequest) intervalChange() (v *int, set bool, err error) {
	if len(req.IntervalS) == 0 {
		return nil, false, nil
	}
	if string(req.IntervalS) == "null" {
		return nil, true, nil
	}
	var n int
	if json.Unmarshal(req.IntervalS, &n) != nil {
		return nil, true, &store.SecurityValidationError{Msg: "interval_s must be a whole number of seconds or null"}
	}
	if err := store.ValidateSecurityInterval("interval_s", n); err != nil {
		return nil, true, err
	}
	return &n, true, nil
}

// UpdateSettings handles PUT /api/v1/hosts/{hostId}/security.
func (h *SecurityHandler) UpdateSettings(w http.ResponseWriter, r *http.Request) {
	hostID := chi.URLParam(r, "hostId")
	var req securitySettingsRequest
	if err := decodeJSON(r, &req); err != nil {
		Error(w, http.StatusBadRequest, "Invalid request body")
		return
	}
	existing, err := h.hosts.GetByID(r.Context(), hostID)
	if err != nil || existing == nil {
		Error(w, http.StatusNotFound, "Host not found")
		return
	}
	meta := map[string]any{"host_id": hostID, "host_name": existing.FriendlyName, "enabled": req.Enabled, "collectors": req.Collectors}
	// Check the interval before saving anything, so a bad one changes nothing.
	interval, intervalSet, err := req.intervalChange()
	if intervalSet {
		meta["interval_s"] = interval
	}
	if err == nil {
		err = h.security.UpdateSettings(r.Context(), hostID, store.SecuritySettings{Enabled: req.Enabled, Collectors: req.Collectors})
	}
	if err == nil && intervalSet {
		err = h.security.SetHostInterval(r.Context(), hostID, interval)
	}
	if err != nil {
		var invalid *store.SecurityValidationError
		if errors.As(err, &invalid) {
			meta["error"] = invalid.Msg
			h.recordAudit(r, auditEventSecuritySettings, false, meta)
			Error(w, http.StatusBadRequest, invalid.Msg)
			return
		}
		slog.Error("security: update settings failed", "host_id", hostID, "error", err)
		Error(w, http.StatusInternalServerError, "Failed to save security settings")
		return
	}
	h.recordAudit(r, auditEventSecuritySettings, true, meta)
	h.GetSettings(w, r)
}

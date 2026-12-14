package handler

import (
	"errors"
	"log/slog"
	"net/http"
	"strconv"
	"time"

	"github.com/PatchMon/PatchMon/server-source-code/internal/store"
	"github.com/go-chi/chi/v5"
)

// GetHistory handles GET /api/v1/hosts/{hostId}/security/history: the
// host's reports newest first. limit (1..200, default 50) and before (an
// RFC 3339 time from next_before) page back.
func (h *SecurityHandler) GetHistory(w http.ResponseWriter, r *http.Request) {
	hostID := chi.URLParam(r, "hostId")
	if _, ok := loadHost(w, r, h.hosts, hostID); !ok {
		return
	}
	limit := store.DefaultSecurityHistoryLimit
	if v := r.URL.Query().Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > store.MaxSecurityHistoryLimit {
			Error(w, http.StatusBadRequest, "limit must be between 1 and "+strconv.Itoa(store.MaxSecurityHistoryLimit))
			return
		}
		limit = n
	}
	var before *time.Time
	if v := r.URL.Query().Get("before"); v != "" {
		t, err := time.Parse(time.RFC3339Nano, v)
		if err != nil {
			Error(w, http.StatusBadRequest, "before must be an RFC 3339 time")
			return
		}
		t = t.UTC()
		before = &t
	}
	out, err := h.security.History(r.Context(), hostID, before, limit)
	if err != nil {
		slog.Error("security: list history failed", "host_id", hostID, "error", err)
		Error(w, http.StatusInternalServerError, "Failed to load security history")
		return
	}
	JSON(w, http.StatusOK, out)
}

// GetAuditTimeline handles GET
// /api/v1/hosts/{hostId}/security/audit-timeline?hours=: the audit counts of
// each report in the last hours (1..720, default 24), oldest first, at most
// 2000 of them.
func (h *SecurityHandler) GetAuditTimeline(w http.ResponseWriter, r *http.Request) {
	hostID := chi.URLParam(r, "hostId")
	if _, ok := loadHost(w, r, h.hosts, hostID); !ok {
		return
	}
	hours := store.DefaultAuditTimelineHours
	if v := r.URL.Query().Get("hours"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > store.MaxAuditTimelineHours {
			Error(w, http.StatusBadRequest, "hours must be between 1 and "+strconv.Itoa(store.MaxAuditTimelineHours))
			return
		}
		hours = n
	}
	out, err := h.security.AuditTimeline(r.Context(), hostID, hours, time.Now())
	if err != nil {
		slog.Error("security: audit timeline failed", "host_id", hostID, "error", err)
		Error(w, http.StatusInternalServerError, "Failed to load the audit timeline")
		return
	}
	JSON(w, http.StatusOK, out)
}

// CompareHistory handles GET
// /api/v1/hosts/{hostId}/security/history/compare?from=&to=: what changed
// between two of the host's reports, from the older to the newer.
func (h *SecurityHandler) CompareHistory(w http.ResponseWriter, r *http.Request) {
	hostID := chi.URLParam(r, "hostId")
	if _, ok := loadHost(w, r, h.hosts, hostID); !ok {
		return
	}
	from, to := r.URL.Query().Get("from"), r.URL.Query().Get("to")
	if from == "" || to == "" {
		Error(w, http.StatusBadRequest, "from and to report ids are required")
		return
	}
	out, err := h.security.CompareReports(r.Context(), hostID, from, to)
	if errors.Is(err, store.ErrSecurityNotFound) {
		Error(w, http.StatusNotFound, "Report not found")
		return
	}
	if err != nil {
		slog.Error("security: compare reports failed", "host_id", hostID, "error", err)
		Error(w, http.StatusInternalServerError, "Failed to compare reports")
		return
	}
	JSON(w, http.StatusOK, out)
}

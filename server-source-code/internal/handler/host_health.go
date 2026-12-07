package handler

import (
	"log/slog"
	"net/http"
	"time"

	"github.com/PatchMon/PatchMon/server-source-code/internal/alerts"
	"github.com/PatchMon/PatchMon/server-source-code/internal/database"
	"github.com/PatchMon/PatchMon/server-source-code/internal/store"
)

// HostHealthHandler serves the host health checks' current findings.
type HostHealthHandler struct {
	db    database.DBProvider
	hosts *store.HostsStore
}

// NewHostHealthHandler creates a HostHealthHandler.
func NewHostHealthHandler(db database.DBProvider, hosts *store.HostsStore) *HostHealthHandler {
	return &HostHealthHandler{db: db, hosts: hosts}
}

// Report handles GET /api/v1/reports/host-health[?host_id=]. It runs every
// check, whether or not its alert is on, and lists what each one finds now.
func (h *HostHealthHandler) Report(w http.ResponseWriter, r *http.Request) {
	var hostID *string
	if v := r.URL.Query().Get("host_id"); v != "" {
		if _, ok := loadHost(w, r, h.hosts, v); !ok {
			return
		}
		hostID = &v
	}
	checks, err := alerts.HostHealthReport(r.Context(), h.db.DB(r.Context()), hostID, time.Now().UTC())
	if err != nil {
		slog.Error("host health report failed", "error", err)
		Error(w, http.StatusInternalServerError, "Failed to load host health")
		return
	}
	JSON(w, http.StatusOK, map[string]any{"checks": checks})
}

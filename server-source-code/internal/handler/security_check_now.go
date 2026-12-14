package handler

import (
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"

	"github.com/PatchMon/PatchMon/server-source-code/internal/queue"
	"github.com/PatchMon/PatchMon/server-source-code/internal/store"
	"github.com/go-chi/chi/v5"
	"github.com/hibiken/asynq"
)

const auditEventSecurityCheckNow = "security_check_now"

// maxCheckNowHosts caps one bulk check-now request.
const maxCheckNowHosts = 1000

// Check-now outcomes for one host.
const (
	checkNowQueued        = "queued"         // sent to the agent queue
	checkNowAlreadyQueued = "already_queued" // an earlier request has not gone out yet
	checkNowOffline       = "offline"        // the agent is not connected; nothing queued
	checkNowFailed        = "failed"         // the queue refused it
	checkNowUnsupported   = "unsupported"    // the agent is too old to check now; nothing queued
)

// checkNowQueue is what check-now needs from the agent command queue.
type checkNowQueue struct {
	client    *asynq.Client
	inspector *asynq.Inspector
	connected func(apiID string) bool
}

// WithCheckNow enables the check-now routes. connected reports whether a
// host's agent is connected; requests for other hosts are not queued.
func (h *SecurityHandler) WithCheckNow(client *asynq.Client, inspector *asynq.Inspector, connected func(apiID string) bool) *SecurityHandler {
	if client != nil && connected != nil {
		h.checkNow = &checkNowQueue{client: client, inspector: inspector, connected: connected}
	}
	return h
}

// CheckNowResult is the outcome for one host.
type CheckNowResult struct {
	HostID   string `json:"host_id"`
	HostName string `json:"host_name"`
	Status   string `json:"status"`
}

func (q *checkNowQueue) request(t store.SecurityCheckTarget, requestHost string) CheckNowResult {
	res := CheckNowResult{HostID: t.HostID, HostName: t.HostName}
	// An old agent drops the request silently, online or not, so say so
	// rather than report it queued.
	if !store.SecurityCheckNowSupported(t.AgentVersion) {
		res.Status = checkNowUnsupported
		return res
	}
	if !q.connected(t.ApiID) {
		res.Status = checkNowOffline
		return res
	}
	task, err := queue.NewSecurityCheckNowTask(t.ApiID, requestHost)
	if err == nil {
		_, err = q.enqueue(task, t.ApiID)
	}
	switch {
	case err == nil:
		res.Status = checkNowQueued
	case errors.Is(err, asynq.ErrTaskIDConflict), errors.Is(err, asynq.ErrDuplicateTask):
		res.Status = checkNowAlreadyQueued
	default:
		slog.Error("security: check-now enqueue failed", "host_id", t.HostID, "error", err)
		res.Status = checkNowFailed
	}
	return res
}

// enqueue replaces a dead request: an archived task keeps its fixed ID and
// would otherwise block the host's check-now until the archive expires.
func (q *checkNowQueue) enqueue(task *asynq.Task, apiID string) (*asynq.TaskInfo, error) {
	info, err := q.client.Enqueue(task)
	if !errors.Is(err, asynq.ErrTaskIDConflict) || q.inspector == nil {
		return info, err
	}
	existing, ierr := q.inspector.GetTaskInfo(queue.QueueAgentCommands, queue.SecurityCheckNowTaskID(apiID))
	if ierr != nil || existing.State != asynq.TaskStateArchived {
		return info, err
	}
	if derr := q.inspector.DeleteTask(queue.QueueAgentCommands, existing.ID); derr != nil {
		return info, err
	}
	return q.client.Enqueue(task)
}

// CheckNow handles POST /hosts/{hostId}/security/check-now: the agent runs
// its security checks at once instead of at the next interval.
func (h *SecurityHandler) CheckNow(w http.ResponseWriter, r *http.Request) {
	if h.checkNow == nil {
		Error(w, http.StatusServiceUnavailable, "Check now is unavailable without Redis")
		return
	}
	host, ok := loadHost(w, r, h.hosts, chi.URLParam(r, "hostId"))
	if !ok {
		return
	}
	targets, err := h.security.CheckTargets(r.Context(), []string{host.ID}, false)
	if err != nil {
		slog.Error("security: check-now targets failed", "host_id", host.ID, "error", err)
		Error(w, http.StatusInternalServerError, "Failed to load the host")
		return
	}
	if len(targets) == 0 {
		Error(w, http.StatusConflict, "Security monitoring is off for this host")
		return
	}
	res := h.checkNow.request(targets[0], hostFromRequest(r))
	h.recordAudit(r, auditEventSecurityCheckNow, res.Status == checkNowQueued || res.Status == checkNowAlreadyQueued,
		map[string]any{"host_id": host.ID, "host_name": host.FriendlyName, "status": res.Status})
	JSON(w, http.StatusOK, res)
}

type checkNowBulkRequest struct {
	HostIDs []string `json:"host_ids"`
	All     bool     `json:"all"`
}

// CheckNowBulk handles POST /security/check-now with {"host_ids": [...]} or
// {"all": true}. Hosts that are unknown or have monitoring off are listed in
// skipped; the rest each get a result.
func (h *SecurityHandler) CheckNowBulk(w http.ResponseWriter, r *http.Request) {
	if h.checkNow == nil {
		Error(w, http.StatusServiceUnavailable, "Check now is unavailable without Redis")
		return
	}
	var req checkNowBulkRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 128<<10)).Decode(&req); err != nil && !errors.Is(err, io.EOF) {
		Error(w, http.StatusBadRequest, "Invalid request body")
		return
	}
	ids := dedupeIDs(req.HostIDs)
	switch {
	case req.All && len(ids) > 0:
		Error(w, http.StatusBadRequest, "Send host_ids or all, not both")
		return
	case !req.All && len(ids) == 0:
		Error(w, http.StatusBadRequest, "host_ids or all is required")
		return
	case len(ids) > maxCheckNowHosts:
		Error(w, http.StatusBadRequest, "Too many hosts in one request")
		return
	}
	targets, err := h.security.CheckTargets(r.Context(), ids, req.All)
	if err != nil {
		slog.Error("security: check-now targets failed", "error", err)
		Error(w, http.StatusInternalServerError, "Failed to load hosts")
		return
	}
	reqHost := hostFromRequest(r)
	results := make([]CheckNowResult, 0, len(targets))
	found := make(map[string]bool, len(targets))
	counts := map[string]int{}
	for _, t := range targets {
		res := h.checkNow.request(t, reqHost)
		results = append(results, res)
		found[t.HostID] = true
		counts[res.Status]++
	}
	skipped := []string{}
	for _, id := range ids {
		if !found[id] {
			skipped = append(skipped, id)
		}
	}
	h.recordAudit(r, auditEventSecurityCheckNow, counts[checkNowFailed] == 0, map[string]any{
		"all": req.All, "hosts": len(targets), "queued": counts[checkNowQueued],
		"already_queued": counts[checkNowAlreadyQueued], "offline": counts[checkNowOffline],
		"failed": counts[checkNowFailed], "unsupported": counts[checkNowUnsupported], "skipped": len(skipped),
	})
	JSON(w, http.StatusOK, map[string]any{
		"results": results, "skipped": skipped,
		"queued": counts[checkNowQueued], "already_queued": counts[checkNowAlreadyQueued],
		"offline": counts[checkNowOffline], "failed": counts[checkNowFailed],
		"unsupported": counts[checkNowUnsupported],
	})
}

// dedupeIDs drops empty and repeated IDs, keeping the first order.
func dedupeIDs(in []string) []string {
	seen := make(map[string]bool, len(in))
	out := make([]string, 0, len(in))
	for _, id := range in {
		if id == "" || seen[id] {
			continue
		}
		seen[id] = true
		out = append(out, id)
	}
	return out
}

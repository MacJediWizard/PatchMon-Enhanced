package handler

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/PatchMon/PatchMon/server-source-code/internal/ai/insights"
	hostctx "github.com/PatchMon/PatchMon/server-source-code/internal/context"
	"github.com/PatchMon/PatchMon/server-source-code/internal/middleware"
	"github.com/PatchMon/PatchMon/server-source-code/internal/security/askcat"
	"github.com/PatchMon/PatchMon/server-source-code/internal/store"
)

const (
	askBodyMax         = 4 << 10
	askQuestionMax     = 300
	askRunLimitPerMin  = 30
	askRunLimitWindow  = time.Minute
	askNotMappedCopy   = "PatchMon could not map this question to a saved query. Pick one below."
	askBudgetCopy      = "Today's AI budget is used up. Pick a query below; it still works."
	askUnavailableCopy = "The AI could not be reached. Pick a query below; it still works."
)

// WithRedis adds the per-user and per-token limit on running Ask queries.
// Without it the limit is off.
func (h *SecurityHandler) WithRedis(rdb *hostctx.RedisResolver) *SecurityHandler {
	h.rdb = rdb
	return h
}

// askScope is the hosts a caller may query: nil for all. PatchMon has no
// per-user host list today; access is can_view_hosts on the route plus the
// tenant database. A host ACL plugs in here; the store enforces it.
func askScope(_ *http.Request) map[string]struct{} { return nil }

// decodeAsk reads a small JSON body with no unknown fields.
func decodeAsk(w http.ResponseWriter, r *http.Request, v any) bool {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, askBodyMax))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil || dec.More() {
		Error(w, http.StatusBadRequest, "Invalid request body")
		return false
	}
	return true
}

// AskCatalogue handles GET /api/v1/security/ask/catalogue. The picker works
// from this alone; ai_available says whether the question box is offered.
func (h *SecurityHandler) AskCatalogue(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	available := false
	if aiTextAllowed(ctx) && h.settings != nil {
		s, err := h.settings.GetFirst(ctx)
		if err != nil {
			slog.Error("security ask: settings failed", "error", err)
		}
		available = err == nil && insights.Enabled(s, insights.FeatureSecurityAsk)
	}
	JSON(w, http.StatusOK, map[string]any{
		"version": askcat.Version, "ai_available": available, "queries": json.RawMessage(askcat.DescribeUI()),
	})
}

// askRunAllowed counts a run against the caller's per-minute limit: per user
// for sessions, per token for API tokens. A Redis error lets the run through.
func (h *SecurityHandler) askRunAllowed(ctx context.Context) bool {
	if h.rdb == nil {
		return true
	}
	rdb := h.rdb.RDB(ctx)
	who := ""
	if id, ok := middleware.ApiTokenID(ctx); ok {
		who = "token:" + id
	} else if id, _ := ctx.Value(middleware.UserIDKey).(string); id != "" {
		who = "user:" + id
	}
	if rdb == nil || who == "" {
		return true
	}
	key := hostctx.TenantKey(ctx, "ratelimit:ask:"+who)
	n, err := rdb.Incr(ctx, key).Result()
	if err != nil {
		return true
	}
	if n == 1 {
		_ = rdb.Expire(ctx, key, askRunLimitWindow).Err()
	}
	return n <= askRunLimitPerMin
}

// AskRun handles POST /api/v1/security/ask/run: one catalogue query, run
// read-only with the caller's scope. No AI is involved.
func (h *SecurityHandler) AskRun(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	var body struct {
		QueryID string         `json:"query_id"`
		Params  map[string]any `json:"params"`
	}
	if !decodeAsk(w, r, &body) {
		return
	}
	if _, ok := askcat.Lookup(body.QueryID); !ok {
		Error(w, http.StatusBadRequest, "unknown query")
		return
	}
	params, err := askcat.Validate(body.QueryID, body.Params)
	if writeAskParamError(w, err) {
		return
	}
	if !h.askRunAllowed(ctx) {
		Error(w, http.StatusTooManyRequests, "Too many queries. Please wait a minute.")
		return
	}
	res, err := h.security.RunAskQuery(ctx, body.QueryID, params, askScope(r), time.Now().UTC())
	switch {
	case err == nil:
		JSON(w, http.StatusOK, res)
	case errors.Is(err, store.ErrAskHostNotFound):
		Error(w, http.StatusNotFound, "host not found")
	case errors.Is(err, store.ErrAskTimeout):
		Error(w, http.StatusGatewayTimeout, "This query took too long. Narrow it to one host or a shorter time range.")
	case writeAskParamError(w, err):
	default:
		slog.Error("security ask: run failed", "query_id", body.QueryID, "error", err)
		Error(w, http.StatusInternalServerError, "This query could not be run.")
	}
}

// writeAskParamError writes a 400 for a validation error and reports whether
// it did. The reason is fixed catalogue text, never the caller's value.
func writeAskParamError(w http.ResponseWriter, err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, askcat.ErrUnknownQuery) {
		Error(w, http.StatusBadRequest, "unknown query")
		return true
	}
	var ae *askcat.Error
	if errors.As(err, &ae) {
		JSON(w, http.StatusBadRequest, map[string]string{"error": "invalid parameter", "param": ae.Param, "reason": ae.Reason})
		return true
	}
	return false
}

// AskInterpret handles POST /api/v1/security/ask/interpret: the AI picks one
// catalogue query for a question. The response is the pick in plain words;
// nothing is run, and it never carries rows.
func (h *AIHandler) AskInterpret(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	if !aiTextAllowed(ctx) {
		Error(w, http.StatusForbidden, "Questions are not available to API tokens.")
		return
	}
	var body struct {
		Question string `json:"question"`
		HostID   string `json:"host_id"`
	}
	if !decodeAsk(w, r, &body) {
		return
	}
	nq := askcat.NormalizeQuestion(body.Question)
	if nq == "" || utf8.RuneCountInString(nq) > askQuestionMax {
		Error(w, http.StatusBadRequest, "Ask a question of up to 300 characters.")
		return
	}
	scope := askScope(r)
	if body.HostID != "" {
		_, inScope := scope[body.HostID]
		names, err := h.security.AskNames(ctx, []string{body.HostID}, nil)
		if err != nil {
			slog.Error("security ask: host lookup failed", "error", err)
			Error(w, http.StatusInternalServerError, "Failed to load host")
			return
		}
		if _, ok := names["host:"+body.HostID]; !ok || (scope != nil && !inScope) {
			Error(w, http.StatusNotFound, "host not found")
			return
		}
	}
	userID, _ := ctx.Value(middleware.UserIDKey).(string)
	if !h.checkRateLimit(ctx, userID) {
		Error(w, http.StatusTooManyRequests, "Too many questions in a row. Wait a minute or pick a query below.")
		return
	}
	var got *insights.AskInterpretation
	if h.advisor != nil {
		got = h.advisor.InterpretQuestion(ctx, h.dbs.DB(ctx), hostctx.TenantHostKey(ctx), body.Question)
	}
	if got == nil || got.Run == nil {
		Error(w, http.StatusConflict, "Ask is turned off")
		return
	}
	run := *got.Run
	notMapped := func(reason, message string) {
		JSON(w, http.StatusOK, map[string]any{"mapped": false, "reason": reason, "message": message, "cached": got.Cached, "ai_run": runView(run)})
	}
	switch {
	case run.Status == insights.StatusBudget:
		notMapped("budget", askBudgetCopy)
		return
	case run.Status != insights.StatusOK && run.Status != insights.StatusDropped:
		notMapped("unavailable", askUnavailableCopy)
		return
	case run.Status == insights.StatusDropped || run.Output == nil || run.Output.Query == nil:
		notMapped("not_mapped", askNotMappedCopy)
		return
	}
	pick := run.Output.Query
	raw := make(map[string]any, len(pick.Params)+1)
	for k, v := range pick.Params {
		raw[k] = v
	}
	if body.HostID != "" {
		raw["host"] = body.HostID
		delete(raw, "group")
	}
	q, _ := askcat.Lookup(pick.QueryID)
	params, err := askcat.Validate(pick.QueryID, raw)
	if err != nil {
		notMapped("not_mapped", askNotMappedCopy)
		return
	}
	host, _ := params["host"].(string)
	group, _ := params["group"].(string)
	if host != "" && scope != nil {
		if _, ok := scope[host]; !ok {
			notMapped("not_mapped", askNotMappedCopy)
			return
		}
	}
	var hosts, groups []string
	if host != "" {
		hosts = []string{host}
	}
	if group != "" {
		groups = []string{group}
	}
	names, err := h.security.AskNames(ctx, hosts, groups)
	if err != nil {
		slog.Error("security ask: names failed", "error", err)
		Error(w, http.StatusInternalServerError, "Failed to load host names")
		return
	}
	hostNames := map[string]string{}
	for _, id := range hosts {
		if n, ok := names["host:"+id]; ok {
			hostNames[id] = n
		}
	}
	for _, id := range groups {
		if n, ok := names["group:"+id]; ok {
			hostNames[id] = n
		}
	}
	JSON(w, http.StatusOK, map[string]any{
		"mapped": true, "cached": got.Cached,
		"query": map[string]any{
			"query_id": pick.QueryID, "params": params,
			"words":           askcat.Words(q, params, func(kind, id string) string { return names[kind+":"+id] }),
			"host_names":      hostNames,
			"unused_mentions": unusedMentions(got.Mentions, params),
		},
		"ai_run": runView(run),
	})
}

// unusedMentions is the names of hosts, groups and addresses the question
// mentioned that the final params do not use.
func unusedMentions(mentions []insights.Mention, p askcat.Params) []string {
	out := []string{}
	host, _ := p["host"].(string)
	group, _ := p["group"].(string)
	address, _ := p["address"].(string)
	for _, m := range mentions {
		used := false
		switch m.Kind {
		case "host":
			used = m.ID == host
		case "group":
			used = m.ID == group
		case "ip":
			used = address == m.ID || strings.HasPrefix(address, m.ID+"/") || askAddressContains(address, m.ID)
		}
		if !used && !slices.Contains(out, m.Name) {
			out = append(out, m.Name)
		}
	}
	return out
}

// askAddressContains reports whether a network param covers an address.
func askAddressContains(network, ip string) bool {
	pfx, ok := askcat.Prefix(network)
	if !ok {
		return false
	}
	a, ok := askcat.Prefix(ip)
	return ok && pfx.Contains(a.Addr())
}

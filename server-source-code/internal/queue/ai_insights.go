package queue

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/PatchMon/PatchMon/server-source-code/internal/ai/insights"
	"github.com/PatchMon/PatchMon/server-source-code/internal/alerts"
	hostctx "github.com/PatchMon/PatchMon/server-source-code/internal/context"
	"github.com/PatchMon/PatchMon/server-source-code/internal/database"
	"github.com/PatchMon/PatchMon/server-source-code/internal/db"
	"github.com/PatchMon/PatchMon/server-source-code/internal/models"
	"github.com/PatchMon/PatchMon/server-source-code/internal/notifications"
	"github.com/PatchMon/PatchMon/server-source-code/internal/pgtime"
	"github.com/PatchMon/PatchMon/server-source-code/internal/security"
	"github.com/PatchMon/PatchMon/server-source-code/internal/store"
	"github.com/google/uuid"
	"github.com/hibiken/asynq"
	"github.com/jackc/pgx/v5"
	"github.com/redis/go-redis/v9"
)

// AI Insights jobs. They share one low-weight queue so a slow model never
// holds up the security monitor or alert delivery.
const (
	TypeAITriage    = "ai-triage"
	TypeAICorrelate = "ai-correlate"
	TypeAIReview    = "ai-review"
	QueueAI         = "ai-insights"
)

const (
	// triageMaxWait is how long a new alert may wait for the AI before the
	// monitor's sweep sends it without triage.
	triageMaxWait = 2 * time.Minute
	// aiTaskTimeout is longer than one model call (insights.DefaultCallTimeout).
	aiTaskTimeout = insights.DefaultCallTimeout + 30*time.Second
	// aiReviewTimeout covers the nightly review of every learned host.
	aiReviewTimeout = 2 * time.Hour
	// correlateBatch is how many unnamed incidents one task names.
	correlateBatch = 5
	// correlateUnique stops the per-minute monitor from piling up naming tasks.
	correlateUnique = 5 * time.Minute
	// correlateRetryAfter keeps an incident whose naming failed from being
	// sent again on every run.
	correlateRetryAfter = 15 * time.Minute
	// heldTTL drops a pending-triage hash nobody sweeps any more.
	heldTTL = 24 * time.Hour
	// reviewWindow is how recently a learned host must have reported to be
	// reviewed.
	reviewWindow = 24 * time.Hour
	// triageHeading starts the AI part of a triaged alert's message.
	triageHeading = "AI triage (may be wrong; check before acting):"
)

// AIInsights runs the AI Insights jobs: holding new security alerts for
// triage, naming incidents and the nightly host review. It reads data and
// writes AI output only; nothing here acts on a host.
type AIInsights struct {
	defaultDB *database.DB
	poolCache *hostctx.PoolCache
	rdb       redis.Cmdable
	client    *asynq.Client
	emit      *notifications.Emitter
	gen       insights.Generator
	log       *slog.Logger
	now       func() time.Time
}

// NewAIInsights returns the AI Insights jobs. With no Redis or queue client
// it holds nothing back and runs nothing.
func NewAIInsights(defaultDB *database.DB, poolCache *hostctx.PoolCache, rdb redis.Cmdable, client *asynq.Client, emit *notifications.Emitter, gen insights.Generator, log *slog.Logger) *AIInsights {
	return &AIInsights{defaultDB: defaultDB, poolCache: poolCache, rdb: rdb, client: client, emit: emit, gen: gen, log: log, now: time.Now}
}

func (a *AIInsights) ready() bool {
	return a != nil && a.rdb != nil && a.client != nil && a.gen != nil
}

func (a *AIInsights) engine(tenantHost string) *insights.Engine {
	return &insights.Engine{Gen: a.gen, Budget: insights.NewBudget(a.rdb, tenantHost)}
}

func loadSettings(ctx context.Context, d *database.DB) (*models.Settings, error) {
	return store.NewSettingsStore(d).GetFirst(ctx)
}

// featureOn reports whether an AI feature is on in this context.
func (a *AIInsights) featureOn(ctx context.Context, d *database.DB, feature string) (*models.Settings, bool) {
	if !a.ready() || d == nil {
		return nil, false
	}
	s, err := loadSettings(ctx, d)
	if err != nil {
		return nil, false
	}
	return s, insights.Enabled(s, feature)
}

// --- Triage -----------------------------------------------------------------

// heldEntry is a held alert as stored in Redis.
type heldEntry struct {
	AlertType string    `json:"alert_type"`
	HostID    string    `json:"host_id"`
	EventID   string    `json:"event_id,omitempty"`
	Event     heldEvent `json:"event"`
	HeldAt    time.Time `json:"held_at"`
}

// heldEvent is notifications.Event with stable JSON names.
type heldEvent struct {
	Type          string         `json:"type"`
	Severity      string         `json:"severity"`
	Title         string         `json:"title"`
	Message       string         `json:"message"`
	ReferenceType string         `json:"reference_type"`
	ReferenceID   string         `json:"reference_id"`
	Metadata      map[string]any `json:"metadata,omitempty"`
	ObservedAt    time.Time      `json:"observed_at,omitzero"`
}

func toHeldEntry(h alerts.HeldAlert) heldEntry {
	ev := h.Event
	return heldEntry{
		AlertType: h.AlertType, HostID: h.HostID, EventID: h.EventID, HeldAt: h.HeldAt,
		Event: heldEvent{
			Type: ev.Type, Severity: ev.Severity, Title: ev.Title, Message: ev.Message,
			ReferenceType: ev.ReferenceType, ReferenceID: ev.ReferenceID, Metadata: ev.Metadata, ObservedAt: ev.ObservedAt,
		},
	}
}

func (e heldEntry) alert() alerts.HeldAlert {
	return alerts.HeldAlert{
		AlertType: e.AlertType, HostID: e.HostID, EventID: e.EventID, HeldAt: e.HeldAt,
		Event: notifications.Event{
			Type: e.Event.Type, Severity: e.Event.Severity, Title: e.Event.Title, Message: e.Event.Message,
			ReferenceType: e.Event.ReferenceType, ReferenceID: e.Event.ReferenceID, Metadata: e.Event.Metadata,
			ObservedAt: e.Event.ObservedAt,
		},
	}
}

func heldKey(tenantHost string) string {
	if tenantHost == "" {
		tenantHost = "default"
	}
	return "ai:triage:pending:" + tenantHost
}

func heldField(alertType, ref string) string { return alertType + "|" + ref }

// triagePayload names one held alert.
type triagePayload struct {
	Host  string `json:"host,omitempty"`
	Field string `json:"field"`
}

// Hold implements alerts.Triager. It keeps the alert in Redis and queues the
// AI call. The alert is not held when triage is off or anything fails, so it
// goes out at once.
func (a *AIInsights) Hold(ctx context.Context, d *database.DB, tenantHost string, h alerts.HeldAlert) bool {
	if _, on := a.featureOn(ctx, d, insights.FeatureTriage); !on {
		return false
	}
	raw, err := json.Marshal(toHeldEntry(h))
	if err != nil {
		return false
	}
	key, field := heldKey(tenantHost), heldField(h.AlertType, h.Event.ReferenceID)
	added, err := a.rdb.HSetNX(ctx, key, field, raw).Result()
	if err != nil {
		return false
	}
	if !added {
		return true // already waiting; whoever holds it sends it
	}
	_ = a.rdb.Expire(ctx, key, heldTTL).Err()
	payload, _ := json.Marshal(triagePayload{Host: tenantHost, Field: field})
	if _, err := a.client.EnqueueContext(ctx, asynq.NewTask(TypeAITriage, payload),
		asynq.Queue(QueueAI), asynq.MaxRetry(0), asynq.Timeout(aiTaskTimeout)); err != nil {
		a.log.Warn("ai triage: could not queue; sending without it", "tenant_host", tenantHost, "error", err)
		_ = a.rdb.HDel(ctx, key, field).Err()
		return false
	}
	return true
}

// Cancel implements alerts.Triager.
func (a *AIInsights) Cancel(ctx context.Context, tenantHost, alertType string, refs []string) {
	if a == nil || a.rdb == nil || len(refs) == 0 {
		return
	}
	fields := make([]string, len(refs))
	for i, r := range refs {
		fields[i] = heldField(alertType, r)
	}
	_ = a.rdb.HDel(ctx, heldKey(tenantHost), fields...).Err()
}

// Sweep implements alerts.Triager: alerts that waited longer than
// triageMaxWait go out without triage. Removing the entry decides who sends
// it, so an alert is never sent twice.
func (a *AIInsights) Sweep(ctx context.Context, d *database.DB, tenantHost string, emit *notifications.Emitter, log *slog.Logger) {
	if a == nil || a.rdb == nil {
		return
	}
	key := heldKey(tenantHost)
	all, err := a.rdb.HGetAll(ctx, key).Result()
	if err != nil {
		log.Warn("ai triage: could not read held alerts", "tenant_host", tenantHost, "error", err)
		return
	}
	now := a.now()
	for _, field := range slices.Sorted(maps.Keys(all)) {
		var e heldEntry
		if err := json.Unmarshal([]byte(all[field]), &e); err != nil || e.AlertType == "" {
			// Unreadable: drop it and let the monitor raise the condition again.
			if n, _ := a.rdb.HDel(ctx, key, field).Result(); n == 1 {
				if alertType, ref, ok := strings.Cut(field, "|"); ok && emit != nil {
					emit.ForgetConditions(ctx, tenantHost, alertType, []string{ref})
				}
			}
			continue
		}
		if now.Sub(e.HeldAt) < triageMaxWait {
			continue
		}
		if n, _ := a.rdb.HDel(ctx, key, field).Result(); n != 1 {
			continue
		}
		if !alerts.SendHeldAlert(ctx, d, tenantHost, emit, e.alert()) {
			log.Warn("ai triage: held alert not sent", "tenant_host", tenantHost, "alert_type", e.AlertType)
		}
	}
}

// AITriageHandler runs the AI on one held alert and sends it.
type AITriageHandler struct{ ai *AIInsights }

// ProcessTask implements asynq.Handler. Every failure leaves the alert held,
// so the monitor's sweep sends it without triage.
func (h *AITriageHandler) ProcessTask(ctx context.Context, t *asynq.Task) error {
	a := h.ai
	if !a.ready() {
		return nil
	}
	var p triagePayload
	if err := json.Unmarshal(t.Payload(), &p); err != nil || p.Field == "" {
		return nil
	}
	ctx, d, err := resolveDBForHost(ctx, p.Host, a.defaultDB, a.poolCache)
	if err != nil || d == nil {
		a.log.Warn("ai triage: no database", "tenant_host", p.Host, "error", err)
		return nil
	}
	key := heldKey(p.Host)
	raw, err := a.rdb.HGet(ctx, key, p.Field).Result()
	if err != nil {
		return nil // sent, cancelled, or Redis is down and the sweep will retry
	}
	var e heldEntry
	if err := json.Unmarshal([]byte(raw), &e); err != nil {
		return nil
	}
	s, err := loadSettings(ctx, d)
	if err != nil {
		return nil
	}

	ev, err := triageEvent(ctx, d.Queries, e)
	if err != nil {
		a.log.Warn("ai triage: could not load the event", "tenant_host", p.Host, "error", err)
		return nil
	}
	hc, err := loadHostContext(ctx, d.Queries, e.HostID, e.EventID)
	if err != nil {
		a.log.Warn("ai triage: could not load the host", "tenant_host", p.Host, "error", err)
		return nil
	}
	names, err := hostNames(ctx, d.Queries)
	if err != nil {
		return nil
	}
	run := a.engine(p.Host).Triage(ctx, s, ev, e.Event.Title, hc, insights.NewAliaser(names))

	// The rest must finish even if the task's time runs out.
	ctx = context.WithoutCancel(ctx)
	saveRun(ctx, d.Queries, run, a.log)
	if n, err := a.rdb.HDel(ctx, key, p.Field).Result(); err != nil || n != 1 {
		return nil // the sweep or a cancel got there first
	}
	held := e.alert()
	if run.Status == insights.StatusOK {
		held.Event = withTriage(held.Event, run)
	}
	if !alerts.SendHeldAlert(ctx, d, p.Host, a.emit, held) {
		a.log.Warn("ai triage: alert not sent", "tenant_host", p.Host, "alert_type", e.AlertType)
	}
	return nil
}

// withTriage adds the AI's items to an alert: as plain lines in the message,
// which every channel escapes itself, and under metadata "ai_triage".
func withTriage(ev notifications.Event, run insights.Run) notifications.Event {
	if run.Output == nil || len(run.Output.Items) == 0 {
		return ev
	}
	var b strings.Builder
	b.WriteString(ev.Message)
	b.WriteString("\n\n" + triageHeading)
	items := make([]string, 0, len(run.Output.Items))
	for _, it := range run.Output.Items {
		b.WriteString("\n- " + it.Text)
		items = append(items, it.Text)
	}
	ev.Message = b.String()
	meta := make(map[string]any, len(ev.Metadata)+1)
	maps.Copy(meta, ev.Metadata)
	meta["ai_triage"] = map[string]any{"run_id": run.ID, "items": items}
	ev.Metadata = meta
	return ev
}

// triageEvent is the watchdog event behind a held alert, or for a state
// check (stale report, high risk) the alert itself.
func triageEvent(ctx context.Context, q *db.Queries, e heldEntry) (insights.Event, error) {
	if e.EventID != "" {
		row, err := q.GetHostSecurityEvent(ctx, db.GetHostSecurityEventParams{ID: e.EventID, HostID: e.HostID})
		if err == nil {
			return toInsightsEvent(row), nil
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			return insights.Event{}, err
		}
	}
	return insights.Event{
		ID: "alert", HostID: e.HostID, Type: e.AlertType, Severity: e.Event.Severity,
		Evidence: map[string]any{"message": e.Event.Message}, FirstSeen: e.HeldAt, LastSeen: e.HeldAt, Count: 1,
	}, nil
}

// --- Shared data loading ------------------------------------------------------

func toInsightsEvent(r db.HostSecurityEvent) insights.Event {
	var ev map[string]any
	if len(r.Evidence) > 0 {
		_ = json.Unmarshal(r.Evidence, &ev)
	}
	return insights.Event{
		ID: r.ID, HostID: r.HostID, Type: r.Type, Severity: r.Severity, Evidence: ev,
		FirstSeen: r.FirstSeen.Time, LastSeen: r.LastSeen.Time, Count: int(r.Count), Resolved: r.ResolvedAt.Valid,
	}
}

func hostNames(ctx context.Context, q *db.Queries) ([]insights.HostName, error) {
	rows, err := q.ListHostNamesForAliasing(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]insights.HostName, len(rows))
	for i, r := range rows {
		out[i] = insights.HostName{ID: r.ID, FriendlyName: r.FriendlyName}
		if r.Hostname != nil {
			out[i].Hostname = *r.Hostname
		}
	}
	return out, nil
}

// loadHostContext reads a host's watchdog state and latest report.
func loadHostContext(ctx context.Context, q *db.Queries, hostID, skipEventID string) (insights.HostContext, error) {
	phase := security.PhaseLearning
	var risk *int32
	var factors, metrics []byte
	st, err := q.GetHostSecurityState(ctx, hostID)
	switch {
	case err == nil:
		phase, risk, factors = st.Phase, st.RiskScore, st.LastFactors
	case !errors.Is(err, pgx.ErrNoRows):
		return insights.HostContext{}, err
	}
	rep, err := q.GetLatestHostSecurityReport(ctx, hostID)
	switch {
	case err == nil:
		metrics = rep.Metrics
	case !errors.Is(err, pgx.ErrNoRows):
		return insights.HostContext{}, err
	}
	return buildHostContext(ctx, q, hostID, skipEventID, phase, risk, factors, metrics)
}

// buildHostContext puts a host's score, metrics against its learned normal,
// and recent events together.
func buildHostContext(ctx context.Context, q *db.Queries, hostID, skipEventID, phase string, risk *int32, factorsJSON, metricsJSON []byte) (insights.HostContext, error) {
	hc := insights.HostContext{ID: hostID, Phase: phase}
	if risk != nil {
		r := int(*risk)
		hc.RiskScore = &r
	}
	var factors []security.Factor
	if len(factorsJSON) > 0 {
		_ = json.Unmarshal(factorsJSON, &factors)
	}
	for _, f := range factors {
		hc.Factors = append(hc.Factors, insights.Factor{Code: f.Code, Label: f.Label, Points: f.Points, Evidence: f.Evidence})
	}

	var values map[string]float64
	if len(metricsJSON) > 0 {
		_ = json.Unmarshal(metricsJSON, &values)
	}
	if len(values) > 0 {
		rows, err := q.ListHostSecurityBaselines(ctx, hostID)
		if err != nil {
			return hc, err
		}
		// The threshold shown is the one scoring uses, so the admin's tuning
		// applies here too.
		tuning, err := store.LoadSecurityScoring(ctx, q)
		if err != nil {
			return hc, err
		}
		base := make(map[string]security.Stats, len(rows))
		for _, b := range rows {
			base[b.Metric] = security.Stats{N: int(b.N), Mean: b.Mean, M2: b.M2, EWMAMean: b.EwmaMean, EWMAVar: b.EwmaVar}
		}
		for _, name := range slices.Sorted(maps.Keys(values)) {
			st := base[name]
			hc.Metrics = append(hc.Metrics, insights.Metric{
				Name: name, Value: values[name], Mean: st.Mu(), Sigma: st.Sigma(), Threshold: tuning.Threshold(st),
				Samples: st.N, Learned: security.PhaseFor(st.N) != security.PhaseLearning,
			})
		}
	}

	events, err := q.ListHostSecurityEvents(ctx, db.ListHostSecurityEventsParams{HostID: hostID, Limit: 11, IncludeResolved: true})
	if err != nil {
		return hc, err
	}
	for _, ev := range events {
		if ev.ID == skipEventID || len(hc.Recent) >= 10 {
			continue
		}
		hc.Recent = append(hc.Recent, toInsightsEvent(ev))
	}

	comp, err := store.ComplianceForAI(ctx, q, []string{hostID})
	if err != nil {
		return hc, err
	}
	if c, ok := comp[hostID]; ok {
		hc.Compliance = &c
	}
	return hc, nil
}

func optString(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

// saveRun records one AI call in ai_runs. A failure is logged only: the run
// is history, and losing it must not stop the alert.
func saveRun(ctx context.Context, q *db.Queries, r insights.Run, log *slog.Logger) {
	saveRunDigest(ctx, q, r, "", log)
}

// saveRunDigest records a run with the digest of the input it was given.
func saveRunDigest(ctx context.Context, q *db.Queries, r insights.Run, digest string, log *slog.Logger) {
	ms := r.Duration.Milliseconds()
	if ms > 1<<31-1 {
		ms = 1<<31 - 1
	}
	if err := q.InsertAIRun(ctx, db.InsertAIRunParams{
		ID: r.ID, Feature: r.Feature, Status: r.Status, Provider: r.Provider, Model: r.Model,
		PromptTokens: clampInt32(r.PromptTokens), CompletionTokens: clampInt32(r.CompletionTokens),
		SubjectType: optString(r.SubjectType), SubjectID: optString(r.SubjectID), Output: r.OutputJSON(),
		Error: optString(r.Error), DurationMs: int32(ms), CreatedAt: pgtime.From(r.CreatedAt), InputDigest: digest,
	}); err != nil {
		log.Warn("ai: could not record run", "feature", r.Feature, "error", err)
	}
}

func clampInt32(n int) int32 {
	switch {
	case n < 0:
		return 0
	case n > 1<<31-1:
		return 1<<31 - 1
	}
	return int32(n)
}

// --- Incident naming --------------------------------------------------------

// QueueCorrelate asks for unnamed incidents in this context to be named. It
// only queues work, so the monitor run is never slowed by the model.
func (a *AIInsights) QueueCorrelate(ctx context.Context, d *database.DB, tenantHost string) {
	if _, on := a.featureOn(ctx, d, insights.FeatureCorrelation); !on {
		return
	}
	rows, err := d.Queries.ListUnnamedSecurityIncidents(ctx, 1)
	if err != nil || len(rows) == 0 {
		return
	}
	payload, _ := json.Marshal(AutomationPayload{Host: tenantHost})
	_, err = a.client.EnqueueContext(ctx, asynq.NewTask(TypeAICorrelate, payload),
		asynq.Queue(QueueAI), asynq.MaxRetry(0), asynq.Timeout(correlateBatch*aiTaskTimeout),
		asynq.Unique(correlateUnique), asynq.Retention(time.Hour))
	if err != nil && !errors.Is(err, asynq.ErrDuplicateTask) {
		a.log.Warn("ai correlation: could not queue", "tenant_host", tenantHost, "error", err)
	}
}

func correlateRetryKey(tenantHost, incidentID string) string {
	if tenantHost == "" {
		tenantHost = "default"
	}
	return "ai:correlate:retry:" + tenantHost + ":" + incidentID
}

// AICorrelateHandler names unnamed incidents.
type AICorrelateHandler struct{ ai *AIInsights }

// ProcessTask implements asynq.Handler.
func (h *AICorrelateHandler) ProcessTask(ctx context.Context, t *asynq.Task) error {
	a := h.ai
	if !a.ready() {
		return nil
	}
	var p AutomationPayload
	_ = json.Unmarshal(t.Payload(), &p)
	ctx, d, err := resolveDBForHost(ctx, p.Host, a.defaultDB, a.poolCache)
	if err != nil || d == nil {
		return nil
	}
	s, on := a.featureOn(ctx, d, insights.FeatureCorrelation)
	if !on {
		return nil
	}
	named, err := a.nameIncidents(ctx, d.Queries, s, p.Host)
	if err != nil {
		a.log.Warn("ai correlation failed", "tenant_host", p.Host, "error", err)
	} else if named > 0 {
		a.log.Info("ai named incidents", "tenant_host", p.Host, "named", named)
	}
	return nil
}

func (a *AIInsights) nameIncidents(ctx context.Context, q *db.Queries, s *models.Settings, tenantHost string) (int, error) {
	rows, err := q.ListUnnamedSecurityIncidents(ctx, correlateBatch*2)
	if err != nil {
		return 0, err
	}
	names, err := hostNames(ctx, q)
	if err != nil {
		return 0, err
	}
	eng := a.engine(tenantHost)
	named, tried := 0, 0
	for _, inc := range rows {
		if tried >= correlateBatch {
			break
		}
		retryKey := correlateRetryKey(tenantHost, inc.ID)
		if n, err := a.rdb.Exists(ctx, retryKey).Result(); err != nil || n > 0 {
			continue
		}
		tried++
		events, err := q.GetHostSecurityEventsByIDs(ctx, inc.EventIds)
		if err != nil {
			return named, err
		}
		in := insights.Incident{
			ID: inc.ID, Kind: inc.Kind, Indicator: inc.Indicator, HostIDs: inc.HostIds,
			FirstSeen: inc.FirstSeen.Time, LastSeen: inc.LastSeen.Time, Status: "open",
		}
		for _, ev := range events {
			in.Events = append(in.Events, toInsightsEvent(ev))
		}
		if in.Compliance, err = store.ComplianceList(ctx, q, inc.HostIds); err != nil {
			return named, err
		}
		run := eng.NameIncident(ctx, s, in, insights.NewAliaser(names))
		saveRun(ctx, q, run, a.log)

		switch run.Status {
		case insights.StatusOK:
			title := run.Output.Title
			var summary *string
			if len(run.Output.Items) > 0 {
				summary = &run.Output.Items[0].Text
			}
			if _, err := q.SetSecurityIncidentAI(ctx, db.SetSecurityIncidentAIParams{
				AiTitle: &title, AiSummary: summary, AiRunID: &run.ID, ID: inc.ID,
			}); err != nil {
				return named, err
			}
			named++
		case insights.StatusDropped:
			// The model answered but nothing usable was left; do not ask again.
			if _, err := q.SetSecurityIncidentAI(ctx, db.SetSecurityIncidentAIParams{AiRunID: &run.ID, ID: inc.ID}); err != nil {
				return named, err
			}
		case insights.StatusBudget, insights.StatusDisabled:
			return named, nil // nothing more can run today
		default:
			_ = a.rdb.Set(ctx, retryKey, "1", correlateRetryAfter).Err()
		}
	}
	return named, nil
}

// --- Nightly review ---------------------------------------------------------

// AIReviewHandler looks over every learned host's latest report once a night.
type AIReviewHandler struct{ ai *AIInsights }

// ProcessTask implements asynq.Handler.
func (h *AIReviewHandler) ProcessTask(ctx context.Context, _ *asynq.Task) error {
	a := h.ai
	if !a.ready() {
		return nil
	}
	forEachDB(ctx, a.defaultDB, a.poolCache, func(ctx context.Context, d *database.DB, tenantHost string) {
		s, on := a.featureOn(ctx, d, insights.FeatureReview)
		if !on {
			return
		}
		n, err := a.reviewHosts(ctx, d.Queries, s, tenantHost)
		if err != nil {
			a.log.Warn("ai review failed", "tenant_host", tenantHost, "error", err)
			return
		}
		a.log.Info("ai review completed", "tenant_host", tenantHost, "observations", n)
	})
	return nil
}

func (a *AIInsights) reviewHosts(ctx context.Context, q *db.Queries, s *models.Settings, tenantHost string) (int, error) {
	rows, err := q.ListLearnedSecurityHostsForReview(ctx, pgtime.From(a.now().Add(-reviewWindow)))
	if err != nil {
		return 0, err
	}
	names, err := hostNames(ctx, q)
	if err != nil {
		return 0, err
	}
	eng := a.engine(tenantHost)
	saved := 0
	for _, r := range rows {
		if ctx.Err() != nil {
			return saved, ctx.Err()
		}
		hc, err := buildHostContext(ctx, q, r.HostID, "", security.PhaseLearned, r.RiskScore, r.Factors, r.Metrics)
		if err != nil {
			return saved, fmt.Errorf("host %s: %w", r.HostID, err)
		}
		run := eng.Review(ctx, s, hc, r.ReportID, insights.NewAliaser(names))
		saveRun(ctx, q, run, a.log)
		switch run.Status {
		case insights.StatusOK:
			for _, it := range run.Output.Items {
				if err := q.InsertSecurityAIReview(ctx, db.InsertSecurityAIReviewParams{
					ID: uuid.NewString(), HostID: r.HostID, RunID: run.ID, Observation: it.Text,
					CitedIds: it.CitedIDs, CreatedAt: pgtime.From(run.CreatedAt),
				}); err != nil {
					return saved, err
				}
				saved++
			}
		case insights.StatusBudget, insights.StatusDisabled:
			return saved, nil
		}
	}
	return saved, nil
}

// --- Brief ------------------------------------------------------------------

// Brief writes the AI security brief for b and saves the run. It returns nil
// when the brief is off; otherwise the run, which may have failed.
func (a *AIInsights) Brief(ctx context.Context, d *database.DB, tenantHost string, b *store.SecurityBrief, subjectType, subjectID string) *insights.Run {
	s, on := a.featureOn(ctx, d, insights.FeatureBrief)
	if !on || b == nil {
		return nil
	}
	in := b.Input
	in.SubjectType, in.SubjectID = subjectType, subjectID
	run := a.engine(tenantHost).Brief(ctx, s, in, insights.NewAliaser(b.Names))
	saveRun(context.WithoutCancel(ctx), d.Queries, run, a.log)
	return &run
}

// --- Accept hints and patch notes --------------------------------------------

// cachedRun returns the latest ok run for a subject when it was given the
// same input, so asking again with nothing changed spends nothing.
func cachedRun(ctx context.Context, d *database.DB, feature, subjectType, subjectID, digest string) *insights.Run {
	v, err := store.NewAIInsightsStore(d).LatestRun(ctx, feature, subjectType, subjectID)
	if err != nil || v == nil || v.Status != insights.StatusOK || v.InputDigest == "" || v.InputDigest != digest {
		return nil
	}
	run := &insights.Run{
		ID: v.ID, Feature: v.Feature, Status: v.Status, Provider: v.Provider, Model: v.Model,
		PromptTokens: v.PromptTokens, CompletionTokens: v.CompletionTokens,
		Duration: time.Duration(v.DurationMs) * time.Millisecond, CreatedAt: v.CreatedAt,
	}
	if v.SubjectType != nil {
		run.SubjectType = *v.SubjectType
	}
	if v.SubjectID != nil {
		run.SubjectID = *v.SubjectID
	}
	if len(v.Output) > 0 {
		var out insights.Output
		if json.Unmarshal(v.Output, &out) != nil {
			return nil
		}
		run.Output = &out
	}
	return run
}

// eventFromView converts the event a context was built for.
func eventFromView(hostID string, v store.SecurityEventView) insights.Event {
	var ev map[string]any
	_ = json.Unmarshal(v.Evidence, &ev)
	return insights.Event{
		ID: v.ID, HostID: hostID, Type: v.Type, Severity: v.Severity, Evidence: ev,
		FirstSeen: v.FirstSeen, LastSeen: v.LastSeen, Count: int(v.Count), Resolved: v.ResolvedAt != nil,
	}
}

// AcceptHint asks the AI whether an event looks expected, given PatchMon's
// facts. It returns nil when accept hints are off, and cached is true when
// the facts have not changed since the last answer. The answer is advice
// shown next to the facts; nothing here accepts or changes the event.
func (a *AIInsights) AcceptHint(ctx context.Context, d *database.DB, tenantHost string, c *store.SecurityEventContext) (run *insights.Run, cached bool) {
	s, on := a.featureOn(ctx, d, insights.FeatureAcceptHint)
	if !on || c == nil || !c.HintEligible {
		return nil, false
	}
	if r := cachedRun(ctx, d, insights.FeatureAcceptHint, insights.SubjectEvent, c.EventID, c.Digest); r != nil {
		return r, true
	}
	names, err := hostNames(ctx, d.Queries)
	if err != nil {
		a.log.Warn("ai: accept hint host names failed", "error", err)
		return nil, false
	}
	in := insights.HintInput{Event: eventFromView(c.HostID, c.Event()), MaxVerdict: c.MaxVerdict}
	for _, f := range c.Facts {
		in.Facts = append(in.Facts, insights.Fact{ID: f.ID, Code: f.Code, Params: f.Params, HostID: f.HostID})
	}
	r := a.engine(tenantHost).AcceptHint(ctx, s, in, insights.NewAliaser(names))
	saveRunDigest(context.WithoutCancel(ctx), d.Queries, r, c.Digest, a.log)
	return &r, false
}

// PatchNote asks the AI why a host's top-ranked updates matter. The order
// always comes from the ranking, never from the AI. It returns nil when
// patch notes are off.
func (a *AIInsights) PatchNote(ctx context.Context, d *database.DB, tenantHost string, p *store.HostPatchPriority) (run *insights.Run, cached bool) {
	s, on := a.featureOn(ctx, d, insights.FeaturePatchPriority)
	if !on || p == nil || len(p.Items) == 0 {
		return nil, false
	}
	if r := cachedRun(ctx, d, insights.FeaturePatchPriority, insights.SubjectHost, p.HostID, p.Digest); r != nil {
		return r, true
	}
	names, err := hostNames(ctx, d.Queries)
	if err != nil {
		a.log.Warn("ai: patch note host names failed", "error", err)
		return nil, false
	}
	now := a.now()
	in := insights.PatchInput{HostID: p.HostID}
	for _, it := range p.Items {
		line := insights.PatchLine{
			Package: it.Package, Current: it.Current, Available: it.Available, Tier: string(it.Tier),
			Via: it.Via, Security: it.Security, Ports: it.Ports,
		}
		if it.PendingSince != nil {
			line.PendingDays = max(0, int(now.Sub(*it.PendingSince).Hours()/24))
		}
		in.Items = append(in.Items, line)
	}
	r := a.engine(tenantHost).PatchNote(ctx, s, in, insights.NewAliaser(names))
	saveRunDigest(context.WithoutCancel(ctx), d.Queries, r, p.Digest, a.log)
	return &r, false
}

// ConfigExplain asks the AI to explain the captured change behind a
// config_drift or unit_change event. It returns nil when change
// explanations are off or there is nothing to explain, and cached is true
// when the change has not moved since the last answer. The answer is shown
// under the diff; nothing here accepts, reverts or changes anything.
func (a *AIInsights) ConfigExplain(ctx context.Context, d *database.DB, tenantHost string, c *store.SecurityEventContext) (run *insights.Run, cached bool) {
	s, on := a.featureOn(ctx, d, insights.FeatureConfigExplain)
	if !on || c == nil || !c.ExplainEligible {
		return nil, false
	}
	diff := c.CurrentDiff()
	if diff == nil {
		return nil, false
	}
	if r := cachedRun(ctx, d, insights.FeatureConfigExplain, insights.SubjectEvent, c.EventID, c.ExplainDigest); r != nil {
		return r, true
	}
	names, err := hostNames(ctx, d.Queries)
	if err != nil {
		a.log.Warn("ai: config explain host names failed", "error", err)
		return nil, false
	}
	ev := eventFromView(c.HostID, c.Event())
	pkg, _ := ev.Evidence["pkg"].(string)
	in := insights.ConfigExplainInput{
		Event: ev, PathKind: security.PathKind(diff.Path, diff.Source == "unit"), Path: diff.Path, Pkg: pkg,
		Truncated: diff.Truncated, Redacted: diff.Redacted,
	}
	for _, l := range diff.Lines {
		in.Lines = append(in.Lines, insights.DiffLine{Op: l.Op, N: l.N, Text: l.Text})
	}
	for _, f := range diff.Flags {
		in.Flags = append(in.Flags, insights.ConfigFlagIn{Code: f.Code, Line: f.Line})
	}
	r := a.engine(tenantHost).ConfigExplain(ctx, s, in, insights.NewAliaser(names))
	saveRunDigest(context.WithoutCancel(ctx), d.Queries, r, c.ExplainDigest, a.log)
	return &r, false
}

// IncidentStory asks the AI to narrate an incident's timeline. The order,
// stages and patterns all come from the timeline; the story only describes
// them. It returns nil when incident stories are off.
func (a *AIInsights) IncidentStory(ctx context.Context, d *database.DB, tenantHost string, tl *store.SecurityIncidentTimeline) (run *insights.Run, cached bool) {
	s, on := a.featureOn(ctx, d, insights.FeatureIncidentStory)
	if !on || tl == nil {
		return nil, false
	}
	if r := cachedRun(ctx, d, insights.FeatureIncidentStory, insights.SubjectIncident, tl.Incident.ID, tl.Digest); r != nil {
		return r, true
	}
	names, err := hostNames(ctx, d.Queries)
	if err != nil {
		a.log.Warn("ai: incident story host names failed", "error", err)
		return nil, false
	}
	r := a.engine(tenantHost).IncidentStory(ctx, s, storyInput(tl), insights.NewAliaser(names))
	saveRunDigest(context.WithoutCancel(ctx), d.Queries, r, tl.Digest, a.log)
	return &r, false
}

// storyInput converts a timeline. Folded brute-force rows are not sent.
func storyInput(tl *store.SecurityIncidentTimeline) insights.StoryInput {
	in := insights.StoryInput{
		IncidentID: tl.Incident.ID, Kind: tl.Incident.Kind, Indicator: tl.Incident.Indicator,
		HostIDs: tl.Incident.HostIDs, Truncated: tl.Truncated,
	}
	for _, e := range tl.Entries {
		if e.Folded > 0 || e.EventID == "" {
			continue
		}
		var evidence map[string]any
		_ = json.Unmarshal(e.Evidence, &evidence)
		in.Events = append(in.Events, insights.StoryEvent{
			Event: insights.Event{
				ID: e.EventID, HostID: e.HostID, Type: e.Type, Severity: e.Severity, Evidence: evidence,
				FirstSeen: e.FirstSeen, LastSeen: e.LastSeen, Count: int(e.Count), Resolved: e.ResolvedAt != nil,
			},
			HostID: e.HostID, Stage: e.Stage, Member: e.Member,
			OffsetMin: max(0, int(e.At.Sub(tl.WindowStart).Minutes())), Ongoing: e.Ongoing,
		})
	}
	for _, p := range tl.Patterns {
		in.Patterns = append(in.Patterns, insights.StoryPattern{ID: p.ID, Code: p.Code, EventIDs: p.EventIDs})
	}
	return in
}

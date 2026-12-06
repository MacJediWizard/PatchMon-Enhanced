package queue

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/PatchMon/PatchMon/server-source-code/internal/ai"
	"github.com/PatchMon/PatchMon/server-source-code/internal/ai/insights"
	"github.com/PatchMon/PatchMon/server-source-code/internal/alerts"
	"github.com/PatchMon/PatchMon/server-source-code/internal/database"
	"github.com/PatchMon/PatchMon/server-source-code/internal/models"
	"github.com/PatchMon/PatchMon/server-source-code/internal/notifications"
	"github.com/PatchMon/PatchMon/server-source-code/internal/pgtest"
	"github.com/alicebob/miniredis/v2"
	"github.com/hibiken/asynq"
	"github.com/redis/go-redis/v9"
)

type aiFakeGen struct {
	mu    sync.Mutex
	reply string
	err   error
	calls int
}

func (f *aiFakeGen) Generate(_ context.Context, _ *models.Settings, _ ai.Request) (ai.Result, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	if f.err != nil {
		return ai.Result{Provider: "openai", Model: "m"}, f.err
	}
	return ai.Result{Text: f.reply, PromptTokens: 10, CompletionTokens: 5, Provider: "openai", Model: "m"}, nil
}

type aiEnv struct {
	t    *testing.T
	ctx  context.Context
	d    *database.DB
	mr   *miniredis.Miniredis
	rdb  *redis.Client
	insp *asynq.Inspector
	gen  *aiFakeGen
	a    *AIInsights
	now  time.Time
}

func newAIEnv(t *testing.T) *aiEnv {
	t.Helper()
	d := pgtest.OpenEmpty(t)
	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	t.Cleanup(func() { _ = rdb.Close() })
	client := asynq.NewClientFromRedisClient(rdb)
	gen := &aiFakeGen{}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	e := &aiEnv{
		t: t, ctx: context.Background(), d: d, mr: mr, rdb: rdb, gen: gen,
		insp: asynq.NewInspectorFromRedisClient(rdb),
		now:  time.Now().UTC().Truncate(time.Second),
	}
	e.a = NewAIInsights(d, nil, rdb, client, notifications.NewEmitter(client, rdb, nil), gen, log)
	e.a.now = func() time.Time { return e.now }
	// Migrations seed one settings row; turn AI Insights on there.
	e.sql(`INSERT INTO settings (id, updated_at) SELECT 's1', now() WHERE NOT EXISTS (SELECT 1 FROM settings)`)
	e.sql(`UPDATE settings SET ai_enabled = true, ai_provider = 'openai', ai_api_key = 'encrypted', ai_insights_enabled = true`)
	e.sql(`INSERT INTO hosts (id, friendly_name, hostname, os_type, os_version, updated_at, api_id, api_key, security_enabled)
		VALUES ('h1', 'web1', 'web1.example.com', 'linux', '1', now(), 'h1', 'h1', true)`)
	e.sql(`INSERT INTO host_security_state (host_id, last_report_at, sample_count, phase, risk_score, posture)
		VALUES ('h1', $1, 60, 'learned', 25, 'HEALTHY')`, e.now)
	e.sql(`INSERT INTO host_security_events (id, host_id, type, severity, condition_key, evidence)
		VALUES ('ev1', 'h1', 'brute_force', 'warning', 'brute_force:h1:203.0.113.9', '{"ip":"203.0.113.9","failures":12}')`)
	e.sql(`INSERT INTO notification_destinations (id, channel_type, display_name, config_encrypted, enabled)
		VALUES ('test-dest', 'webhook', 'Test', '{}', true)`)
	e.sql(`INSERT INTO notification_routes (id, destination_id, event_types, min_severity, enabled)
		VALUES ('test-route', 'test-dest', '["*"]', 'informational', true)`)
	return e
}

func (e *aiEnv) sql(query string, args ...any) {
	e.t.Helper()
	if _, err := e.d.Exec(e.ctx, query, args...); err != nil {
		e.t.Fatal(err)
	}
}

func (e *aiEnv) scalar(query string, args ...any) string {
	e.t.Helper()
	var s *string
	if err := e.d.RawQueryRow(e.ctx, query, args...).Scan(&s); err != nil {
		e.t.Fatal(err)
	}
	if s == nil {
		return "<nil>"
	}
	return *s
}

func (e *aiEnv) held() alerts.HeldAlert {
	return alerts.HeldAlert{
		AlertType: "security_brute_force", HostID: "h1", EventID: "ev1", HeldAt: e.now,
		Event: notifications.Event{
			Type: "security_brute_force", Severity: "warning", Title: "Brute force on web1",
			Message: "12 failed logins from 203.0.113.9 on web1.", ReferenceType: alerts.SecurityReferenceType,
			ReferenceID: "brute_force:h1:203.0.113.9", Metadata: map[string]any{"host_id": "h1", "event_id": "ev1"},
		},
	}
}

// pending returns the tasks waiting in a queue, and removes them.
func (e *aiEnv) pending(queue string) []*asynq.TaskInfo {
	e.t.Helper()
	tasks, err := e.insp.ListPendingTasks(queue)
	if errors.Is(err, asynq.ErrQueueNotFound) {
		return nil
	}
	if err != nil {
		e.t.Fatal(err)
	}
	if _, err := e.insp.DeleteAllPendingTasks(queue); err != nil {
		e.t.Fatal(err)
	}
	return tasks
}

// sent returns the notifications queued for the test destination.
func (e *aiEnv) sent() []notifications.NotificationDeliverPayload {
	e.t.Helper()
	var out []notifications.NotificationDeliverPayload
	for _, task := range e.pending(notifications.QueueNotifications) {
		var p notifications.NotificationDeliverPayload
		if err := json.Unmarshal(task.Payload, &p); err != nil {
			e.t.Fatal(err)
		}
		if p.DestinationID == "test-dest" {
			out = append(out, p)
		}
	}
	return out
}

func (e *aiEnv) heldCount() int {
	e.t.Helper()
	n, err := e.rdb.HLen(e.ctx, heldKey("")).Result()
	if err != nil {
		e.t.Fatal(err)
	}
	return int(n)
}

// holdAndTakeTask holds the test alert and returns the triage task it queued.
func (e *aiEnv) holdAndTakeTask() *asynq.Task {
	e.t.Helper()
	if !e.a.Hold(e.ctx, e.d, "", e.held()) {
		e.t.Fatal("triage is on; the alert should be held")
	}
	tasks := e.pending(QueueAI)
	if len(tasks) != 1 || tasks[0].Type != TypeAITriage {
		e.t.Fatalf("want one triage task, got %d", len(tasks))
	}
	return asynq.NewTask(tasks[0].Type, tasks[0].Payload)
}

func TestAITriage_HoldThenSendWithTriage(t *testing.T) {
	e := newAIEnv(t)
	e.gen.reply = `{"items":[{"text":"Password guessing against web1.example.com from 203.0.113.9.","cited_ids":["ev1"]}]}`
	task := e.holdAndTakeTask()
	if got := e.sent(); len(got) != 0 {
		t.Fatalf("a held alert must not be sent before triage: %d", len(got))
	}
	if err := (&AITriageHandler{ai: e.a}).ProcessTask(e.ctx, task); err != nil {
		t.Fatal(err)
	}
	got := e.sent()
	if len(got) != 1 {
		t.Fatalf("want the alert sent once, got %d", len(got))
	}
	msg := got[0].Message
	if !strings.HasPrefix(msg, "12 failed logins") || !strings.Contains(msg, triageHeading) ||
		!strings.Contains(msg, "- Password guessing against web1.example.com from 203.0.113.9.") {
		t.Errorf("message = %q", msg)
	}
	tri, ok := got[0].Metadata["ai_triage"].(map[string]any)
	if !ok || tri["run_id"] == "" {
		t.Errorf("metadata ai_triage = %v", got[0].Metadata["ai_triage"])
	}
	if s := e.scalar(`SELECT status FROM ai_runs WHERE feature = 'triage' AND subject_id = 'h1'`); s != "ok" {
		t.Errorf("run status = %s", s)
	}
	if e.heldCount() != 0 {
		t.Error("the held entry must be gone")
	}
	// Names are aliased before the call and restored after.
	if out := e.scalar(`SELECT output::text FROM ai_runs WHERE feature = 'triage'`); !strings.Contains(out, "203.0.113.9") {
		t.Errorf("stored output should have real names back: %s", out)
	}
}

func TestAITriage_FailedCallSendsPlainAlert(t *testing.T) {
	e := newAIEnv(t)
	e.gen.err = errors.New("provider down")
	task := e.holdAndTakeTask()
	if err := (&AITriageHandler{ai: e.a}).ProcessTask(e.ctx, task); err != nil {
		t.Fatal(err)
	}
	got := e.sent()
	if len(got) != 1 || strings.Contains(got[0].Message, triageHeading) {
		t.Fatalf("a failed call sends the alert as it was; got %+v", got)
	}
	if s := e.scalar(`SELECT status FROM ai_runs WHERE feature = 'triage'`); s != "failed" {
		t.Errorf("run status = %s", s)
	}
}

func TestAITriage_OffSendsAtOnce(t *testing.T) {
	e := newAIEnv(t)
	e.sql(`UPDATE settings SET ai_triage_enabled = false`)
	if e.a.Hold(e.ctx, e.d, "", e.held()) {
		t.Fatal("with triage off nothing is held")
	}
	if e.heldCount() != 0 || len(e.pending(QueueAI)) != 0 {
		t.Fatal("nothing should be stored or queued")
	}
	var nilAI *AIInsights
	if nilAI.Hold(e.ctx, e.d, "", e.held()) {
		t.Fatal("a nil AIInsights holds nothing")
	}
}

func TestAITriage_SweepSendsLateAlertOnce(t *testing.T) {
	e := newAIEnv(t)
	e.gen.reply = `{"items":[{"text":"x","cited_ids":["ev1"]}]}`
	task := e.holdAndTakeTask()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))

	e.a.Sweep(e.ctx, e.d, "", e.a.emit, log)
	if len(e.sent()) != 0 || e.heldCount() != 1 {
		t.Fatal("an alert inside the wait must stay held")
	}
	e.now = e.now.Add(triageMaxWait + time.Second)
	e.a.Sweep(e.ctx, e.d, "", e.a.emit, log)
	got := e.sent()
	if len(got) != 1 || strings.Contains(got[0].Message, triageHeading) {
		t.Fatalf("the sweep sends a late alert without triage; got %+v", got)
	}
	// The AI finishing afterwards must not send it again.
	if err := (&AITriageHandler{ai: e.a}).ProcessTask(e.ctx, task); err != nil {
		t.Fatal(err)
	}
	if got := e.sent(); len(got) != 0 {
		t.Fatalf("sent twice: %d", len(got))
	}
}

func TestAITriage_CancelDropsHeldAlert(t *testing.T) {
	e := newAIEnv(t)
	e.gen.reply = `{"items":[{"text":"x","cited_ids":["ev1"]}]}`
	task := e.holdAndTakeTask()
	e.a.Cancel(e.ctx, "", "security_brute_force", []string{"brute_force:h1:203.0.113.9"})
	if e.heldCount() != 0 {
		t.Fatal("cancel must drop the held alert")
	}
	if err := (&AITriageHandler{ai: e.a}).ProcessTask(e.ctx, task); err != nil {
		t.Fatal(err)
	}
	if len(e.sent()) != 0 || e.gen.calls != 0 {
		t.Fatal("a cancelled alert is neither triaged nor sent")
	}
}

func TestAITriage_UnreadableEntryIsDropped(t *testing.T) {
	e := newAIEnv(t)
	e.mr.HSet(heldKey(""), "security_brute_force|ref", "not json")
	e.a.Sweep(e.ctx, e.d, "", e.a.emit, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if e.heldCount() != 0 {
		t.Fatal("an unreadable entry must be removed")
	}
}

func TestWithTriage_CopiesMetadata(t *testing.T) {
	orig := map[string]any{"host_id": "h1"}
	ev := notifications.Event{Message: "m", Metadata: orig}
	out := withTriage(ev, insights.Run{ID: "r1", Status: insights.StatusOK, Output: &insights.Output{Items: []insights.Item{{Text: "a"}, {Text: "b"}}}})
	if out.Message != "m\n\n"+triageHeading+"\n- a\n- b" {
		t.Errorf("message = %q", out.Message)
	}
	if _, ok := orig["ai_triage"]; ok {
		t.Error("the original metadata must not change")
	}
	if out.Metadata["host_id"] != "h1" {
		t.Error("existing metadata must be kept")
	}
	if same := withTriage(ev, insights.Run{Status: insights.StatusOK, Output: &insights.Output{}}); same.Message != "m" {
		t.Error("no items means no change")
	}
}

func (e *aiEnv) addIncident(id string) {
	e.t.Helper()
	e.sql(`INSERT INTO security_incidents (id, kind, indicator, host_ids, event_ids, first_seen, last_seen, status)
		VALUES ($1, 'source_ip', '203.0.113.9', '{h1}', '{ev1}', now(), now(), 'open')`, id)
}

func TestAICorrelate_NamesIncident(t *testing.T) {
	e := newAIEnv(t)
	e.addIncident("inc1")
	e.gen.reply = `{"title":"Same address trying SSH passwords on web1","items":[{"text":"203.0.113.9 tried many passwords.","cited_ids":["inc1"]}]}`

	e.a.QueueCorrelate(e.ctx, e.d, "")
	tasks := e.pending(QueueAI)
	if len(tasks) != 1 || tasks[0].Type != TypeAICorrelate {
		t.Fatalf("want one naming task, got %d", len(tasks))
	}
	if err := (&AICorrelateHandler{ai: e.a}).ProcessTask(e.ctx, asynq.NewTask(tasks[0].Type, tasks[0].Payload)); err != nil {
		t.Fatal(err)
	}
	if got := e.scalar(`SELECT ai_title FROM security_incidents WHERE id = 'inc1'`); got != "Same address trying SSH passwords on web1" {
		t.Errorf("ai_title = %s", got)
	}
	if got := e.scalar(`SELECT ai_summary FROM security_incidents WHERE id = 'inc1'`); got != "203.0.113.9 tried many passwords." {
		t.Errorf("ai_summary = %s", got)
	}
	e.a.QueueCorrelate(e.ctx, e.d, "")
	if len(e.pending(QueueAI)) != 0 {
		t.Error("nothing left to name, so nothing is queued")
	}
}

func TestAICorrelate_DroppedAndFailedRuns(t *testing.T) {
	e := newAIEnv(t)
	e.addIncident("inc1")
	h := &AICorrelateHandler{ai: e.a}
	task := asynq.NewTask(TypeAICorrelate, nil)

	e.gen.err = errors.New("timeout")
	if err := h.ProcessTask(e.ctx, task); err != nil {
		t.Fatal(err)
	}
	if got := e.scalar(`SELECT ai_run_id FROM security_incidents WHERE id = 'inc1'`); got != "<nil>" {
		t.Fatal("a failed run must leave the incident to be tried again")
	}
	if !e.mr.Exists(correlateRetryKey("", "inc1")) {
		t.Fatal("a failed run must wait before it is tried again")
	}
	e.gen.err = nil
	e.gen.reply = `{"title":"x","items":[{"text":"y","cited_ids":["inc1"]}]}`
	if err := h.ProcessTask(e.ctx, task); err != nil {
		t.Fatal(err)
	}
	if e.gen.calls != 1 {
		t.Fatalf("the cooldown must stop a second call; calls = %d", e.gen.calls)
	}

	e.mr.Del(correlateRetryKey("", "inc1"))
	e.gen.reply = `{"title":"x","items":[{"text":"y","cited_ids":["made-up"]}]}`
	if err := h.ProcessTask(e.ctx, task); err != nil {
		t.Fatal(err)
	}
	if got := e.scalar(`SELECT ai_title FROM security_incidents WHERE id = 'inc1'`); got != "<nil>" {
		t.Errorf("a dropped reply sets no title; got %s", got)
	}
	if got := e.scalar(`SELECT ai_run_id FROM security_incidents WHERE id = 'inc1'`); got == "<nil>" {
		t.Error("a dropped reply is recorded so the incident is not sent again")
	}
}

func TestAIReview_SavesObservations(t *testing.T) {
	e := newAIEnv(t)
	e.sql(`INSERT INTO host_security_reports (id, host_id, collected_at, received_at, schema_version, posture, metrics, factors)
		VALUES ('r1', 'h1', $1, $1, 1, 'HEALTHY', '{"auth_failures":40,"listener_count":3}', '[]')`, e.now.Add(-time.Hour))
	e.sql(`INSERT INTO host_security_baselines (host_id, metric, n, mean, m2, ewma_mean, ewma_var)
		VALUES ('h1', 'auth_failures', 60, 4, 120, 4, 2)`)
	e.gen.reply = `{"items":[{"text":"Failed logins are ten times the usual level.","cited_ids":["metric:auth_failures","report:r1"]}]}`

	if err := (&AIReviewHandler{ai: e.a}).ProcessTask(e.ctx, asynq.NewTask(TypeAIReview, nil)); err != nil {
		t.Fatal(err)
	}
	if got := e.scalar(`SELECT observation FROM security_ai_reviews WHERE host_id = 'h1'`); got != "Failed logins are ten times the usual level." {
		t.Errorf("observation = %s", got)
	}
	if got := e.scalar(`SELECT array_to_string(cited_ids, ',') FROM security_ai_reviews`); got != "metric:auth_failures,report:r1" {
		t.Errorf("cited ids = %s", got)
	}

	e.sql(`UPDATE settings SET ai_review_enabled = false`)
	if err := (&AIReviewHandler{ai: e.a}).ProcessTask(e.ctx, asynq.NewTask(TypeAIReview, nil)); err != nil {
		t.Fatal(err)
	}
	if e.gen.calls != 1 {
		t.Errorf("review off must not call the model; calls = %d", e.gen.calls)
	}
}

func TestLoadHostContext(t *testing.T) {
	e := newAIEnv(t)
	e.sql(`INSERT INTO host_security_events (id, host_id, type, severity, condition_key, evidence)
		VALUES ('ev2', 'h1', 'new_listener', 'informational', 'new_listener:h1:tcp:8080', '{"port":8080}')`)
	e.sql(`INSERT INTO host_security_reports (id, host_id, collected_at, received_at, schema_version, posture, metrics)
		VALUES ('r1', 'h1', now(), now(), 1, 'HEALTHY', '{"auth_failures":5}')`)
	hc, err := loadHostContext(e.ctx, e.d.Queries, "h1", "ev1")
	if err != nil {
		t.Fatal(err)
	}
	if hc.Phase != "learned" || hc.RiskScore == nil || *hc.RiskScore != 25 {
		t.Errorf("phase %s risk %v", hc.Phase, hc.RiskScore)
	}
	if len(hc.Recent) != 1 || hc.Recent[0].ID != "ev2" {
		t.Errorf("recent events should skip the alert's own event: %+v", hc.Recent)
	}
	if len(hc.Metrics) != 1 || hc.Metrics[0].Name != "auth_failures" || hc.Metrics[0].Learned {
		t.Errorf("a metric with no baseline is not learned: %+v", hc.Metrics)
	}
	if _, err := loadHostContext(e.ctx, e.d.Queries, "no-such-host", ""); err != nil {
		t.Errorf("a host with no watchdog data is not an error: %v", err)
	}
}

func TestAIHandlers_NilInsightsAreSafe(t *testing.T) {
	ctx := context.Background()
	for _, h := range []asynq.Handler{&AITriageHandler{}, &AICorrelateHandler{}, &AIReviewHandler{}} {
		if err := h.ProcessTask(ctx, asynq.NewTask("x", nil)); err != nil {
			t.Errorf("%T: %v", h, err)
		}
	}
	var a *AIInsights
	a.QueueCorrelate(ctx, nil, "")
	a.Cancel(ctx, "", "t", []string{"r"})
	a.Sweep(ctx, nil, "", nil, nil)
}

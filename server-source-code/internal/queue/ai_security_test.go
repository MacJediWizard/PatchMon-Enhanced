package queue

import (
	"context"
	"errors"
	"testing"

	"github.com/PatchMon/PatchMon/server-source-code/internal/ai/insights"
	"github.com/PatchMon/PatchMon/server-source-code/internal/store"
)

const hintReply = `{"verdict":"likely_expected","items":[{"text":"This program already talks to this port.","cited_ids":["fact:accept_scope"]}]}`

// outboundContext adds an open new_outbound event on h1 and loads its facts.
func (e *aiEnv) outboundContext() *store.SecurityEventContext {
	e.t.Helper()
	e.sql(`INSERT INTO host_security_events (id, host_id, type, severity, condition_key, evidence)
		VALUES ('ev-out', 'h1', 'new_outbound', 'warning', 'out:h1:curl:443', '{"ip":"93.184.216.34","port":443,"proto":"tcp","comm":"curl","exe":"/usr/bin/curl","key":"curl:443","count":1}')`)
	c, err := store.NewSecurityStore(e.d).EventContext(e.ctx, "h1", "ev-out")
	if err != nil {
		e.t.Fatal(err)
	}
	if !c.HintEligible {
		e.t.Fatalf("context %+v", c)
	}
	return c
}

func TestAcceptHintNowCachedOnSameDigest(t *testing.T) {
	e := newAIEnv(t)
	c := e.outboundContext()

	// Off: no call, no run.
	if r, _ := e.a.AcceptHint(e.ctx, e.d, "", c); r != nil || e.gen.calls != 0 {
		t.Fatalf("off: %+v calls %d", r, e.gen.calls)
	}
	e.sql(`UPDATE settings SET ai_accept_hints_enabled = true`)
	e.gen.reply = hintReply
	r, cached := e.a.AcceptHint(e.ctx, e.d, "", c)
	if r == nil || cached || r.Status != insights.StatusOK || e.gen.calls != 1 {
		t.Fatalf("first: %+v cached %v calls %d", r, cached, e.gen.calls)
	}
	if got := e.scalar(`SELECT input_digest FROM ai_runs WHERE id = $1`, r.ID); got != c.Digest {
		t.Fatalf("stored digest %s, want %s", got, c.Digest)
	}
	again, cached := e.a.AcceptHint(e.ctx, e.d, "", c)
	if again == nil || !cached || again.ID != r.ID || e.gen.calls != 1 {
		t.Fatalf("same digest must reuse the run: %+v cached %v calls %d", again, cached, e.gen.calls)
	}

	// New facts: a new call.
	changed := *c
	changed.Digest = "different"
	if r2, cached := e.a.AcceptHint(e.ctx, e.d, "", &changed); r2 == nil || cached || e.gen.calls != 2 {
		t.Fatalf("new digest: %+v cached %v calls %d", r2, cached, e.gen.calls)
	}

	// A failed run is never reused.
	e.gen.err = errors.New("provider down")
	failed := *c
	failed.Digest = "failing"
	if r3, _ := e.a.AcceptHint(e.ctx, e.d, "", &failed); r3 == nil || r3.Status == insights.StatusOK {
		t.Fatalf("provider error: %+v", r3)
	}
	e.gen.err = nil
	if r4, cached := e.a.AcceptHint(e.ctx, e.d, "", &failed); r4 == nil || cached || e.gen.calls != 4 {
		t.Fatalf("after a failure: %+v cached %v calls %d", r4, cached, e.gen.calls)
	}

	// A persistence event never gets a hint, even with the switch on.
	notHint := *c
	notHint.HintEligible = false
	if r5, _ := e.a.AcceptHint(e.ctx, e.d, "", &notHint); r5 != nil || e.gen.calls != 4 {
		t.Fatalf("not hint eligible: %+v", r5)
	}
}

func TestHintNeverFeedsNotificationsOrScore(t *testing.T) {
	e := newAIEnv(t)
	c := e.outboundContext()
	e.sql(`UPDATE settings SET ai_accept_hints_enabled = true, ai_triage_enabled = true, ai_correlation_enabled = true`)
	e.pending(QueueAI)
	_ = e.sent()
	baseline := e.scalar(`SELECT count(*)::text FROM host_security_baseline_keys WHERE host_id = 'h1'`)

	e.gen.reply = hintReply
	r, _ := e.a.AcceptHint(e.ctx, e.d, "", c)
	if r == nil || r.Status != insights.StatusOK || r.Output == nil || r.Output.Verdict == "" {
		t.Fatalf("hint: %+v", r)
	}

	if got := e.scalar(`SELECT severity || '|' || (resolved_at IS NULL)::text FROM host_security_events WHERE id = 'ev-out'`); got != "warning|true" {
		t.Errorf("event changed: %s", got)
	}
	if got := e.scalar(`SELECT risk_score::text || '|' || posture FROM host_security_state WHERE host_id = 'h1'`); got != "25|HEALTHY" {
		t.Errorf("score changed: %s", got)
	}
	if got := e.scalar(`SELECT count(*)::text FROM host_security_baseline_keys WHERE host_id = 'h1'`); got != baseline {
		t.Errorf("baseline changed: %s, was %s", got, baseline)
	}
	if got := e.scalar(`SELECT count(*)::text FROM security_incidents`); got != "0" {
		t.Errorf("incidents: %s", got)
	}
	if n := len(e.sent()); n != 0 {
		t.Errorf("a hint must not notify: %d sent", n)
	}
	if tasks := e.pending(QueueAI); len(tasks) != 0 {
		t.Errorf("a hint must not queue AI work: %d tasks", len(tasks))
	}
	if n := e.heldCount(); n != 0 {
		t.Errorf("a hint must not hold alerts: %d", n)
	}
}

func TestPatchNoteCachedOnSameDigest(t *testing.T) {
	e := newAIEnv(t)
	p := &store.HostPatchPriority{HostID: "h1", Digest: "d1", Items: nil}
	if r, _ := e.a.PatchNote(e.ctx, e.d, "", p); r != nil {
		t.Fatalf("no items: %+v", r)
	}
	e.sql(`INSERT INTO packages (id, name, created_at, updated_at) VALUES ('p1', 'nginx', now(), now())`)
	e.sql(`INSERT INTO host_packages (id, host_id, package_id, current_version, available_version, needs_update, is_security_update)
		VALUES ('hp1', 'h1', 'p1', '1.0', '1.1', true, true)`)
	p, err := store.NewSecurityStore(e.d).HostPatchPriority(e.ctx, "h1")
	if err != nil || len(p.Items) != 1 {
		t.Fatalf("priority %+v %v", p, err)
	}
	if r, _ := e.a.PatchNote(e.ctx, e.d, "", p); r != nil || e.gen.calls != 0 {
		t.Fatalf("off: %+v", r)
	}
	e.sql(`UPDATE settings SET ai_patch_priority_enabled = true`)
	e.gen.reply = `{"items":[{"text":"nginx has a security update.","cited_ids":["pkg:nginx"]}]}`
	r, cached := e.a.PatchNote(e.ctx, e.d, "", p)
	if r == nil || cached || r.Status != insights.StatusOK || e.gen.calls != 1 {
		t.Fatalf("first: %+v cached %v", r, cached)
	}
	if again, cached := e.a.PatchNote(e.ctx, e.d, "", p); again == nil || !cached || e.gen.calls != 1 {
		t.Fatalf("same digest: %+v cached %v calls %d", again, cached, e.gen.calls)
	}
}

func TestSecurityAdvisorNilIsSafe(t *testing.T) {
	var a *AIInsights
	ctx := context.Background()
	if r, _ := a.AcceptHint(ctx, nil, "", &store.SecurityEventContext{HintEligible: true}); r != nil {
		t.Fatal("nil AIInsights must give no hint")
	}
	if r, _ := a.PatchNote(ctx, nil, "", &store.HostPatchPriority{}); r != nil {
		t.Fatal("nil AIInsights must give no note")
	}
}

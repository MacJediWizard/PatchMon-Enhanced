package queue

import (
	"context"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"strings"
	"testing"
	"time"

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
	if r, _ := a.ConfigExplain(ctx, nil, "", &store.SecurityEventContext{ExplainEligible: true}); r != nil {
		t.Fatal("nil AIInsights must give no explanation")
	}
	if r, _ := a.IncidentStory(ctx, nil, "", &store.SecurityIncidentTimeline{}); r != nil {
		t.Fatal("nil AIInsights must give no story")
	}
}

const (
	cfgAfter     = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	explainReply = `{"verdict":"weakens","items":[{"text":"The job now runs a script from /tmp.","cited_ids":["line:1"]}]}`
	storyReply   = `{"items":[{"text":"The cron file changed.","cited_ids":["ev-cfg"]}]}`
)

// configContext adds an open config_drift event on h1 with a captured diff
// and loads its facts.
func (e *aiEnv) configContext() *store.SecurityEventContext {
	e.t.Helper()
	e.sql(`INSERT INTO host_security_events (id, host_id, type, severity, condition_key, evidence)
		VALUES ('ev-cfg', 'h1', 'config_drift', 'warning', 'config_drift:h1:/etc/cron.d/backup', $1)`,
		`{"path":"/etc/cron.d/backup","sha256":"`+cfgAfter+`"}`)
	e.sql(`INSERT INTO host_security_config_diffs (id, host_id, path, source, sha256_before, sha256_after, status, lines, added, removed)
		VALUES ('d1', 'h1', '/etc/cron.d/backup', 'config', $1, $2, 'ok',
		'[{"op":"-","n":1,"text":"0 1 * * * root /usr/bin/backup"},{"op":"+","n":1,"text":"0 1 * * * root /tmp/x.sh"}]', 1, 1)`,
		strings.Repeat("a", 64), cfgAfter)
	c, err := store.NewSecurityStore(e.d).EventContext(e.ctx, "h1", "ev-cfg")
	if err != nil {
		e.t.Fatal(err)
	}
	if !c.ExplainEligible || c.ExplainDigest == "" {
		e.t.Fatalf("context %+v", c)
	}
	return c
}

// storyTimeline adds an incident around ev-cfg and loads its timeline.
func (e *aiEnv) storyTimeline() *store.SecurityIncidentTimeline {
	e.t.Helper()
	e.sql(`INSERT INTO security_incidents (id, kind, indicator, host_ids, event_ids, first_seen, last_seen, status)
		VALUES ('inc-cfg', 'config_change', '/etc/cron.d/backup', '{h1}', '{ev-cfg}', now() - interval '5 minutes', now(), 'open')`)
	return e.timeline()
}

func (e *aiEnv) timeline() *store.SecurityIncidentTimeline {
	e.t.Helper()
	tl, err := store.NewSecurityStore(e.d).IncidentTimeline(e.ctx, "inc-cfg", time.Now().UTC())
	if err != nil {
		e.t.Fatal(err)
	}
	return tl
}

func TestConfigExplainOffReturnsNil(t *testing.T) {
	e := newAIEnv(t)
	c := e.configContext()
	e.gen.reply = explainReply
	if r, _ := e.a.ConfigExplain(e.ctx, e.d, "", c); r != nil || e.gen.calls != 0 {
		t.Fatalf("switch off: %+v calls %d", r, e.gen.calls)
	}
	// Its own switch, not a neighbour's.
	e.sql(`UPDATE settings SET ai_accept_hints_enabled = true, ai_patch_priority_enabled = true, ai_incident_story_enabled = true`)
	if r, _ := e.a.ConfigExplain(e.ctx, e.d, "", c); r != nil || e.gen.calls != 0 {
		t.Fatalf("other switches: %+v calls %d", r, e.gen.calls)
	}
	// AI Insights off overrides the feature switch.
	e.sql(`UPDATE settings SET ai_config_explain_enabled = true, ai_insights_enabled = false`)
	if r, _ := e.a.ConfigExplain(e.ctx, e.d, "", c); r != nil || e.gen.calls != 0 {
		t.Fatalf("insights off: %+v calls %d", r, e.gen.calls)
	}
	e.sql(`UPDATE settings SET ai_insights_enabled = true`)
	notEligible := *c
	notEligible.ExplainEligible = false
	if r, _ := e.a.ConfigExplain(e.ctx, e.d, "", &notEligible); r != nil || e.gen.calls != 0 {
		t.Fatalf("not eligible: %+v calls %d", r, e.gen.calls)
	}
	if got := e.scalar(`SELECT count(*)::text FROM ai_runs`); got != "0" {
		t.Fatalf("runs stored: %s", got)
	}
}

func TestConfigExplainCachedByDigest(t *testing.T) {
	e := newAIEnv(t)
	c := e.configContext()
	e.sql(`UPDATE settings SET ai_config_explain_enabled = true`)
	e.gen.reply = explainReply
	r, cached := e.a.ConfigExplain(e.ctx, e.d, "", c)
	if r == nil || cached || r.Status != insights.StatusOK || r.Output == nil || r.Output.Verdict != insights.VerdictWeakens || e.gen.calls != 1 {
		t.Fatalf("first: %+v cached %v calls %d", r, cached, e.gen.calls)
	}
	if got := e.scalar(`SELECT feature || '|' || subject_type || '|' || subject_id || '|' || input_digest FROM ai_runs WHERE id = $1`, r.ID); got != "config_explain|security_event|ev-cfg|"+c.ExplainDigest {
		t.Fatalf("stored %s", got)
	}
	if again, cached := e.a.ConfigExplain(e.ctx, e.d, "", c); again == nil || !cached || again.ID != r.ID || e.gen.calls != 1 {
		t.Fatalf("same digest: %+v cached %v calls %d", again, cached, e.gen.calls)
	}
	changed := *c
	changed.ExplainDigest = "different"
	if r2, cached := e.a.ConfigExplain(e.ctx, e.d, "", &changed); r2 == nil || cached || r2.ID == r.ID || e.gen.calls != 2 {
		t.Fatalf("new digest: %+v cached %v calls %d", r2, cached, e.gen.calls)
	}
}

func TestIncidentStoryCachedByDigest(t *testing.T) {
	e := newAIEnv(t)
	e.configContext()
	tl := e.storyTimeline()
	e.gen.reply = storyReply
	if r, _ := e.a.IncidentStory(e.ctx, e.d, "", tl); r != nil || e.gen.calls != 0 {
		t.Fatalf("off: %+v", r)
	}
	e.sql(`UPDATE settings SET ai_incident_story_enabled = true`)
	r, cached := e.a.IncidentStory(e.ctx, e.d, "", tl)
	if r == nil || cached || r.Status != insights.StatusOK || r.Output == nil || len(r.Output.Items) != 1 || e.gen.calls != 1 {
		t.Fatalf("first: %+v cached %v calls %d", r, cached, e.gen.calls)
	}
	if got := e.scalar(`SELECT subject_type || '|' || subject_id || '|' || input_digest FROM ai_runs WHERE id = $1`, r.ID); got != "security_incident|inc-cfg|"+tl.Digest {
		t.Fatalf("stored %s", got)
	}
	// Reloading the same timeline gives the same digest and the same run.
	if again, cached := e.a.IncidentStory(e.ctx, e.d, "", e.timeline()); again == nil || !cached || again.ID != r.ID || e.gen.calls != 1 {
		t.Fatalf("same digest: %+v cached %v calls %d", again, cached, e.gen.calls)
	}
}

func TestIncidentStoryStaleAfterNewEvent(t *testing.T) {
	e := newAIEnv(t)
	e.configContext()
	tl := e.storyTimeline()
	e.sql(`UPDATE settings SET ai_incident_story_enabled = true`)
	e.gen.reply = storyReply
	r, _ := e.a.IncidentStory(e.ctx, e.d, "", tl)
	if r == nil || r.Status != insights.StatusOK {
		t.Fatalf("first: %+v", r)
	}
	e.sql(`INSERT INTO host_security_events (id, host_id, type, severity, condition_key, evidence)
		VALUES ('ev-new', 'h1', 'new_outbound', 'warning', 'out:h1:x:443', '{"ip":"93.184.216.34","port":443,"comm":"x"}')`)
	tl2 := e.timeline()
	if tl2.Digest == tl.Digest {
		t.Fatal("digest did not change with a new event in the window")
	}
	r2, cached := e.a.IncidentStory(e.ctx, e.d, "", tl2)
	if r2 == nil || cached || r2.ID == r.ID || e.gen.calls != 2 {
		t.Fatalf("after new event: %+v cached %v calls %d", r2, cached, e.gen.calls)
	}
}

func TestAIOutputNeverChangesEventsOrIncidents(t *testing.T) {
	e := newAIEnv(t)
	c := e.configContext()
	tl := e.storyTimeline()
	e.sql(`UPDATE settings SET ai_config_explain_enabled = true, ai_incident_story_enabled = true, ai_triage_enabled = true, ai_correlation_enabled = true`)
	e.pending(QueueAI)
	_ = e.sent()
	snap := func() string {
		return e.scalar(`SELECT (SELECT coalesce(string_agg(to_jsonb(ev)::text, ',' ORDER BY id), '') FROM host_security_events ev) || '#' ||
			(SELECT coalesce(string_agg(to_jsonb(b)::text, ',' ORDER BY key), '') FROM host_security_baseline_keys b) || '#' ||
			(SELECT coalesce(string_agg(to_jsonb(i)::text, ',' ORDER BY id), '') FROM security_incidents i) || '#' ||
			(SELECT coalesce(string_agg(to_jsonb(d)::text, ',' ORDER BY id), '') FROM host_security_config_diffs d) || '#' ||
			(SELECT to_jsonb(s)::text FROM host_security_state s WHERE host_id = 'h1')`)
	}
	before := snap()
	e.gen.reply = explainReply
	if r, _ := e.a.ConfigExplain(e.ctx, e.d, "", c); r == nil || r.Status != insights.StatusOK {
		t.Fatalf("explain: %+v", r)
	}
	e.gen.reply = storyReply
	if r, _ := e.a.IncidentStory(e.ctx, e.d, "", tl); r == nil || r.Status != insights.StatusOK {
		t.Fatalf("story: %+v", r)
	}
	if after := snap(); after != before {
		t.Errorf("AI output changed security rows:\nbefore %s\nafter  %s", before, after)
	}
	if n := len(e.sent()); n != 0 {
		t.Errorf("AI output must not notify: %d sent", n)
	}
	if tasks := e.pending(QueueAI); len(tasks) != 0 {
		t.Errorf("AI output must not queue work: %d tasks", len(tasks))
	}
	if n := e.heldCount(); n != 0 {
		t.Errorf("AI output must not hold alerts: %d", n)
	}
}

// Only the places that write or show these runs may name the features. Any
// other use could let AI text drive behaviour.
func TestNoCodeReadsExplainOrStoryRuns(t *testing.T) {
	allowed := map[string]map[string]bool{
		"ai/insights/insights.go": nil, "ai/insights/features.go": nil, "ai/insights/budget.go": nil,
		"queue/ai_insights.go":   {"ConfigExplain": true, "IncidentStory": true},
		"handler/security_ai.go": {"EventContext": true, "IncidentTimeline": true},
		"handler/ai_insights.go": {"aiFeatures": true},
	}
	names := map[string]bool{"FeatureConfigExplain": true, "FeatureIncidentStory": true}
	root := ".."
	found := 0
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return err
		}
		rel, _ := filepath.Rel(root, path)
		rel = filepath.ToSlash(rel)
		fset := token.NewFileSet()
		f, err := parser.ParseFile(fset, path, nil, 0)
		if err != nil {
			return err
		}
		check := func(declName string, node ast.Node) {
			ast.Inspect(node, func(n ast.Node) bool {
				id, ok := n.(*ast.Ident)
				if !ok || !names[id.Name] {
					return true
				}
				found++
				funcs, fileOK := allowed[rel]
				if !fileOK || (funcs != nil && !funcs[declName]) {
					t.Errorf("%s: %s uses %s", fset.Position(id.Pos()), declName, id.Name)
				}
				return true
			})
		}
		for _, decl := range f.Decls {
			switch dd := decl.(type) {
			case *ast.FuncDecl:
				check(dd.Name.Name, dd)
			case *ast.GenDecl:
				for _, sp := range dd.Specs {
					name := ""
					if vs, ok := sp.(*ast.ValueSpec); ok && len(vs.Names) > 0 {
						name = vs.Names[0].Name
					}
					check(name, sp)
				}
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if found == 0 {
		t.Fatal("scan found no uses; it is not reading the source")
	}
}

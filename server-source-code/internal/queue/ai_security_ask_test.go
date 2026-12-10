package queue

import (
	"testing"

	"github.com/PatchMon/PatchMon/server-source-code/internal/ai/insights"
	"github.com/PatchMon/PatchMon/server-source-code/internal/security/askcat"
)

// The cache key is the catalogue version, the normalized aliased question
// and the label=id pairs. The handler test file covers the HTTP side.
func TestAskInterpretCachedByDigest(t *testing.T) {
	e := newAIEnv(t)
	e.sql(`UPDATE settings SET ai_security_ask_enabled = true`)
	e.gen.reply = `{"query_id":"listeners_on_port","params":{"port":22,"host":"host_01"}}`
	interpret := func(q string) *insights.AskInterpretation {
		t.Helper()
		got := e.a.InterpretQuestion(e.ctx, e.d, "", q)
		if got == nil || got.Run == nil || got.Run.Status != insights.StatusOK || got.Run.Output.Query == nil {
			t.Fatalf("%q: %#v", q, got)
		}
		return got
	}

	first := interpret("is web1 listening on 22")
	if first.Cached || e.gen.calls != 1 || first.Run.Output.Query.Params["host"] != "h1" {
		t.Fatalf("first %#v calls %d", first, e.gen.calls)
	}
	if again := interpret("  is   web1 listening\ton 22 "); !again.Cached || e.gen.calls != 1 {
		t.Fatalf("whitespace: cached %v calls %d", again.Cached, e.gen.calls)
	}
	if len(first.Mentions) != 1 || first.Mentions[0].ID != "h1" {
		t.Fatalf("mentions %#v", first.Mentions)
	}

	// A new catalogue version is a new question.
	askVersion = "test-next"
	t.Cleanup(func() { askVersion = askcat.Version })
	if got := interpret("is web1 listening on 22"); got.Cached || e.gen.calls != 2 {
		t.Fatalf("version: cached %v calls %d", got.Cached, e.gen.calls)
	}

	// web1 is renamed web9 and a new host takes the name web1: the same
	// words now mean another host, so the model is asked again.
	e.sql(`UPDATE hosts SET friendly_name = 'web9', hostname = 'web9.example.com' WHERE id = 'h1'`)
	e.sql(`INSERT INTO hosts (id, friendly_name, hostname, os_type, os_version, updated_at, api_id, api_key, security_enabled)
		VALUES ('h3', 'web1', 'web1.example.com', 'linux', '1', now(), 'h3', 'h3', true)`)
	// web1 is now host_02; host_01 (web9) is not in the question and would
	// be refused.
	e.gen.reply = `{"query_id":"listeners_on_port","params":{"port":22,"host":"host_02"}}`
	got := interpret("is web1 listening on 22")
	if got.Run.Output.Query.Params["host"] != "h3" {
		t.Fatalf("rename: params %v", got.Run.Output.Query.Params)
	}
	if got.Cached || e.gen.calls != 3 || len(got.Mentions) != 1 || got.Mentions[0].ID != "h3" {
		t.Fatalf("rename: cached %v calls %d mentions %#v", got.Cached, e.gen.calls, got.Mentions)
	}
}

func TestAskInterpretOffReturnsNil(t *testing.T) {
	e := newAIEnv(t)
	if got := e.a.InterpretQuestion(e.ctx, e.d, "", "which hosts expose ssh"); got != nil {
		t.Fatalf("%#v", got)
	}
	if e.gen.calls != 0 {
		t.Fatal("provider called while off")
	}
}

// A database error while loading names is a failed run, recorded like any
// other, and never nil (which the handler reads as "turned off").
func TestAskInterpretNameLoadFailureIsFailedRun(t *testing.T) {
	e := newAIEnv(t)
	e.sql(`UPDATE settings SET ai_security_ask_enabled = true`)
	e.sql(`ALTER TABLE host_groups RENAME TO host_groups_gone`)
	got := e.a.InterpretQuestion(e.ctx, e.d, "", "which hosts expose ssh")
	if got == nil || got.Run == nil || got.Run.Status != insights.StatusFailed {
		t.Fatalf("%#v", got)
	}
	if e.gen.calls != 0 {
		t.Fatal("provider called without names")
	}
	if n := e.scalar(`SELECT count(*)::text FROM ai_runs WHERE feature = $1 AND status = 'failed'`, insights.FeatureSecurityAsk); n != "1" {
		t.Fatalf("failed runs recorded: %s", n)
	}
}

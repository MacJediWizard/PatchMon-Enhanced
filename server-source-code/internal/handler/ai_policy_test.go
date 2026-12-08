package handler

import (
	"context"
	"net/http/httptest"
	"testing"

	"github.com/PatchMon/PatchMon/server-source-code/internal/ai"
	"github.com/PatchMon/PatchMon/server-source-code/internal/middleware"
	"github.com/PatchMon/PatchMon/server-source-code/internal/store"
)

// A reply with only safe commands writes nothing; one with a blocked command
// writes one unsuccessful ai_command_policy record.
func TestRecordCommandPolicy(t *testing.T) {
	e := newAITestEnv(t)
	e.h.WithAuditLog(store.NewAuditLogsStore(e.d))
	req := httptest.NewRequest("POST", "/ai/assist", nil).
		WithContext(context.WithValue(e.ctx, middleware.UserIDKey, "u1"))

	count := func() (n int, anyOK bool) {
		t.Helper()
		if err := e.d.RawQueryRow(e.ctx, `SELECT count(*), coalesce(bool_or(success), false) FROM audit_logs WHERE event = 'ai_command_policy'`).Scan(&n, &anyOK); err != nil {
			t.Fatal(err)
		}
		return n, anyOK
	}

	e.h.recordCommandPolicy(req, "assist", []ai.SuggestedCommand{
		{Command: "uptime", Policy: ai.Policy{Verdict: ai.VerdictSafe, Reasons: []string{}}},
	})
	if n, _ := count(); n != 0 {
		t.Fatalf("safe reply wrote %d records", n)
	}

	e.h.recordCommandPolicy(req, "assist", []ai.SuggestedCommand{
		{Command: "rm -rf /", Policy: ai.Policy{Verdict: ai.VerdictBlocked, Reasons: []string{"deletes the root file system"}}},
		{Command: "systemctl restart nginx", Policy: ai.Policy{Verdict: ai.VerdictWarning, Reasons: []string{"restarts a service"}}},
		{Command: "uptime", Policy: ai.Policy{Verdict: ai.VerdictSafe, Reasons: []string{}}},
	})
	if n, anyOK := count(); n != 1 || anyOK {
		t.Fatalf("records %d, success %v; want 1 unsuccessful", n, anyOK)
	}
}

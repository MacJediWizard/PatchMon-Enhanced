package auditrules

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	hostctx "github.com/PatchMon/PatchMon/server-source-code/internal/context"
	"github.com/PatchMon/PatchMon/server-source-code/internal/models"
	"github.com/PatchMon/PatchMon/server-source-code/internal/store"
	"github.com/alicebob/miniredis/v2"
	"github.com/redis/go-redis/v9"
)

type fakeSettings struct {
	enabled bool
	err     error
}

func (f fakeSettings) GetSettings(context.Context, string) (*store.SecuritySettings, error) {
	if f.err != nil {
		return nil, f.err
	}
	return &store.SecuritySettings{Enabled: f.enabled}, nil
}

type fakeAgent struct {
	offline bool
	err     error
	sent    []map[string]any
	reply   func(requestID string)
}

func (f *fakeAgent) IsConnected(string) bool { return !f.offline }
func (f *fakeAgent) SendJSON(_ string, v any) error {
	m := v.(map[string]any)
	f.sent = append(f.sent, m)
	if f.err == nil && f.reply != nil {
		f.reply(m["request_id"].(string))
	}
	return f.err
}

func TestRequest(t *testing.T) {
	on := fakeSettings{enabled: true}
	ack := func(apiID, body string) func(*Service, string) {
		return func(s *Service, id string) {
			s.HandleAgentResult(context.Background(), apiID, []byte(strings.ReplaceAll(body, "ID", id)))
		}
	}
	cases := []struct {
		name     string
		settings fakeSettings
		agent    fakeAgent
		reply    func(*Service, string)
		want     Code
		message  string
		sent     int
	}{
		{"installed", on, fakeAgent{}, ack("a", `{"request_id":"ID","ok":true}`), CodeInstalled, "Audit rules installed and loaded", 1},
		{"agent fails", on, fakeAgent{}, ack("a", `{"request_id":"ID","ok":false,"error":"auditd is not\ninstalled"}`), CodeFailed, "auditd is not installed", 1},
		{"agent fails without text", on, fakeAgent{}, ack("a", `{"request_id":"ID","ok":false}`), CodeFailed, "The agent could not install the audit rules", 1},
		{"old agent stays silent", on, fakeAgent{}, nil, CodeNoResponse, "", 1},
		{"another agent answers", on, fakeAgent{}, ack("b", `{"request_id":"ID","ok":true}`), CodeNoResponse, "", 1},
		{"malformed id", on, fakeAgent{}, ack("a", `{"request_id":"xID","ok":true}`), CodeNoResponse, "", 1},
		{"watchdog off", fakeSettings{}, fakeAgent{}, nil, CodeWatchdogOff, "", 0},
		{"settings fail", fakeSettings{err: errors.New("db")}, fakeAgent{}, nil, CodeError, "", 0},
		{"offline", on, fakeAgent{offline: true}, nil, CodeNotConnected, "", 0},
		{"send fails", on, fakeAgent{err: errors.New("gone")}, nil, CodeNotConnected, "", 1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			mr := miniredis.RunT(t)
			rc := redis.NewClient(&redis.Options{Addr: mr.Addr()})
			t.Cleanup(func() { _ = rc.Close() })
			agent := tc.agent
			s := New(tc.settings, &agent, store.NewIntegrationStatusStore(&hostctx.RedisResolver{Default: rc})).WithAckWait(300 * time.Millisecond)
			s.ackPoll = 10 * time.Millisecond
			if tc.reply != nil {
				agent.reply = func(id string) { tc.reply(s, id) }
			}
			outcomes := 0
			s.WithOutcome(func(context.Context, store.AuditRulesRequest, Result) { outcomes++ })
			got := s.Request(context.Background(), &models.Host{ID: "h", ApiID: "a"}, false, store.AuditRulesRequest{})
			if outcomes != 0 {
				t.Fatalf("a plain install reported %d outcomes; its handler audits it", outcomes)
			}
			if got.Code != tc.want || got.Message == "" || len(agent.sent) != tc.sent {
				t.Fatalf("got %+v with %d sent, want %s with %d", got, len(agent.sent), tc.want, tc.sent)
			}
			if tc.message != "" && got.Message != tc.message {
				t.Fatalf("message %q, want %q", got.Message, tc.message)
			}
			if tc.sent == 1 {
				// The request names the action and nothing else: no rules travel.
				m := agent.sent[0]
				if m["type"] != "install_audit_rules" || len(m) != 2 {
					t.Fatalf("sent %v", m)
				}
			}
			if tc.name == "malformed id" && len(mr.Keys()) != 0 {
				t.Fatalf("stored %v", mr.Keys())
			}
			for _, k := range mr.Keys() {
				if mr.TTL(k) <= 0 {
					t.Fatalf("%s never expires", k)
				}
			}
		})
	}
}

func TestRequestWithAuditd(t *testing.T) {
	on := fakeSettings{enabled: true}
	type outcome struct {
		req store.AuditRulesRequest
		res Result
	}
	var outcomes []outcome
	setup := func(t *testing.T) (*Service, *fakeAgent, *miniredis.Miniredis) {
		outcomes = nil
		mr := miniredis.RunT(t)
		rc := redis.NewClient(&redis.Options{Addr: mr.Addr()})
		t.Cleanup(func() { _ = rc.Close() })
		agent := &fakeAgent{}
		s := New(on, agent, store.NewIntegrationStatusStore(&hostctx.RedisResolver{Default: rc})).WithAckWait(100 * time.Millisecond)
		s.ackPoll = 10 * time.Millisecond
		s.WithOutcome(func(_ context.Context, req store.AuditRulesRequest, res Result) {
			outcomes = append(outcomes, outcome{req, res})
		})
		return s, agent, mr
	}
	host := &models.Host{ID: "h", ApiID: "a", FriendlyName: "web-1"}
	by := store.AuditRulesRequest{ActorID: "u1", IPAddress: "10.0.0.9"}
	ctx := context.Background()

	t.Run("a quick answer comes straight back", func(t *testing.T) {
		s, agent, mr := setup(t)
		agent.reply = func(id string) {
			s.HandleAgentResult(ctx, "a", []byte(`{"request_id":"`+id+`","ok":true}`))
		}
		if got := s.Request(ctx, host, true, by); got.Code != CodeInstalled {
			t.Fatalf("got %+v", got)
		}
		// The answer is reported once, with who asked and for which host.
		if len(outcomes) != 1 || outcomes[0].res.Code != CodeInstalled ||
			outcomes[0].req != (store.AuditRulesRequest{HostID: "h", HostName: "web-1", ActorID: "u1", IPAddress: "10.0.0.9"}) {
			t.Fatalf("outcomes %+v", outcomes)
		}
		// The flag is the only addition: still no rules or commands travel.
		m := agent.sent[0]
		if len(m) != 3 || m["install_auditd"] != true || m["type"] != "install_audit_rules" {
			t.Fatalf("sent %v", m)
		}
		if len(mr.Keys()) != 0 {
			t.Fatalf("left behind %v", mr.Keys())
		}
	})

	t.Run("a slow install is pending, then finishes", func(t *testing.T) {
		s, agent, mr := setup(t)
		got := s.Request(ctx, host, true, by)
		if got.Code != CodePending || got.RequestID != agent.sent[0]["request_id"] {
			t.Fatalf("got %+v", got)
		}
		for _, k := range mr.Keys() {
			if ttl := mr.TTL(k); ttl <= time.Minute || ttl > pendingTTL {
				t.Fatalf("%s expires in %s", k, ttl)
			}
		}
		if st := s.Status(ctx, host, got.RequestID); st.Code != CodePending {
			t.Fatalf("status %+v", st)
		}
		// Another host cannot read this host's request.
		if st := s.Status(ctx, &models.Host{ID: "h2", ApiID: "b"}, got.RequestID); st.Code != CodeNoResponse {
			t.Fatalf("other host saw %+v", st)
		}
		if len(outcomes) != 0 {
			t.Fatalf("reported before the agent answered: %+v", outcomes)
		}
		// Nobody is polling when the agent answers: the outcome is still reported.
		reply := []byte(`{"request_id":"` + got.RequestID + `","ok":false,"error":"no supported package manager"}`)
		s.HandleAgentResult(ctx, "a", reply)
		if len(outcomes) != 1 || outcomes[0].res.Code != CodeFailed || outcomes[0].res.Message != "no supported package manager" || outcomes[0].req.ActorID != "u1" {
			t.Fatalf("outcomes %+v", outcomes)
		}
		// A repeated reply is not reported again.
		s.HandleAgentResult(ctx, "a", reply)
		if len(outcomes) != 1 {
			t.Fatalf("reported %d times", len(outcomes))
		}
		// A slow poll still finds the reply.
		mr.FastForward(4 * time.Minute)
		if st := s.Status(ctx, host, got.RequestID); st.Code != CodeFailed || st.Message != "no supported package manager" {
			t.Fatalf("status %+v", st)
		}
		// Read once: the reply and the pending mark are both gone.
		if st := s.Status(ctx, host, got.RequestID); st.Code != CodeNoResponse || len(mr.Keys()) != 0 {
			t.Fatalf("status %+v, keys %v", st, mr.Keys())
		}
	})

	t.Run("an expired or unknown request", func(t *testing.T) {
		s, _, mr := setup(t)
		got := s.Request(ctx, host, true, by)
		mr.FastForward(pendingTTL + time.Second)
		if st := s.Status(ctx, host, got.RequestID); st.Code != CodeNoResponse {
			t.Fatalf("status %+v", st)
		}
		if st := s.Status(ctx, host, "not-a-uuid"); st.Code != CodeNoResponse {
			t.Fatalf("status %+v", st)
		}
	})

	t.Run("without the flag a silent agent is no response", func(t *testing.T) {
		s, _, mr := setup(t)
		if got := s.Request(ctx, host, false, by); got.Code != CodeNoResponse || len(mr.Keys()) != 0 {
			t.Fatalf("got %+v, keys %v", got, mr.Keys())
		}
	})
}

func TestRepliesDoNotCrossActions(t *testing.T) {
	mr := miniredis.RunT(t)
	rc := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	t.Cleanup(func() { _ = rc.Close() })
	acks := store.NewIntegrationStatusStore(&hostctx.RedisResolver{Default: rc})
	ctx := context.Background()
	if err := acks.SetRebootResult(ctx, "a", "id", store.RebootResult{OK: true}); err != nil {
		t.Fatal(err)
	}
	if got, err := acks.TakeAuditRulesResult(ctx, "a", "id"); err != nil || got != nil {
		t.Fatalf("a reboot reply answered an audit rules request: %+v, %v", got, err)
	}
}

func TestCleanError(t *testing.T) {
	if got := cleanError("a\x1b[2J\nb\u202e\xff"); got != "a [2J b" {
		t.Fatalf("%q", got)
	}
	got := cleanError(strings.Repeat("é", 700))
	if !utf8.ValidString(got) || utf8.RuneCountInString(got) != maxErrorLength+3 {
		t.Fatalf("%d", utf8.RuneCountInString(got))
	}
}

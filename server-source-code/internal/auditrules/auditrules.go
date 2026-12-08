// Package auditrules asks an agent to install PatchMon's built-in auditd rules,
// and optionally the auditd package itself, and waits for its answer. The
// request carries no rules or commands: the agent only ever writes the fixed
// set compiled into it and runs its own fixed package commands, so the server
// cannot change what is installed.
package auditrules

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"time"
	"unicode"

	"github.com/PatchMon/PatchMon/server-source-code/internal/models"
	"github.com/PatchMon/PatchMon/server-source-code/internal/store"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// maxErrorLength caps the agent's error text kept and shown.
const maxErrorLength = 600

// Code is the outcome of one install request.
type Code string

// Outcomes. CodeNoResponse means the rules may or may not have been installed.
// CodePending means the agent is still installing auditd: ask Status for the
// result.
const (
	CodeInstalled    Code = "installed"
	CodePending      Code = "pending"
	CodeWatchdogOff  Code = "watchdog_off"
	CodeNotConnected Code = "not_connected"
	CodeFailed       Code = "failed"
	CodeNoResponse   Code = "no_response"
	CodeError        Code = "error"
)

// Result is the outcome of one request, with text fit to show a user.
type Result struct {
	Code    Code
	Message string
	// RequestID is set on CodePending, for Status.
	RequestID string
}

// Sender is the part of the agent registry a request needs.
type Sender interface {
	IsConnected(apiID string) bool
	SendJSON(apiID string, v any) error
}

// Settings reads a host's watchdog settings.
type Settings interface {
	GetSettings(ctx context.Context, hostID string) (*store.SecuritySettings, error)
}

// Acks carries agent replies between server processes: the agent may be
// connected to a different one from the process that sent the request.
type Acks interface {
	SetAuditRulesResult(ctx context.Context, apiID, requestID string, result store.AgentActionResult) error
	TakeAuditRulesResult(ctx context.Context, apiID, requestID string) (*store.AgentActionResult, error)
	MarkAuditRulesPending(ctx context.Context, apiID, requestID string, req store.AuditRulesRequest, ttl time.Duration) error
	TakeAuditRulesPending(ctx context.Context, apiID, requestID string) (*store.AuditRulesRequest, error)
	AuditRulesPending(ctx context.Context, apiID, requestID string) (bool, error)
}

// OutcomeFunc records the final outcome of an install that came back pending.
// It runs when the agent answers, in the process the agent is connected to,
// so the outcome is kept even when no one asks Status for it.
type OutcomeFunc func(ctx context.Context, req store.AuditRulesRequest, res Result)

// pendingTTL is how long a result can be asked for after the request. The
// agent gives a package install up to 4 minutes, then up to 30 seconds for the
// rules.
const pendingTTL = 6 * time.Minute

// Service sends install requests.
type Service struct {
	settings Settings
	agents   Sender
	acks     Acks
	outcome  OutcomeFunc

	ackWait time.Duration
	ackPoll time.Duration
}

// New creates a Service. The agent gives augenrules up to 30 seconds, so the
// default wait is longer than that.
func New(settings Settings, agents Sender, acks Acks) *Service {
	return &Service{settings: settings, agents: agents, acks: acks, ackWait: 45 * time.Second, ackPoll: 250 * time.Millisecond}
}

// WithAckWait overrides how long to wait for the agent's reply.
func (s *Service) WithAckWait(d time.Duration) *Service {
	s.ackWait = d
	return s
}

// WithOutcome sets where the final outcome of a pending install is recorded.
func (s *Service) WithOutcome(f OutcomeFunc) *Service {
	s.outcome = f
	return s
}

// Request installs the rules on one host whose watchdog is on. With
// withAuditd the agent first installs and starts auditd when it is missing;
// that can outlast the wait, and then the result is CodePending. by is who
// asked: with withAuditd the final outcome is handed to the OutcomeFunc with
// it when the agent answers, however long that takes.
func (s *Service) Request(ctx context.Context, host *models.Host, withAuditd bool, by store.AuditRulesRequest) Result {
	st, err := s.settings.GetSettings(ctx, host.ID)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		return Result{Code: CodeWatchdogOff, Message: "Turn on the security watchdog for this host first"}
	case err != nil:
		return Result{Code: CodeError, Message: "Failed to read the host's security settings"}
	case !st.Enabled:
		return Result{Code: CodeWatchdogOff, Message: "Turn on the security watchdog for this host first"}
	}
	if !s.agents.IsConnected(host.ApiID) {
		return Result{Code: CodeNotConnected, Message: "Agent is not connected"}
	}
	requestID := uuid.NewString()
	msg := map[string]any{"type": "install_audit_rules", "request_id": requestID}
	if withAuditd {
		msg["install_auditd"] = true
		by.HostID, by.HostName = host.ID, host.FriendlyName
		if err := s.acks.MarkAuditRulesPending(ctx, host.ApiID, requestID, by, pendingTTL); err != nil {
			return Result{Code: CodeError, Message: "Failed to record the request"}
		}
	}
	if err := s.agents.SendJSON(host.ApiID, msg); err != nil {
		return Result{Code: CodeNotConnected, Message: "Failed to reach the agent"}
	}
	res := s.await(ctx, host.ApiID, requestID)
	if res.Code == CodeNoResponse && withAuditd {
		return Result{Code: CodePending, Message: "Installing auditd on the host. This can take a few minutes.", RequestID: requestID}
	}
	return res
}

// Status returns the outcome of a request that came back CodePending.
func (s *Service) Status(ctx context.Context, host *models.Host, requestID string) Result {
	if uuid.Validate(requestID) != nil {
		return Result{Code: CodeNoResponse, Message: "Unknown request"}
	}
	if res, done := s.take(ctx, host.ApiID, requestID); done {
		return res
	}
	pending, err := s.acks.AuditRulesPending(ctx, host.ApiID, requestID)
	switch {
	case err != nil:
		return Result{Code: CodeError, Message: "Failed to read the request's state"}
	case pending:
		return Result{Code: CodePending, Message: "Still installing auditd on the host", RequestID: requestID}
	}
	return Result{Code: CodeNoResponse, Message: "The agent did not report back in time. Check the host's audit checks on its next report, or try again."}
}

// take returns the agent's reply as a Result, if there is one.
func (s *Service) take(ctx context.Context, apiID, requestID string) (Result, bool) {
	ack, err := s.acks.TakeAuditRulesResult(ctx, apiID, requestID)
	if err != nil || ack == nil {
		return Result{}, false
	}
	return ackResult(*ack), true
}

func ackResult(ack store.AgentActionResult) Result {
	if ack.OK {
		return Result{Code: CodeInstalled, Message: "Audit rules installed and loaded"}
	}
	if ack.Error == "" {
		return Result{Code: CodeFailed, Message: "The agent could not install the audit rules"}
	}
	return Result{Code: CodeFailed, Message: ack.Error}
}

func (s *Service) await(ctx context.Context, apiID, requestID string) Result {
	ctx, cancel := context.WithTimeout(ctx, s.ackWait)
	defer cancel()
	tick := time.NewTicker(s.ackPoll)
	defer tick.Stop()
	for {
		if res, done := s.take(ctx, apiID, requestID); done {
			return res
		}
		select {
		case <-ctx.Done():
			return Result{Code: CodeNoResponse, Message: "The agent did not answer. It may be too old to install audit rules; update it, or check the host before trying again."}
		case <-tick.C:
		}
	}
}

// HandleAgentResult records an audit_rules_result message from an agent. The
// reply is keyed by the connection's own api_id, so one agent cannot answer
// for another. For a request marked pending, the mark is taken before the
// reply is stored, so whoever waits on the reply never races the outcome
// record, and the outcome goes to the OutcomeFunc exactly once.
func (s *Service) HandleAgentResult(ctx context.Context, apiID string, raw []byte) {
	var msg struct {
		RequestID string `json:"request_id"`
		OK        bool   `json:"ok"`
		Error     string `json:"error"`
	}
	if err := json.Unmarshal(raw, &msg); err != nil || uuid.Validate(msg.RequestID) != nil {
		return
	}
	result := store.AgentActionResult{OK: msg.OK}
	if !msg.OK {
		result.Error = cleanError(msg.Error)
	}
	req, _ := s.acks.TakeAuditRulesPending(ctx, apiID, msg.RequestID)
	_ = s.acks.SetAuditRulesResult(ctx, apiID, msg.RequestID, result)
	if req != nil && s.outcome != nil {
		s.outcome(ctx, *req, ackResult(result))
	}
}

// cleanError makes agent text safe to store and show: one line, printable,
// bounded.
func cleanError(s string) string {
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return ' '
		}
		if !unicode.IsPrint(r) {
			return -1
		}
		return r
	}, strings.ToValidUTF8(s, ""))
	s = strings.Join(strings.Fields(s), " ")
	if r := []rune(s); len(r) > maxErrorLength {
		s = strings.TrimSpace(string(r[:maxErrorLength])) + "..."
	}
	return s
}

var _ Acks = (*store.IntegrationStatusStore)(nil)

// Package auditrules asks an agent to install PatchMon's built-in auditd rules
// and waits for its answer. The request carries no rules: the agent only ever
// writes the fixed set compiled into it, so the server cannot change what is
// installed.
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
const (
	CodeInstalled    Code = "installed"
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
}

// Service sends install requests.
type Service struct {
	settings Settings
	agents   Sender
	acks     Acks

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

// Request installs the rules on one host whose watchdog is on.
func (s *Service) Request(ctx context.Context, host *models.Host) Result {
	st, err := s.settings.GetSettings(ctx, host.ID)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		return Result{CodeWatchdogOff, "Turn on the security watchdog for this host first"}
	case err != nil:
		return Result{CodeError, "Failed to read the host's security settings"}
	case !st.Enabled:
		return Result{CodeWatchdogOff, "Turn on the security watchdog for this host first"}
	}
	if !s.agents.IsConnected(host.ApiID) {
		return Result{CodeNotConnected, "Agent is not connected"}
	}
	requestID := uuid.NewString()
	if err := s.agents.SendJSON(host.ApiID, map[string]any{
		"type":       "install_audit_rules",
		"request_id": requestID,
	}); err != nil {
		return Result{CodeNotConnected, "Failed to reach the agent"}
	}
	return s.await(ctx, host.ApiID, requestID)
}

func (s *Service) await(ctx context.Context, apiID, requestID string) Result {
	ctx, cancel := context.WithTimeout(ctx, s.ackWait)
	defer cancel()
	tick := time.NewTicker(s.ackPoll)
	defer tick.Stop()
	for {
		ack, err := s.acks.TakeAuditRulesResult(ctx, apiID, requestID)
		if err == nil && ack != nil {
			if ack.OK {
				return Result{CodeInstalled, "Audit rules installed and loaded"}
			}
			if ack.Error == "" {
				return Result{CodeFailed, "The agent could not install the audit rules"}
			}
			return Result{CodeFailed, ack.Error}
		}
		select {
		case <-ctx.Done():
			return Result{CodeNoResponse, "The agent did not answer. It may be too old to install audit rules; update it, or check the host before trying again."}
		case <-tick.C:
		}
	}
}

// HandleAgentResult records an audit_rules_result message from an agent. The
// reply is keyed by the connection's own api_id, so one agent cannot answer
// for another.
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
	_ = s.acks.SetAuditRulesResult(ctx, apiID, msg.RequestID, result)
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

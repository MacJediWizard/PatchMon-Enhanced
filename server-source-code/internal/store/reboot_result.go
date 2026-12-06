package store

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	hostctx "github.com/PatchMon/PatchMon/server-source-code/internal/context"
	"github.com/redis/go-redis/v9"
)

const (
	rebootResultPrefix     = "reboot_result:"
	auditRulesResultPrefix = "audit_rules_result:"
	agentResultTTL         = time.Minute
)

// AgentActionResult is an agent's reply to a one-off request.
type AgentActionResult struct {
	OK    bool   `json:"ok"`
	Error string `json:"error,omitempty"`
}

// RebootResult is an agent's reply to a reboot request.
type RebootResult = AgentActionResult

// SetRebootResult stores an agent's reply for the process waiting on it.
func (s *IntegrationStatusStore) SetRebootResult(ctx context.Context, apiID, requestID string, result RebootResult) error {
	return s.setAgentResult(ctx, rebootResultPrefix, apiID, requestID, result)
}

// TakeRebootResult returns and removes an agent's reply, or nil when there is none yet.
func (s *IntegrationStatusStore) TakeRebootResult(ctx context.Context, apiID, requestID string) (*RebootResult, error) {
	return s.takeAgentResult(ctx, rebootResultPrefix, apiID, requestID)
}

// SetAuditRulesResult stores an agent's reply to an install_audit_rules request.
func (s *IntegrationStatusStore) SetAuditRulesResult(ctx context.Context, apiID, requestID string, result AgentActionResult) error {
	return s.setAgentResult(ctx, auditRulesResultPrefix, apiID, requestID, result)
}

// TakeAuditRulesResult returns and removes an agent's install_audit_rules
// reply, or nil when there is none yet.
func (s *IntegrationStatusStore) TakeAuditRulesResult(ctx context.Context, apiID, requestID string) (*AgentActionResult, error) {
	return s.takeAgentResult(ctx, auditRulesResultPrefix, apiID, requestID)
}

func (s *IntegrationStatusStore) setAgentResult(ctx context.Context, prefix, apiID, requestID string, result AgentActionResult) error {
	rdb := s.rdb.RDB(ctx)
	if rdb == nil {
		return errors.New("redis unavailable")
	}
	b, err := json.Marshal(result)
	if err != nil {
		return err
	}
	return rdb.Set(ctx, hostctx.TenantKey(ctx, prefix+apiID+":"+requestID), b, agentResultTTL).Err()
}

func (s *IntegrationStatusStore) takeAgentResult(ctx context.Context, prefix, apiID, requestID string) (*AgentActionResult, error) {
	rdb := s.rdb.RDB(ctx)
	if rdb == nil {
		return nil, errors.New("redis unavailable")
	}
	val, err := rdb.GetDel(ctx, hostctx.TenantKey(ctx, prefix+apiID+":"+requestID)).Bytes()
	if errors.Is(err, redis.Nil) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out AgentActionResult
	if err := json.Unmarshal(val, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

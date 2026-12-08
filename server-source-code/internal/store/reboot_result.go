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
	rebootResultPrefix      = "reboot_result:"
	auditRulesResultPrefix  = "audit_rules_result:"
	auditRulesPendingPrefix = "audit_rules_pending:"
	agentResultTTL          = time.Minute
	// auditRulesResultTTL keeps an install's reply readable for a status poll
	// that is slow to come back, such as from a background browser tab.
	auditRulesResultTTL = 5 * time.Minute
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
	return s.setAgentResult(ctx, rebootResultPrefix, apiID, requestID, result, agentResultTTL)
}

// TakeRebootResult returns and removes an agent's reply, or nil when there is none yet.
func (s *IntegrationStatusStore) TakeRebootResult(ctx context.Context, apiID, requestID string) (*RebootResult, error) {
	return s.takeAgentResult(ctx, rebootResultPrefix, apiID, requestID)
}

// SetAuditRulesResult stores an agent's reply to an install_audit_rules request.
func (s *IntegrationStatusStore) SetAuditRulesResult(ctx context.Context, apiID, requestID string, result AgentActionResult) error {
	return s.setAgentResult(ctx, auditRulesResultPrefix, apiID, requestID, result, auditRulesResultTTL)
}

// TakeAuditRulesResult returns and removes an agent's install_audit_rules
// reply, or nil when there is none yet.
func (s *IntegrationStatusStore) TakeAuditRulesResult(ctx context.Context, apiID, requestID string) (*AgentActionResult, error) {
	return s.takeAgentResult(ctx, auditRulesResultPrefix, apiID, requestID)
}

// AuditRulesRequest is who asked for an install that runs past the request,
// kept with its pending mark so the outcome can be audited when the agent
// answers, whether or not anyone is still waiting.
type AuditRulesRequest struct {
	HostID    string `json:"host_id"`
	HostName  string `json:"host_name"`
	ActorID   string `json:"actor_id,omitempty"`
	IPAddress string `json:"ip,omitempty"`
	UserAgent string `json:"user_agent,omitempty"`
	RequestID string `json:"request_id,omitempty"` // the HTTP request's id
}

// MarkAuditRulesPending records that an install_audit_rules request is still
// running on the agent, and who asked for it. The mark expires after ttl.
func (s *IntegrationStatusStore) MarkAuditRulesPending(ctx context.Context, apiID, requestID string, req AuditRulesRequest, ttl time.Duration) error {
	rdb := s.rdb.RDB(ctx)
	if rdb == nil {
		return errors.New("redis unavailable")
	}
	b, err := json.Marshal(req)
	if err != nil {
		return err
	}
	return rdb.Set(ctx, hostctx.TenantKey(ctx, auditRulesPendingPrefix+apiID+":"+requestID), b, ttl).Err()
}

// TakeAuditRulesPending returns and removes a request's pending mark, or nil
// when there is none. Only one caller ever gets it, so its outcome is recorded
// once across server processes.
func (s *IntegrationStatusStore) TakeAuditRulesPending(ctx context.Context, apiID, requestID string) (*AuditRulesRequest, error) {
	rdb := s.rdb.RDB(ctx)
	if rdb == nil {
		return nil, errors.New("redis unavailable")
	}
	val, err := rdb.GetDel(ctx, hostctx.TenantKey(ctx, auditRulesPendingPrefix+apiID+":"+requestID)).Bytes()
	if errors.Is(err, redis.Nil) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out AuditRulesRequest
	if err := json.Unmarshal(val, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// AuditRulesPending reports whether a request marked pending has not yet been
// answered by its agent, and has not expired.
func (s *IntegrationStatusStore) AuditRulesPending(ctx context.Context, apiID, requestID string) (bool, error) {
	rdb := s.rdb.RDB(ctx)
	if rdb == nil {
		return false, errors.New("redis unavailable")
	}
	n, err := rdb.Exists(ctx, hostctx.TenantKey(ctx, auditRulesPendingPrefix+apiID+":"+requestID)).Result()
	return n == 1, err
}

func (s *IntegrationStatusStore) setAgentResult(ctx context.Context, prefix, apiID, requestID string, result AgentActionResult, ttl time.Duration) error {
	rdb := s.rdb.RDB(ctx)
	if rdb == nil {
		return errors.New("redis unavailable")
	}
	b, err := json.Marshal(result)
	if err != nil {
		return err
	}
	return rdb.Set(ctx, hostctx.TenantKey(ctx, prefix+apiID+":"+requestID), b, ttl).Err()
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

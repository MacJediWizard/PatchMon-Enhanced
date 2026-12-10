package store

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/PatchMon/PatchMon/server-source-code/internal/database"
	"github.com/PatchMon/PatchMon/server-source-code/internal/db"
	"github.com/PatchMon/PatchMon/server-source-code/internal/pgtime"
	"github.com/jackc/pgx/v5"
)

// AIInsightsStore reads AI Insights history and observations.
type AIInsightsStore struct {
	db database.DBProvider
}

// NewAIInsightsStore creates an AIInsightsStore.
func NewAIInsightsStore(d database.DBProvider) *AIInsightsStore {
	return &AIInsightsStore{db: d}
}

// AIRunView is one AI call as shown in the UI.
type AIRunView struct {
	ID               string          `json:"id"`
	Feature          string          `json:"feature"`
	Status           string          `json:"status"`
	Provider         string          `json:"provider"`
	Model            string          `json:"model"`
	PromptTokens     int             `json:"prompt_tokens"`
	CompletionTokens int             `json:"completion_tokens"`
	SubjectType      *string         `json:"subject_type"`
	SubjectID        *string         `json:"subject_id"`
	Output           json.RawMessage `json:"output"`
	Error            *string         `json:"error"`
	DurationMs       int             `json:"duration_ms"`
	CreatedAt        time.Time       `json:"created_at"`
	// InputDigest is the hash of the facts or ranking the run was given.
	InputDigest string `json:"-"`
}

// AIRunFilter narrows ListRuns. Empty fields match everything.
type AIRunFilter struct {
	Feature, SubjectType, SubjectID, Status string
	Limit                                   int
}

// AI run list limits.
const (
	AIRunsDefaultLimit = 25
	AIRunsMaxLimit     = 200
)

func optString(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

// ListRuns returns AI calls newest first.
func (s *AIInsightsStore) ListRuns(ctx context.Context, f AIRunFilter) ([]AIRunView, error) {
	limit := f.Limit
	if limit <= 0 {
		limit = AIRunsDefaultLimit
	}
	limit = min(limit, AIRunsMaxLimit)
	rows, err := s.db.DB(ctx).Queries.ListAIRuns(ctx, db.ListAIRunsParams{
		Feature: optString(f.Feature), SubjectType: optString(f.SubjectType), SubjectID: optString(f.SubjectID),
		Status: optString(f.Status), RowLimit: int32(limit), //nolint:gosec // limit is at most AIRunsMaxLimit
	})
	if err != nil {
		return nil, err
	}
	out := make([]AIRunView, len(rows))
	for i, r := range rows {
		out[i] = runView(db.AiRun{
			ID: r.ID, Feature: r.Feature, Status: r.Status, Provider: r.Provider, Model: r.Model,
			PromptTokens: r.PromptTokens, CompletionTokens: r.CompletionTokens,
			SubjectType: r.SubjectType, SubjectID: r.SubjectID, Output: r.Output, Error: r.Error,
			DurationMs: r.DurationMs, CreatedAt: r.CreatedAt,
		})
	}
	return out, nil
}

func runView(r db.AiRun) AIRunView {
	v := AIRunView{
		ID: r.ID, Feature: r.Feature, Status: r.Status, Provider: r.Provider, Model: r.Model,
		PromptTokens: int(r.PromptTokens), CompletionTokens: int(r.CompletionTokens),
		SubjectType: r.SubjectType, SubjectID: r.SubjectID, Error: r.Error,
		DurationMs: int(r.DurationMs), CreatedAt: r.CreatedAt.Time, InputDigest: r.InputDigest,
	}
	if len(r.Output) > 0 {
		v.Output = json.RawMessage(r.Output)
	}
	return v
}

// LatestRun returns the newest run of a feature for one subject, or nil.
func (s *AIInsightsStore) LatestRun(ctx context.Context, feature, subjectType, subjectID string) (*AIRunView, error) {
	r, err := s.db.DB(ctx).Queries.GetLatestAIRunForSubject(ctx, db.GetLatestAIRunForSubjectParams{
		Feature: feature, SubjectType: &subjectType, SubjectID: &subjectID,
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	v := runView(r)
	return &v, nil
}

// AIRunTotals is the number of calls and tokens for one feature and status.
type AIRunTotals struct {
	Feature          string `json:"feature"`
	Status           string `json:"status"`
	Runs             int    `json:"runs"`
	PromptTokens     int64  `json:"prompt_tokens"`
	CompletionTokens int64  `json:"completion_tokens"`
}

// RunTotalsSince sums AI calls since a time.
func (s *AIInsightsStore) RunTotalsSince(ctx context.Context, since time.Time) ([]AIRunTotals, error) {
	rows, err := s.db.DB(ctx).Queries.SummarizeAIRunsSince(ctx, pgtime.From(since))
	if err != nil {
		return nil, err
	}
	out := make([]AIRunTotals, len(rows))
	for i, r := range rows {
		out[i] = AIRunTotals{Feature: r.Feature, Status: r.Status, Runs: int(r.Runs), PromptTokens: r.PromptTokens, CompletionTokens: r.CompletionTokens}
	}
	return out, nil
}

// SecurityAIReviewView is one AI observation about a host.
type SecurityAIReviewView struct {
	ID          string     `json:"id"`
	HostID      string     `json:"host_id"`
	HostName    string     `json:"host_name"`
	RunID       string     `json:"run_id"`
	Observation string     `json:"observation"`
	CitedIDs    []string   `json:"cited_ids"`
	CreatedAt   time.Time  `json:"created_at"`
	DismissedAt *time.Time `json:"dismissed_at"`
	DismissedBy *string    `json:"dismissed_by"`
}

// ListReviews returns AI observations newest first; dismissed ones only when
// asked.
func (s *AIInsightsStore) ListReviews(ctx context.Context, includeDismissed bool, limit int) ([]SecurityAIReviewView, error) {
	if limit <= 0 {
		limit = AIRunsDefaultLimit
	}
	limit = min(limit, AIRunsMaxLimit)
	rows, err := s.db.DB(ctx).Queries.ListSecurityAIReviews(ctx, db.ListSecurityAIReviewsParams{
		IncludeDismissed: includeDismissed, RowLimit: int32(limit), //nolint:gosec // limit is at most AIRunsMaxLimit
	})
	if err != nil {
		return nil, err
	}
	out := make([]SecurityAIReviewView, len(rows))
	for i, r := range rows {
		name := r.FriendlyName
		if name == "" && r.Hostname != nil {
			name = *r.Hostname
		}
		cited := r.CitedIds
		if cited == nil {
			cited = []string{}
		}
		out[i] = SecurityAIReviewView{
			ID: r.ID, HostID: r.HostID, HostName: name, RunID: r.RunID, Observation: r.Observation,
			CitedIDs: cited, CreatedAt: r.CreatedAt.Time, DismissedBy: r.DismissedBy,
		}
		if r.DismissedAt.Valid {
			t := r.DismissedAt.Time
			out[i].DismissedAt = &t
		}
	}
	return out, nil
}

// DismissReview hides an observation. It returns false when there is no
// open observation with that id.
func (s *AIInsightsStore) DismissReview(ctx context.Context, id, userID string, now time.Time) (bool, error) {
	n, err := s.db.DB(ctx).Queries.DismissSecurityAIReview(ctx, db.DismissSecurityAIReviewParams{
		Now: pgtime.From(now), UserID: optString(userID), ID: id,
	})
	return n > 0, err
}

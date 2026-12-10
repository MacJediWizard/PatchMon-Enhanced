package insights

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/PatchMon/PatchMon/server-source-code/internal/models"
	"github.com/redis/go-redis/v9"
)

// ErrBudgetSpent means the feature's share of today's token budget is used up.
var ErrBudgetSpent = errors.New("today's AI token budget for this feature is spent")

// Shares of the daily token budget. Triage is time-sensitive and gets the
// most; the brief runs once a day. The four original shares sum to 100; the
// two newer features are added on top only when switched on (see Limit).
var Shares = map[string]int{
	FeatureTriage:        40,
	FeatureCorrelation:   20,
	FeatureReview:        25,
	FeatureBrief:         15,
	FeatureAcceptHint:    10,
	FeaturePatchPriority: 10,
	FeatureConfigExplain: 10,
	FeatureIncidentStory: 10,
	FeatureSecurityAsk:   10,
}

// optInShares are features whose share counts only while they are on, so
// turning them off leaves the original four exactly where they were.
var optInShares = []string{FeatureAcceptHint, FeaturePatchPriority, FeatureConfigExplain, FeatureIncidentStory, FeatureSecurityAsk}

// usageOrder is the fixed order Usage reports features in.
var usageOrder = []string{FeatureTriage, FeatureCorrelation, FeatureReview, FeatureBrief, FeatureAcceptHint, FeaturePatchPriority,
	FeatureConfigExplain, FeatureIncidentStory, FeatureSecurityAsk}

// budgetTTL keeps a day's counters a little past midnight UTC so a call that
// straddles midnight can still settle.
const budgetTTL = 48 * time.Hour

// Limit is daily * share / sum(shares of the features that count). The
// original four always count; accept_hint and patch_priority count when on
// in s (and a feature always counts in its own limit). With both newer
// features off, the four existing features get exactly what they got before.
func Limit(daily int, feature string, s *models.Settings) int64 {
	if daily < 0 {
		daily = 0
	}
	sum := 0
	for f, share := range Shares {
		if !slices.Contains(optInShares, f) || f == feature || optInOn(s, f) {
			sum += share
		}
	}
	if sum == 0 {
		return 0
	}
	return int64(daily) * int64(Shares[feature]) / int64(sum)
}

// optInOn reports whether an opt-in feature's own switch is on. Only the
// switch counts: a share does not move when the provider is down.
func optInOn(s *models.Settings, feature string) bool {
	if s == nil {
		return false
	}
	switch feature {
	case FeatureAcceptHint:
		return s.AiAcceptHintsEnabled
	case FeaturePatchPriority:
		return s.AiPatchPriorityEnabled
	case FeatureConfigExplain:
		return s.AiConfigExplainEnabled
	case FeatureIncidentStory:
		return s.AiIncidentStoryEnabled
	case FeatureSecurityAsk:
		return s.AiSecurityAskEnabled
	}
	return false
}

// Budget counts tokens per feature per UTC day in one Redis hash per context:
// ai:budget:{context}:{YYYYMMDD}.
type Budget struct {
	rdb    redis.Cmdable
	tenant string
	now    func() time.Time
}

// NewBudget returns the budget for one context. tenant is the context's host
// name, or "" for the default context.
func NewBudget(rdb redis.Cmdable, tenant string) *Budget {
	return &Budget{rdb: rdb, tenant: tenant}
}

func (b *Budget) day() time.Time {
	if b.now != nil {
		return b.now().UTC()
	}
	return time.Now().UTC()
}

func (b *Budget) key(t time.Time) string {
	tenant := b.tenant
	if tenant == "" {
		tenant = "default"
	}
	return "ai:budget:" + tenant + ":" + t.Format("20060102")
}

// reserveScript adds ARGV[2] tokens to field ARGV[1] unless that would pass
// ARGV[3]; it returns the new total, or -1 when refused. Check and add happen
// in one step, so two callers cannot both slip under the limit.
var reserveScript = redis.NewScript(`
local cur = tonumber(redis.call('HGET', KEYS[1], ARGV[1]) or '0')
local add = tonumber(ARGV[2])
if cur + add > tonumber(ARGV[3]) then
  return -1
end
local v = redis.call('HINCRBY', KEYS[1], ARGV[1], add)
redis.call('EXPIRE', KEYS[1], tonumber(ARGV[4]))
return v
`)

// Reservation is tokens held for one call until Settle.
type Reservation struct {
	b        *Budget
	key      string
	feature  string
	reserved int
}

// Reserved is how many tokens were held.
func (r *Reservation) Reserved() int {
	if r == nil {
		return 0
	}
	return r.reserved
}

// Reserve holds tokens for one call. It returns ErrBudgetSpent when the
// feature's share would be passed, and any other error when the budget
// cannot be checked; callers must treat both as "do not call".
func (b *Budget) Reserve(ctx context.Context, s *models.Settings, feature string, tokens int) (*Reservation, error) {
	if b == nil || b.rdb == nil {
		return nil, errors.New("no budget store")
	}
	if s == nil {
		return nil, errors.New("no settings")
	}
	limit := Limit(s.AiDailyTokenBudget, feature, s)
	if limit <= 0 {
		return nil, ErrBudgetSpent
	}
	if tokens < 1 {
		tokens = 1
	}
	key := b.key(b.day())
	v, err := reserveScript.Run(ctx, b.rdb, []string{key}, feature, tokens, limit, int(budgetTTL.Seconds())).Int64()
	if err != nil {
		return nil, fmt.Errorf("budget: %w", err)
	}
	if v < 0 {
		return nil, ErrBudgetSpent
	}
	return &Reservation{b: b, key: key, feature: feature, reserved: tokens}, nil
}

// Settle replaces the held amount with what the call really used. It is
// best effort: a failure leaves the cautious reservation in place.
func (r *Reservation) Settle(ctx context.Context, used int) {
	if r == nil || used == r.reserved {
		return
	}
	if used < 0 {
		used = 0
	}
	_ = r.b.rdb.HIncrBy(ctx, r.key, r.feature, int64(used-r.reserved)).Err()
	r.reserved = used
}

// FeatureUsage is one feature's use of today's budget.
type FeatureUsage struct {
	Feature string `json:"feature"`
	Used    int64  `json:"used"`
	Limit   int64  `json:"limit"`
}

// Usage returns today's use per feature, in a fixed order.
func (b *Budget) Usage(ctx context.Context, s *models.Settings) ([]FeatureUsage, error) {
	if b == nil || b.rdb == nil {
		return nil, errors.New("no budget store")
	}
	daily := 0
	if s != nil {
		daily = s.AiDailyTokenBudget
	}
	vals, err := b.rdb.HGetAll(ctx, b.key(b.day())).Result()
	if err != nil {
		return nil, err
	}
	out := make([]FeatureUsage, 0, len(Shares))
	for _, f := range usageOrder {
		var used int64
		if v, ok := vals[f]; ok {
			_, _ = fmt.Sscan(v, &used)
		}
		if used < 0 {
			used = 0
		}
		out = append(out, FeatureUsage{Feature: f, Used: used, Limit: Limit(daily, f, s)})
	}
	return out, nil
}

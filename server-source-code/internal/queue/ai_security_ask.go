package queue

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"slices"
	"strings"

	"github.com/google/uuid"

	"github.com/PatchMon/PatchMon/server-source-code/internal/ai/insights"
	"github.com/PatchMon/PatchMon/server-source-code/internal/database"
	"github.com/PatchMon/PatchMon/server-source-code/internal/security/askcat"
)

// askVersion is the catalogue version in the cache key. Tests change it.
var askVersion = askcat.Version

// askDigest keys a question: the catalogue version, the normalized aliased
// question and the label=id pairs, so a rename or a new host with an old
// name is a new question.
func askDigest(aliased string, mentions []insights.Mention) string {
	pairs := make([]string, 0, len(mentions))
	for _, m := range mentions {
		pairs = append(pairs, m.Label+"="+m.ID)
	}
	slices.Sort(pairs)
	sum := sha256.Sum256([]byte("security_ask|" + askVersion + "|" + askcat.NormalizeQuestion(aliased) + "|" + strings.Join(pairs, ",")))
	return hex.EncodeToString(sum[:])
}

// InterpretQuestion asks the model which catalogue query answers a question.
// It never runs the query. It returns nil only when the feature is off; a
// failure to load names is a failed run, so it is not mistaken for "off".
func (a *AIInsights) InterpretQuestion(ctx context.Context, d *database.DB, tenantHost, question string) *insights.AskInterpretation {
	s, on := a.featureOn(ctx, d, insights.FeatureSecurityAsk)
	if !on {
		return nil
	}
	failed := func(msg string, err error) *insights.AskInterpretation {
		a.log.Warn("ai: "+msg, "error", err)
		r := insights.Run{
			ID: uuid.NewString(), Feature: insights.FeatureSecurityAsk, Status: insights.StatusFailed,
			SubjectType: insights.SubjectSecurityAsk, Error: msg, CreatedAt: a.now(),
		}
		saveRun(context.WithoutCancel(ctx), d.Queries, r, a.log)
		return &insights.AskInterpretation{Run: &r}
	}
	names, err := hostNames(ctx, d.Queries)
	if err != nil {
		return failed("ask host names failed", err)
	}
	grows, err := d.Queries.ListHostGroupsForAliasing(ctx)
	if err != nil {
		return failed("ask group names failed", err)
	}
	groups := make([]insights.GroupName, len(grows))
	for i, g := range grows {
		groups[i] = insights.GroupName{ID: g.ID, Name: g.Name}
	}
	al := insights.NewAliaserWithGroups(names, groups)
	aliased := al.Question(strings.TrimSpace(question))
	mentions := al.Mentions()
	digest := askDigest(aliased, mentions)
	if r := cachedRun(ctx, d, insights.FeatureSecurityAsk, insights.SubjectSecurityAsk, digest[:32], digest); r != nil && askCacheValid(ctx, d, r) {
		return &insights.AskInterpretation{Run: r, Cached: true, Mentions: mentions}
	}
	r := a.engine(tenantHost).InterpretQuestion(ctx, s, aliased, al, digest)
	saveRunDigest(context.WithoutCancel(ctx), d.Queries, r, digest, a.log)
	return &insights.AskInterpretation{Run: &r, Mentions: mentions}
}

// askCacheValid checks a cached pick again: a null pick stays valid; a query
// must still validate and its host or group must still exist.
func askCacheValid(ctx context.Context, d *database.DB, r *insights.Run) bool {
	if r.Output == nil {
		return false
	}
	q := r.Output.Query
	if q == nil {
		return true
	}
	p, err := askcat.ValidatePick(q.QueryID, q.Params)
	if err != nil {
		return false
	}
	if host, _ := p["host"].(string); host != "" {
		rows, err := d.Queries.AskHostsExist(ctx, []string{host})
		if err != nil || len(rows) == 0 {
			return false
		}
	}
	if group, _ := p["group"].(string); group != "" {
		rows, err := d.Queries.AskGroupsExist(ctx, []string{group})
		if err != nil || len(rows) == 0 {
			return false
		}
	}
	return true
}

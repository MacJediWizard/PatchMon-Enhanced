// Package insights runs the read-only AI Insights features: triage of a new
// security alert, the daily security brief, naming an incident shared by
// several hosts, the nightly review of learned hosts, a hint next to Accept
// on a new connection or listening port, and a note on which pending updates
// to install first, and picking one saved security query for a question
// (security_ask; the pick is only shown, and a person runs it).
//
// It only reads plain input structs and returns a Run for the caller to store.
// It must never import the database, store, queue or agent packages (see
// TestImportBan): AI output can describe and suggest, but nothing here can
// act on a host or change data. It may import the pure askcat catalogue,
// which describes queries but cannot run them.
//
// Every call goes through the same steps: check the feature is on, reserve
// tokens from the daily budget (refused when the budget is spent or cannot be
// checked), replace host names, addresses and user names with labels, call
// the model, keep only reply items that cite ids from the data, and put the
// real names back.
package insights

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/PatchMon/PatchMon/server-source-code/internal/ai"
	"github.com/PatchMon/PatchMon/server-source-code/internal/models"
	"github.com/google/uuid"
)

// Features, as stored in ai_runs.feature.
const (
	FeatureTriage      = "triage"
	FeatureBrief       = "brief"
	FeatureCorrelation = "correlation"
	FeatureReview      = "review"
	// FeatureAcceptHint is a one-sentence hint shown next to Accept. It never
	// accepts anything; a person still clicks.
	FeatureAcceptHint = "accept_hint"
	// FeaturePatchPriority explains the deterministic patch ranking.
	FeaturePatchPriority = "patch_priority"
	// FeatureConfigExplain explains one captured config change.
	FeatureConfigExplain = "config_explain"
	// FeatureIncidentStory narrates an incident's deterministic timeline.
	FeatureIncidentStory = "incident_story"
	// FeatureSecurityAsk maps a question to one saved query. It only picks;
	// a person clicks Run and the server runs the query.
	FeatureSecurityAsk = "security_ask"
)

// Verdicts an accept hint may give.
const (
	VerdictExpected    = "likely_expected"
	VerdictInvestigate = "investigate"
)

// Run statuses, as stored in ai_runs.status.
const (
	StatusOK       = "ok"       // the reply passed validation and is used
	StatusDropped  = "dropped"  // the reply failed validation; nothing is shown
	StatusFailed   = "failed"   // provider error or timeout
	StatusBudget   = "budget"   // the daily budget is spent or could not be checked; not called
	StatusDisabled = "disabled" // the feature is off; not called
)

// Subject types, as stored in ai_runs.subject_type.
const (
	SubjectHost     = "host"
	SubjectIncident = "security_incident"
	SubjectReport   = "scheduled_report"
	SubjectBrief    = "brief"
	SubjectEvent    = "security_event"
	// SubjectSecurityAsk runs are keyed by the question digest's first 32 hex.
	SubjectSecurityAsk = "security_ask"
)

// DefaultCallTimeout bounds one model call. The queue task timeout must be
// longer.
const DefaultCallTimeout = 60 * time.Second

// Generator is the model call. *ai.Service satisfies it.
type Generator interface {
	Generate(ctx context.Context, s *models.Settings, req ai.Request) (ai.Result, error)
}

// Item is one statement in a reply, with the data ids that back it.
type Item struct {
	Text     string   `json:"text"`
	CitedIDs []string `json:"cited_ids"`
}

// Output is a validated reply. Title is set only for incident naming and
// Verdict only for accept hints. Downgraded and ModelVerdict are set by the
// engine when the facts cap the model's verdict, never by the model.
type Output struct {
	Title        string `json:"title,omitempty"`
	Verdict      string `json:"verdict,omitempty"`
	Downgraded   bool   `json:"downgraded,omitempty"`
	ModelVerdict string `json:"model_verdict,omitempty"`
	Items        []Item `json:"items"`
	// Query is set only for security_ask: the validated pick. A nil Query
	// on an ok run means no query fits the question.
	Query *QueryPick `json:"query,omitempty"`
}

// Run is the record of one feature call, for the caller to store in ai_runs.
type Run struct {
	ID               string
	Feature          string
	Status           string
	Provider         string
	Model            string
	PromptTokens     int
	CompletionTokens int
	SubjectType      string
	SubjectID        string
	Output           *Output // nil unless Status is StatusOK
	Error            string
	Duration         time.Duration
	CreatedAt        time.Time
}

// OutputJSON returns the output for the ai_runs.output column, or nil.
func (r Run) OutputJSON() []byte {
	if r.Output == nil {
		return nil
	}
	b, err := json.Marshal(r.Output)
	if err != nil {
		return nil
	}
	return b
}

// Enabled reports whether a feature may call the model: the AI provider is
// on and configured, AI Insights is on, and the feature's own switch is on.
func Enabled(s *models.Settings, feature string) bool {
	if s == nil || !s.AiEnabled || !s.AiInsightsEnabled || !ai.Configured(s) {
		return false
	}
	switch feature {
	case FeatureTriage:
		return s.AiTriageEnabled
	case FeatureBrief:
		return s.AiBriefEnabled
	case FeatureCorrelation:
		return s.AiCorrelationEnabled
	case FeatureReview:
		return s.AiReviewEnabled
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

// Engine runs features. Gen and Budget are required.
type Engine struct {
	Gen         Generator
	Budget      *Budget
	Now         func() time.Time // defaults to time.Now
	CallTimeout time.Duration    // defaults to DefaultCallTimeout
}

func (e *Engine) now() time.Time {
	if e.Now != nil {
		return e.Now().UTC()
	}
	return time.Now().UTC()
}

// spec is one feature call before it is sent.
type spec struct {
	feature     string
	subjectType string
	subjectID   string
	system      string
	data        any   // marshalled into the user message
	rules       Rules // how the reply is checked
	maxTokens   int
	post        func(*Output) // runs on a valid reply before names are restored
	// parse, when set, replaces ValidateWith. Its error text is stored as
	// the dropped reason, so it must be fixed text, never the reply.
	parse func(reply string) (*Output, error)
}

// userMessage wraps the data so the model can tell it apart from the
// instructions. json.Marshal escapes < and >, so nothing in the data can
// close the <data> tag.
func userMessage(data any) (string, error) {
	b, err := json.Marshal(data)
	if err != nil {
		return "", err
	}
	return "<data>\n" + string(b) + "\n</data>\nReply with the JSON object only.", nil
}

// estimateTokens is a cautious guess at a request's cost, reserved before
// the call and corrected afterwards with the provider's real counts.
func estimateTokens(system, user string, maxTokens int) int {
	return (len(system)+len(user))/3 + maxTokens
}

func (e *Engine) run(ctx context.Context, s *models.Settings, sp spec, al *Aliaser) Run {
	start := e.now()
	r := Run{
		ID: uuid.NewString(), Feature: sp.feature, SubjectType: sp.subjectType, SubjectID: sp.subjectID,
		CreatedAt: start,
	}
	finish := func(status, errMsg string) Run {
		r.Status, r.Error = status, errMsg
		r.Duration = e.now().Sub(start)
		return r
	}
	if !Enabled(s, sp.feature) {
		return finish(StatusDisabled, "")
	}
	if e.Gen == nil {
		return finish(StatusFailed, "no AI provider")
	}
	user, err := userMessage(sp.data)
	if err != nil {
		return finish(StatusFailed, "could not build the request: "+err.Error())
	}
	res, err := e.Budget.Reserve(ctx, s, sp.feature, estimateTokens(sp.system, user, ai.EffectiveMaxTokens(s, sp.maxTokens)))
	if err != nil {
		if errors.Is(err, ErrBudgetSpent) {
			return finish(StatusBudget, err.Error())
		}
		// Fail closed: a budget that cannot be checked is not spent past.
		return finish(StatusBudget, "budget could not be checked: "+err.Error())
	}

	timeout := e.CallTimeout
	if timeout <= 0 {
		timeout = DefaultCallTimeout
	}
	cctx, cancel := context.WithTimeout(ctx, timeout)
	out, genErr := e.Gen.Generate(cctx, s, ai.Request{
		System: sp.system, User: user, MaxTokens: sp.maxTokens, Temperature: 0.2,
	})
	cancel()
	r.Provider, r.Model = out.Provider, out.Model
	r.PromptTokens, r.CompletionTokens = out.PromptTokens, out.CompletionTokens
	// Charge what the provider reported; a provider that reports nothing is
	// charged the estimate so a silent provider cannot run unbounded.
	used := out.PromptTokens + out.CompletionTokens
	if used == 0 && genErr == nil {
		used = res.Reserved()
	}
	res.Settle(ctx, used)

	if genErr != nil {
		return finish(StatusFailed, clipError(genErr))
	}
	var o *Output
	if sp.parse != nil {
		var perr error
		if o, perr = sp.parse(out.Text); perr != nil {
			return finish(StatusDropped, perr.Error())
		}
	} else {
		var reason string
		if o, reason = ValidateWith(out.Text, sp.rules); o == nil {
			return finish(StatusDropped, reason)
		}
	}
	if sp.post != nil {
		sp.post(o)
	}
	if al != nil {
		o.Title = al.Restore(o.Title)
		for i := range o.Items {
			o.Items[i].Text = al.Restore(o.Items[i].Text)
		}
	}
	r.Output = o
	return finish(StatusOK, "")
}

// clipError keeps a provider error short enough to store and show.
func clipError(err error) string {
	msg := err.Error()
	if errors.Is(err, context.DeadlineExceeded) {
		return "the AI provider did not answer in time"
	}
	const max = 300
	if len(msg) > max {
		return fmt.Sprintf("%s…", msg[:max])
	}
	return msg
}

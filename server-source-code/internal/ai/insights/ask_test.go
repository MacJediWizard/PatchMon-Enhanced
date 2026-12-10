package insights

import (
	"context"
	"encoding/json"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/PatchMon/PatchMon/server-source-code/internal/models"
)

// TestImportBan (insights_test.go) also covers ask.go: it imports
// internal/security/askcat, which is stdlib only and allowed.

func askSettings() *models.Settings {
	s := settings()
	s.AiSecurityAskEnabled = true
	return s
}

func askAliaser() *Aliaser {
	return NewAliaserWithGroups(
		[]HostName{{ID: "h1", FriendlyName: "web1"}, {ID: "h2", FriendlyName: "db1"}},
		[]GroupName{{ID: "g1", Name: "Production"}},
	)
}

// ask runs one interpretation with a fake reply and returns the run.
func ask(t *testing.T, a *Aliaser, question, reply string) (Run, *fakeGen) {
	t.Helper()
	g := &fakeGen{reply: reply}
	e, _ := engine(t, g)
	q := a.Question(question)
	return e.InterpretQuestion(context.Background(), askSettings(), q, a, "abcdef0123456789abcdef0123456789ffff"), g
}

func TestAskUnknownQueryIDRejected(t *testing.T) {
	r, _ := ask(t, askAliaser(), "drop everything", `{"query_id":"drop_hosts","params":{}}`)
	if r.Status != StatusDropped || r.Output != nil || r.Error != "unknown query" {
		t.Fatalf("%#v", r)
	}
	if r.SubjectID != "abcdef0123456789abcdef0123456789" || r.SubjectType != SubjectSecurityAsk {
		t.Errorf("subject %s %s", r.SubjectType, r.SubjectID)
	}
}

func TestAskInvalidParamsRejected(t *testing.T) {
	for _, reply := range []string{
		`{"query_id":"listeners_on_port","params":{"port":70000}}`,
		`{"query_id":"listeners_on_port","params":{"port":22,"scope":"internet"}}`,
		`{"query_id":"listeners_on_port","params":{"port":22},"note":"x"}`,
		`{"query_id":"listeners_on_port","params":{"port":22.5}}`,
		`{"query_id":"listeners_on_port","params":{"port":"22"}}`,
		`{"query_id":"pending_package","params":{"package":"nginx'; DROP TABLE hosts;--"}}`,
		`{"query_id":"listeners_on_port","params":{"port":22,"sql":"x"}}`,
		`{"query_id":"listeners_on_port","params":{"port":[22]}}`,
		`{"query_id":null,"params":{"port":22}}`,
		`not json at all`,
	} {
		r, _ := ask(t, askAliaser(), "which hosts listen on 22", reply)
		if r.Status != StatusDropped || r.Output != nil {
			t.Errorf("%s: %s %#v", reply, r.Status, r.Output)
		}
		if strings.Contains(r.Error, "DROP") || strings.Contains(r.Error, "sql") || strings.Contains(r.Error, "internet") {
			t.Errorf("reason echoes model text: %q", r.Error)
		}
	}
}

func TestAskInventedLabelRejected(t *testing.T) {
	for _, reply := range []string{
		`{"query_id":"events_open","params":{"host":"host_07"}}`,
		`{"query_id":"events_open","params":{"host":"h1"}}`,
		`{"query_id":"events_open","params":{"group":"group_09"}}`,
		`{"query_id":"peers_to_address","params":{"address":"10.1.2.3"}}`,
		`{"query_id":"peers_to_address","params":{"address":"ip_05"}}`,
	} {
		r, _ := ask(t, askAliaser(), "is web1 talking to 10.0.0.5", reply)
		if r.Status != StatusDropped || r.Output != nil {
			t.Errorf("%s: %s", reply, r.Status)
		}
	}
}

// Every host and group has a label up front, so a real label the question
// never used must not scope the query or be put back into text.
func TestAskUnmentionedRealLabelRejected(t *testing.T) {
	for _, reply := range []string{
		`{"query_id":"events_open","params":{"host":"host_02"}}`,
		`{"query_id":"events_open","params":{"host":"host_01"}}`,
		`{"query_id":"events_open","params":{"group":"group_01"}}`,
	} {
		r, _ := ask(t, askAliaser(), "which hosts listen on port 22", reply)
		if r.Status != StatusDropped || r.Output != nil {
			t.Errorf("%s: %s %v", reply, r.Status, r.Output)
		}
	}
	// The mentioned host is accepted; the other real one is not.
	r, _ := ask(t, askAliaser(), "open alerts on web1", `{"query_id":"events_open","params":{"host":"host_01"}}`)
	if r.Status != StatusOK || r.Output.Query.Params["host"] != "h1" {
		t.Fatalf("%s %q %v", r.Status, r.Error, r.Output)
	}
	r, _ = ask(t, askAliaser(), "open alerts on web1", `{"query_id":"events_open","params":{"host":"host_02"}}`)
	if r.Status != StatusDropped {
		t.Fatalf("unmentioned host_02 accepted: %s %v", r.Status, r.Output)
	}
	// Text kinds keep an unmentioned label as typed rather than a real name.
	a := askAliaser()
	a.Question("which hosts run nginx")
	if got := a.UnaliasText("host_02-group_01"); got != "host_02-group_01" {
		t.Fatalf("unaliased unmentioned labels: %q", got)
	}
}

func TestAskLabelsDeAliasedAndRevalidated(t *testing.T) {
	a := askAliaser()
	r, g := ask(t, a, "is web1 listening on 22 from 10.0.0.5",
		`{"query_id":"peers_to_address","params":{"address":"ip_01","host":"host_01"}}`)
	if len(g.calls) != 1 {
		t.Fatalf("calls %d", len(g.calls))
	}
	sent := g.calls[0].User
	if !strings.Contains(sent, "host_01") || !strings.Contains(sent, "ip_01") || strings.Contains(sent, "web1") || strings.Contains(sent, "10.0.0.5") {
		t.Fatalf("provider saw %s", sent)
	}
	if r.Status != StatusOK || r.Output == nil || r.Output.Query == nil {
		t.Fatalf("%#v", r)
	}
	p := r.Output.Query.Params
	if r.Output.Query.QueryID != "peers_to_address" || p["host"] != "h1" || p["address"] != "10.0.0.5" {
		t.Fatalf("params %v", p)
	}
	// A de-aliased value that fails askcat.Validate drops the run: the label
	// is fine but /4 is not an allowed prefix.
	r, _ = ask(t, askAliaser(), "who talks to 10.0.0.5", `{"query_id":"peers_to_address","params":{"address":"ip_01/4"}}`)
	if r.Status != StatusDropped || r.Error != "invalid parameter address" {
		t.Fatalf("%s %q", r.Status, r.Error)
	}
}

func TestAskHostNamedLikeService(t *testing.T) {
	a := NewAliaser([]HostName{{ID: "hn", FriendlyName: "nginx"}})
	r, g := ask(t, a, "which hosts run nginx", `{"query_id":"listeners_by_program","params":{"program":"host_01"}}`)
	if strings.Contains(g.calls[0].User, "nginx") || !strings.Contains(g.calls[0].User, "host_01") {
		t.Fatalf("provider saw %s", g.calls[0].User)
	}
	if r.Status != StatusOK || r.Output.Query.Params["program"] != "nginx" {
		t.Fatalf("%#v %v", r, r.Output)
	}
	a = NewAliaser([]HostName{{ID: "hn", FriendlyName: "nginx"}})
	r, _ = ask(t, a, "what changed in /etc/nginx/nginx.conf",
		`{"query_id":"config_changes_to_path","params":{"path":"/etc/host_01/host_01.conf"}}`)
	if r.Status != StatusOK || r.Output.Query.Params["path"] != "/etc/nginx/nginx.conf" {
		t.Fatalf("%s %q %v", r.Status, r.Error, r.Output)
	}
}

func TestAskHomePathUserUnaliased(t *testing.T) {
	a := askAliaser()
	r, g := ask(t, a, "what changed in /home/alice/.ssh", `{"query_id":"config_changes_to_path","params":{"path":"/home/user_01/.ssh*"}}`)
	if strings.Contains(g.calls[0].User, "alice") {
		t.Fatalf("provider saw %s", g.calls[0].User)
	}
	if r.Status != StatusOK || r.Output.Query.Params["path"] != "/home/alice/.ssh*" {
		t.Fatalf("%s %q %v", r.Status, r.Error, r.Output)
	}
}

func TestAskQuestionKeepsPathCase(t *testing.T) {
	_, g := ask(t, askAliaser(), "what changed in /etc/X11", `{"query_id":null}`)
	if !strings.Contains(g.calls[0].User, "/etc/X11") {
		t.Fatalf("provider saw %s", g.calls[0].User)
	}
}

func TestAskNullPickIsNotMapped(t *testing.T) {
	r, _ := ask(t, askAliaser(), "what is the weather", `{"query_id": null}`)
	if r.Status != StatusOK || r.Output == nil || r.Output.Query != nil {
		t.Fatalf("%#v", r)
	}
	b := string(r.OutputJSON())
	if !strings.Contains(b, `"items":[]`) || strings.Contains(b, "query") {
		t.Fatalf("output %s", b)
	}
}

func TestAskDataHasOnlyCatalogueAndQuestion(t *testing.T) {
	_, g := ask(t, askAliaser(), "which hosts listen on 22", `{"query_id":null}`)
	u := g.calls[0].User
	i, j := strings.Index(u, "{"), strings.LastIndex(u, "}")
	if i < 0 || j < i {
		t.Fatalf("no data in %s", u)
	}
	var m map[string]json.RawMessage
	if err := json.Unmarshal([]byte(u[i:j+1]), &m); err != nil {
		t.Fatalf("data: %v", err)
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	if !slices.Equal(keys, []string{"catalogue", "catalogue_version", "question"}) {
		t.Fatalf("keys %v", keys)
	}
	if g.calls[0].System != askSystem {
		t.Error("system prompt")
	}
}

func TestAskDisabledAndBudget(t *testing.T) {
	ctx := context.Background()
	g := &fakeGen{reply: `{"query_id":null}`}
	e, _ := engine(t, g)
	s := askSettings()
	s.AiSecurityAskEnabled = false
	if r := e.InterpretQuestion(ctx, s, "q", askAliaser(), "d"); r.Status != StatusDisabled {
		t.Errorf("off: %s", r.Status)
	}
	s = askSettings()
	s.AiInsightsEnabled = false
	if r := e.InterpretQuestion(ctx, s, "q", askAliaser(), "d"); r.Status != StatusDisabled {
		t.Errorf("insights off: %s", r.Status)
	}
	s = askSettings()
	s.AiDailyTokenBudget = 100
	if r := e.InterpretQuestion(ctx, s, "q", askAliaser(), "d"); r.Status != StatusBudget {
		t.Errorf("budget: %s", r.Status)
	}
	if len(g.calls) != 0 {
		t.Fatalf("generate called %d times", len(g.calls))
	}
}

func TestAskReservesEffectiveMaxTokens(t *testing.T) {
	ctx := context.Background()
	day := "ai:budget:default:" + time.Now().UTC().Format("20060102")
	charged := func(provider, model string) int {
		g := &fakeGen{reply: `{"query_id":null}`} // reports no usage: charged the reservation
		e, mr := engine(t, g)
		s := askSettings()
		s.AiProvider = provider
		s.AiModel = str(model)
		s.AiDailyTokenBudget = 10_000_000
		if r := e.InterpretQuestion(ctx, s, "which hosts listen on 22", askAliaser(), "d"); r.Status != StatusOK {
			t.Fatalf("%s: %s %q", provider, r.Status, r.Error)
		}
		n, _ := strconv.Atoi(mr.HGet(day, FeatureSecurityAsk))
		return n
	}
	small, big := charged("openai", "m"), charged("anthropic", "claude-opus-5-5")
	if big < 16000 || small >= 16000 {
		t.Fatalf("reserved %d (openai) and %d (anthropic min 16000)", small, big)
	}
}

func TestQuestionAliasesEmailsDomainsGroups(t *testing.T) {
	a := askAliaser()
	q := a.Question("did bob@acme-corp.com change Production or web1 from 10.0.0.5 via mail.acme-corp.com")
	for _, leak := range []string{"bob@", "acme-corp", "Production", "web1", "10.0.0.5"} {
		if strings.Contains(q, leak) {
			t.Errorf("%q leaks %q", q, leak)
		}
	}
	if !strings.Contains(q, "group_01") || !strings.Contains(q, "host_01") || !strings.Contains(q, "ip_01") {
		t.Errorf("labels missing: %q", q)
	}
	if got := a.Restore(q); !strings.Contains(got, "Production") || !strings.Contains(got, "web1") {
		t.Errorf("restore %q", got)
	}
}

func TestAliasMentions(t *testing.T) {
	a := askAliaser()
	a.Question("is web1 in Production talking to 10.0.0.5, and is host_99 real")
	got := a.Mentions()
	want := []Mention{
		{Kind: "host", Label: "host_01", ID: "h1", Name: "web1"},
		{Kind: "group", Label: "group_01", ID: "g1", Name: "Production"},
		{Kind: "ip", Label: "ip_01", ID: "10.0.0.5", Name: "10.0.0.5"},
	}
	if !slices.Equal(got, want) {
		t.Fatalf("mentions %#v", got)
	}
	if _, ok := a.HostID("host_99"); ok {
		t.Error("a raw label maps to a host")
	}
	if NewAliaser(nil).Mentions() == nil {
		t.Error("mentions must be an empty list, not nil")
	}
}

func TestBudgetSharesIncludeSecurityAsk(t *testing.T) {
	if !slices.Contains(optInShares, FeatureSecurityAsk) || Shares[FeatureSecurityAsk] != 10 {
		t.Fatal("security_ask share")
	}
	if len(usageOrder) != 9 || usageOrder[8] != FeatureSecurityAsk {
		t.Fatalf("usage order %v", usageOrder)
	}
	const daily = 200_000
	off, on := settings(), askSettings()
	if Limit(daily, FeatureTriage, off) != 80_000 {
		t.Error("an off opt-in feature must not shrink triage")
	}
	if Limit(daily, FeatureTriage, on) >= 80_000 {
		t.Error("an on opt-in feature must count")
	}
	if Enabled(off, FeatureSecurityAsk) || !Enabled(on, FeatureSecurityAsk) {
		t.Error("enabled")
	}
}

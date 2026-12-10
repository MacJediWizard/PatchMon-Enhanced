package insights

import (
	"context"
	"slices"
	"strconv"
	"strings"
	"testing"
)

func storyInput() StoryInput {
	ev := func(id, host, typ string, off int, member bool) StoryEvent {
		return StoryEvent{
			Event:  Event{ID: id, HostID: host, Type: typ, Severity: "warning", Evidence: map[string]any{"path": "/etc/cron.d/x"}},
			HostID: host, Stage: "persistence", Member: member, OffsetMin: off,
		}
	}
	return StoryInput{
		IncidentID: "inc-1", Kind: "source_ip", Indicator: "203.0.113.9", HostIDs: []string{"h1", "h2"},
		Events: []StoryEvent{
			ev("e1", "h1", "brute_force", 0, true),
			ev("e2", "h1", "new_auth_source", 5, true),
			ev("e3", "h2", "config_drift", 9, false),
		},
		Patterns: []StoryPattern{{ID: "pattern:failed_then_login:1", Code: "failed_then_login", EventIDs: []string{"e1", "e2"}}},
	}
}

func runStory(t *testing.T, reply string, in StoryInput) (Run, *fakeGen) {
	t.Helper()
	g := &fakeGen{reply: reply}
	e, _ := engine(t, g)
	return e.IncidentStory(context.Background(), newFeatureSettings(), in, testAliaser()), g
}

func TestIncidentStoryDisabledByDefault(t *testing.T) {
	g := &fakeGen{}
	e, _ := engine(t, g)
	r := e.IncidentStory(context.Background(), hintSettings(), storyInput(), testAliaser())
	if r.Status != StatusDisabled || len(g.calls) != 0 || r.Feature != FeatureIncidentStory || r.SubjectType != SubjectIncident ||
		r.SubjectID != "inc-1" {
		t.Fatalf("%#v", r)
	}
}

func TestIncidentStoryCitesOnlyInputEvents(t *testing.T) {
	r, g := runStory(t, `{"items":[
		{"text":"Failed logins.","cited_ids":["e1"]},
		{"text":"Invented.","cited_ids":["e99"]}]}`, storyInput())
	if r.Status != StatusOK || len(r.Output.Items) != 1 || r.Output.Items[0].CitedIDs[0] != "e1" {
		t.Fatalf("%#v %#v", r, r.Output)
	}
	if g.calls[0].MaxTokens != 900 || !strings.HasSuffix(incidentStorySystem, replyFormat) {
		t.Error("story request shape")
	}
	if !strings.Contains(g.calls[0].User, `"t":"+9m"`) || strings.Contains(g.calls[0].User, "2026-") {
		t.Errorf("times must be offsets only: %s", g.calls[0].User)
	}
}

func TestIncidentStoryUnlistedPatternStrippedItemKept(t *testing.T) {
	r, _ := runStory(t, `{"items":[{"text":"Lateral movement.","cited_ids":["pattern:lateral:1","e3"]}]}`, storyInput())
	if r.Status != StatusOK || !slices.Equal(r.Output.Items[0].CitedIDs, []string{"e3"}) {
		t.Fatalf("%#v %#v", r, r.Output)
	}
}

func TestIncidentStoryPatternOnlyItemDropped(t *testing.T) {
	r, _ := runStory(t, `{"items":[
		{"text":"Pattern only.","cited_ids":["pattern:failed_then_login:1"]},
		{"text":"Real.","cited_ids":["e1","e2","pattern:failed_then_login:1"]}]}`, storyInput())
	if r.Status != StatusOK || len(r.Output.Items) != 1 ||
		!slices.Equal(r.Output.Items[0].CitedIDs, []string{"e1", "e2", "pattern:failed_then_login:1"}) {
		t.Fatalf("%#v", r.Output)
	}
}

func TestIncidentStoryPatternWithoutItsEventStripped(t *testing.T) {
	in := storyInput()
	in.Patterns = append(in.Patterns, StoryPattern{ID: "pattern:same_change_multi_host:1", Code: "same_change_multi_host", EventIDs: []string{"e3"}})
	r, _ := runStory(t, `{"items":[
		{"text":"Change.","cited_ids":["e1","pattern:same_change_multi_host:1"]},
		{"text":"Two.","cited_ids":["e3","pattern:same_change_multi_host:1","pattern:failed_then_login:1"]}]}`, in)
	if !slices.Equal(r.Output.Items[0].CitedIDs, []string{"e1"}) {
		t.Errorf("pattern kept without its event: %v", r.Output.Items[0].CitedIDs)
	}
	if !slices.Equal(r.Output.Items[1].CitedIDs, []string{"e3", "pattern:same_change_multi_host:1"}) {
		t.Errorf("at most one matching pattern: %v", r.Output.Items[1].CitedIDs)
	}
}

func TestIncidentStoryItemsSortedByTime(t *testing.T) {
	r, _ := runStory(t, `{"items":[
		{"text":"Last.","cited_ids":["e3"]},
		{"text":"First.","cited_ids":["e2","e1"]},
		{"text":"Middle.","cited_ids":["e2"]}]}`, storyInput())
	var got []string
	for _, it := range r.Output.Items {
		got = append(got, it.Text)
	}
	if !slices.Equal(got, []string{"First.", "Middle.", "Last."}) {
		t.Fatalf("%v", got)
	}
}

func TestIncidentStoryCapsEventsMembersFirst(t *testing.T) {
	in := storyInput()
	in.Events = nil
	for i := range 60 {
		in.Events = append(in.Events, StoryEvent{
			Event: Event{ID: "n" + strconv.Itoa(i), Type: "new_listener"}, HostID: "h1", OffsetMin: i, Member: false,
		})
	}
	in.Events[50].Member = true
	in.Events[50].Event.ID = "m50"
	in.Patterns = nil
	_, g := runStory(t, `{"items":[{"text":"x","cited_ids":["m50"]}]}`, in)
	u := g.calls[0].User
	if !strings.Contains(u, `"m50"`) || strings.Contains(u, `"id":"n0"`) || !strings.Contains(u, `"id":"n59"`) ||
		!strings.Contains(u, `"truncated":true`) {
		t.Fatalf("members first, then nearest in time: %s", u)
	}
	if n := strings.Count(u, `"stage"`); n != maxStoryEvents {
		t.Errorf("%d events sent", n)
	}
	// Sent in time order.
	if strings.Index(u, `"id":"n30"`) > strings.Index(u, `"id":"m50"`) {
		t.Error("not in time order")
	}
}

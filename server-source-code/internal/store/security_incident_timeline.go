package store

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math/bits"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/PatchMon/PatchMon/server-source-code/internal/db"
	"github.com/PatchMon/PatchMon/server-source-code/internal/pgtime"
	"github.com/PatchMon/PatchMon/server-source-code/internal/security"
	"github.com/jackc/pgx/v5"
)

// Timeline limits. The window pads the incident by the correlation window
// on both sides.
const (
	timelineMaxEvents   = 200
	IncidentTimelinePad = IncidentWindow
)

// SecurityTimelineEntry is one event, or one folded group of brute-force
// events, on an incident's timeline.
type SecurityTimelineEntry struct {
	EventID    string          `json:"event_id"`
	HostID     string          `json:"host_id"`
	HostName   string          `json:"host_name"`
	Type       string          `json:"type"`
	Severity   string          `json:"severity"`
	Stage      string          `json:"stage"`
	StageLabel string          `json:"stage_label"`
	Member     bool            `json:"member"`
	Evidence   json.RawMessage `json:"evidence"`
	// At is the time used for ordering and patterns.
	At time.Time `json:"at"`
	// Ongoing: the event began before the window, so At is the window start.
	Ongoing    bool       `json:"ongoing"`
	FirstSeen  time.Time  `json:"first_seen"`
	LastSeen   time.Time  `json:"last_seen"`
	Count      int32      `json:"count"`
	ResolvedAt *time.Time `json:"resolved_at"`
	// Folded is the number of brute_force events in a folded row; EventID is
	// "" then and Count is the attempts.
	Folded int `json:"folded"`
}

// SecurityTimelinePattern is a sequence PatchMon's fixed rules found.
type SecurityTimelinePattern struct {
	ID       string   `json:"id"`
	Code     string   `json:"code"`
	Label    string   `json:"label"`
	HostID   string   `json:"host_id"`
	HostName string   `json:"host_name"`
	EventIDs []string `json:"event_ids"`
}

// SecurityIncidentTimeline is an incident's events in order, with stages and
// patterns. Everything here is deterministic.
type SecurityIncidentTimeline struct {
	Incident    SecurityIncident          `json:"incident"`
	WindowStart time.Time                 `json:"window_start"`
	WindowEnd   time.Time                 `json:"window_end"`
	Entries     []SecurityTimelineEntry   `json:"entries"`
	Patterns    []SecurityTimelinePattern `json:"patterns"`
	Stages      map[string]int            `json:"stages"`
	Truncated   bool                      `json:"truncated"`
	Digest      string                    `json:"digest"`
}

// IncidentTimeline builds the timeline for incident id.
func (s *SecurityStore) IncidentTimeline(ctx context.Context, id string, now time.Time) (*SecurityIncidentTimeline, error) {
	q := s.db.DB(ctx).Queries
	inc, err := q.GetSecurityIncident(ctx, id)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrSecurityNotFound
	}
	if err != nil {
		return nil, err
	}
	members, hosts := nonNilStrings(inc.EventIds), nonNilStrings(inc.HostIds)
	start := inc.FirstSeen.Time.Add(-IncidentTimelinePad)
	end := inc.LastSeen.Time.Add(IncidentTimelinePad)
	if inc.Status == "open" && end.After(now) {
		end = now
	}
	if end.Before(start) {
		end = start
	}
	out := &SecurityIncidentTimeline{
		Incident: SecurityIncident{
			ID: inc.ID, Kind: inc.Kind, Indicator: inc.Indicator, HostIDs: hosts, HostNames: inc.HostNames,
			EventIDs: members, EventCount: len(members), FirstSeen: inc.FirstSeen.Time, LastSeen: inc.LastSeen.Time,
			Status: inc.Status, ResolvedAt: pgTimePtr(inc.ResolvedAt), AITitle: inc.AiTitle, AISummary: inc.AiSummary,
		},
		WindowStart: start, WindowEnd: end,
		Entries: []SecurityTimelineEntry{}, Patterns: []SecurityTimelinePattern{}, Stages: map[string]int{},
	}

	rows, err := q.ListSecurityTimelineEvents(ctx, db.ListSecurityTimelineEventsParams{
		MemberIds: members, HostIds: hosts, Since: pgtime.From(start), Until: pgtime.From(end),
		RowLimit: timelineMaxEvents + 1,
	})
	if err != nil {
		return nil, err
	}
	if len(rows) > timelineMaxEvents {
		out.Truncated = true
		rows = rows[:timelineMaxEvents]
	}
	folds, err := q.ListSecurityTimelineBruteForce(ctx, db.ListSecurityTimelineBruteForceParams{
		HostIds: hosts, MemberIds: members, Since: pgtime.From(start), Until: pgtime.From(end),
	})
	if err != nil {
		return nil, err
	}
	diffRows, err := q.ListHostSecurityConfigDiffsInWindow(ctx, db.ListHostSecurityConfigDiffsInWindowParams{
		HostIds: hosts, Since: pgtime.From(start), Until: pgtime.From(end),
	})
	if err != nil {
		return nil, err
	}
	diffs := timelineDiffIndex(diffRows)

	hostNames := map[string]string{}
	for i, h := range hosts {
		if i < len(inc.HostNames) {
			hostNames[h] = inc.HostNames[i]
		}
	}
	var chain []security.ChainEntry
	for _, r := range rows {
		var ev map[string]any
		_ = json.Unmarshal(r.Evidence, &ev)
		path := evStr(ev, "path")
		e := SecurityTimelineEntry{
			EventID: r.ID, HostID: r.HostID, HostName: r.HostName, Type: r.Type, Severity: r.Severity,
			Member: r.Member, Evidence: rawOrEmpty(r.Evidence), FirstSeen: r.FirstSeen.Time, LastSeen: r.LastSeen.Time,
			Count: r.Count, ResolvedAt: pgTimePtr(r.ResolvedAt),
		}
		e.At, e.Ongoing = timelineAnchor(r.Type, r.HostID, path, evStr(ev, "sha256"), r.FirstSeen.Time, start, diffs)
		e.Stage = security.EventStage(r.Type, path)
		e.StageLabel = security.StageLabels[e.Stage]
		hostNames[r.HostID] = cmp.Or(hostNames[r.HostID], r.HostName)
		out.Entries = append(out.Entries, e)
		chain = append(chain, security.ChainEntry{ID: r.ID, HostID: r.HostID, Type: r.Type, Stage: e.Stage, IP: evStr(ev, "ip"), At: e.At})
	}
	for _, f := range folds {
		e := SecurityTimelineEntry{
			HostID: f.HostID, HostName: f.HostName, Type: "brute_force", Severity: "warning",
			Evidence: json.RawMessage("{}"), FirstSeen: f.FirstSeen.Time, LastSeen: f.LastSeen.Time,
			Count: int32(min(f.Attempts, 1<<30)), Folded: int(f.Events),
		}
		e.At, e.Ongoing = f.FirstSeen.Time, false
		if e.At.Before(start) {
			e.At, e.Ongoing = start, true
		}
		e.Stage = security.EventStage("brute_force", "")
		e.StageLabel = security.StageLabels[e.Stage]
		out.Entries = append(out.Entries, e)
	}
	slices.SortStableFunc(out.Entries, func(a, b SecurityTimelineEntry) int {
		return cmp.Or(a.At.Compare(b.At), strings.Compare(a.HostName, b.HostName), strings.Compare(a.EventID, b.EventID))
	})
	for _, e := range out.Entries {
		out.Stages[e.Stage]++
	}
	for _, p := range security.MatchPatterns(chain) {
		out.Patterns = append(out.Patterns, SecurityTimelinePattern{
			ID: p.ID, Code: p.Code, Label: security.PatternLabels[p.Code], HostID: p.HostID,
			HostName: hostNames[p.HostID], EventIDs: p.EventIDs,
		})
	}
	out.Digest = timelineDigest(out)
	return out, nil
}

// timelineDiff is one captured change, used to anchor file events at the
// time the change was seen.
type timelineDiff struct {
	sha string
	at  time.Time
}

func timelineDiffIndex(rows []db.ListHostSecurityConfigDiffsInWindowRow) map[string][]timelineDiff {
	idx := map[string][]timelineDiff{}
	for _, r := range rows {
		k := r.HostID + "\x00" + r.Path
		idx[k] = append(idx[k], timelineDiff{sha: r.Sha256After, at: r.CreatedAt.Time})
	}
	for _, v := range idx {
		slices.SortFunc(v, func(a, b timelineDiff) int { return a.at.Compare(b.at) })
	}
	return idx
}

// timelineAnchor is the time an entry sorts at. A file change anchors at
// the captured diff for it (for a unit, the diff that produced its current
// hash); anything that began before the window sits at the window start.
// Only diffs from the event's own life count: one captured before it was
// first seen belongs to an earlier event on the same file.
func timelineAnchor(typ, hostID, path, sha string, firstSeen, start time.Time, diffs map[string][]timelineDiff) (time.Time, bool) {
	if typ == "config_drift" || typ == "unit_change" {
		var match, first *timelineDiff
		from := firstSeen.Add(-configDiffLookback)
		list := diffs[hostID+"\x00"+path]
		for i, d := range list {
			if d.at.Before(from) {
				continue
			}
			if first == nil {
				first = &list[i]
			}
			if sha != "" && d.sha == sha {
				match = &list[i]
			}
		}
		switch {
		case match != nil:
			return match.at, false
		case first != nil && typ == "config_drift":
			return first.at, false
		}
	}
	if firstSeen.Before(start) {
		return start, true
	}
	return firstSeen, false
}

// timelineDigest changes when the story would: status, members, which
// events are on it and resolved, coarse brute-force volume, and patterns.
// It leaves out last_seen and raw counts so ongoing attempts do not keep a
// story stale.
func timelineDigest(t *SecurityIncidentTimeline) string {
	var b strings.Builder
	b.WriteString(t.Incident.Status)
	b.WriteByte('\n')
	members := slices.Clone(t.Incident.EventIDs)
	slices.Sort(members)
	b.WriteString(strings.Join(members, ","))
	b.WriteByte('\n')
	for _, e := range t.Entries {
		if e.Folded > 0 {
			b.WriteString(e.HostID + "|" + strconv.Itoa(attemptBucket(int64(e.Count))))
		} else {
			b.WriteString(e.EventID + "|" + strconv.FormatBool(e.ResolvedAt != nil))
		}
		b.WriteByte('\n')
	}
	for _, p := range t.Patterns {
		b.WriteString(p.ID)
		b.WriteByte('\n')
	}
	h := sha256.Sum256([]byte(b.String()))
	return hex.EncodeToString(h[:])
}

// attemptBucket is floor(log2(n+1)).
func attemptBucket(n int64) int {
	if n < 0 {
		n = 0
	}
	return bits.Len64(uint64(n)+1) - 1
}

// nonNilStrings turns a NULL array into [] so JSON never shows null.
func nonNilStrings(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

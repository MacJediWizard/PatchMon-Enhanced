package store

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/PatchMon/PatchMon/server-source-code/internal/database"
	"github.com/google/uuid"
)

// tlEnv is one host with a resolved incident whose window is
// [t0-30m, t0+10m+30m].
type tlEnv struct {
	t    *testing.T
	ctx  context.Context
	d    *database.DB
	s    *SecurityStore
	host string
	t0   time.Time
	now  time.Time
	inc  string
}

func newTLEnv(t *testing.T) *tlEnv {
	t.Helper()
	ctx, d, s, host := newIngestHost(t)
	now := time.Now().UTC().Truncate(time.Millisecond)
	return &tlEnv{t: t, ctx: ctx, d: d, s: s, host: host, now: now, t0: now.Add(-2 * time.Hour)}
}

func (e *tlEnv) exec(q string, args ...any) {
	e.t.Helper()
	if _, err := e.d.Exec(e.ctx, q, args...); err != nil {
		e.t.Fatal(err)
	}
}

func (e *tlEnv) event(typ, evidence string, first, last time.Time, count int) string {
	e.t.Helper()
	id := uuid.NewString()
	e.exec(`INSERT INTO host_security_events (id, host_id, type, severity, condition_key, evidence, first_seen, last_seen, count)
		VALUES ($1, $2, $3, 'warning', $1, $4, $5, $6, $7)`, id, e.host, typ, evidence, first, last, count)
	return id
}

// incident makes the incident with these member events.
func (e *tlEnv) incident(members ...string) {
	e.t.Helper()
	e.inc = uuid.NewString()
	e.exec(`INSERT INTO security_incidents (id, kind, indicator, host_ids, event_ids, first_seen, last_seen, status, resolved_at)
		VALUES ($1, 'source_ip', $1, ARRAY[$2]::TEXT[], $3::TEXT[], $4, $5, 'resolved', $5)`,
		e.inc, e.host, members, e.t0, e.t0.Add(10*time.Minute))
}

func (e *tlEnv) timeline() *SecurityIncidentTimeline {
	e.t.Helper()
	tl, err := e.s.IncidentTimeline(e.ctx, e.inc, e.now)
	if err != nil {
		e.t.Fatal(err)
	}
	return tl
}

func (e *tlEnv) min(m int) time.Time { return e.t0.Add(time.Duration(m) * time.Minute) }

func entryByID(tl *SecurityIncidentTimeline, id string) *SecurityTimelineEntry {
	for i := range tl.Entries {
		if tl.Entries[i].EventID == id {
			return &tl.Entries[i]
		}
	}
	return nil
}

const ipEvidence = `{"ip":"203.0.113.9"}`

func TestIncidentTimelineWindowAndOrder(t *testing.T) {
	e := newTLEnv(t)
	late := e.event("new_listener", `{"port":4444}`, e.min(5), e.min(6), 1)
	early := e.event("brute_force", ipEvidence, e.min(0), e.min(1), 3)
	e.incident(late, early)
	tl := e.timeline()
	if !tl.WindowStart.Equal(e.min(-30)) || !tl.WindowEnd.Equal(e.min(40)) {
		t.Fatalf("window %v..%v, want %v..%v", tl.WindowStart, tl.WindowEnd, e.min(-30), e.min(40))
	}
	if len(tl.Entries) != 2 || tl.Entries[0].EventID != early || tl.Entries[1].EventID != late {
		t.Fatalf("order %+v", tl.Entries)
	}
	total := 0
	for _, en := range tl.Entries {
		if !en.Member || en.Stage == "" || en.StageLabel == "" || !en.At.Equal(en.FirstSeen) {
			t.Fatalf("entry %+v", en)
		}
	}
	for _, n := range tl.Stages {
		total += n
	}
	if total != 2 || tl.Truncated || tl.Digest == "" {
		t.Fatalf("stages %v truncated %v", tl.Stages, tl.Truncated)
	}
}

func TestIncidentTimelineIncludesNonMemberEventsInWindow(t *testing.T) {
	e := newTLEnv(t)
	m := e.event("brute_force", ipEvidence, e.min(0), e.min(1), 3)
	in := e.event("new_outbound", `{"ip":"198.51.100.7","port":443}`, e.min(20), e.min(21), 1)
	before := e.event("new_listener", `{"port":1}`, e.min(-120), e.min(-90), 1)
	after := e.event("new_listener", `{"port":2}`, e.min(60), e.min(61), 1)
	e.incident(m)
	tl := e.timeline()
	if en := entryByID(tl, in); en == nil || en.Member {
		t.Fatalf("in-window non-member: %+v", en)
	}
	if entryByID(tl, before) != nil || entryByID(tl, after) != nil {
		t.Fatalf("out of window events listed: %+v", tl.Entries)
	}
}

func TestIncidentTimelineAnchorsDriftToDiffCreatedAt(t *testing.T) {
	e := newTLEnv(t)
	m := e.event("brute_force", ipEvidence, e.min(0), e.min(1), 3)
	const path = "/etc/cron.d/backup"
	drift := e.event("config_drift", cronEvidence(sha('b'), ""), e.now.Add(-7*24*time.Hour), e.now, 1)
	e.exec(`INSERT INTO host_security_config_diffs (id, host_id, path, source, sha256_before, sha256_after, status, lines, created_at)
		VALUES ($1, $2, $3, 'config', $4, $5, 'ok', '[]', $6)`, uuid.NewString(), e.host, path, sha('a'), sha('b'), e.min(15))
	e.incident(m)
	tl := e.timeline()
	en := entryByID(tl, drift)
	if en == nil || !en.At.Equal(e.min(15)) || en.Ongoing {
		t.Fatalf("drift entry %+v, want at %v", en, e.min(15))
	}
	if tl.Entries[len(tl.Entries)-1].EventID != drift {
		t.Fatalf("drift not ordered by its diff: %+v", tl.Entries)
	}
}

func TestIncidentTimelineOngoingClampedToWindowStart(t *testing.T) {
	e := newTLEnv(t)
	m := e.event("brute_force", ipEvidence, e.min(0), e.min(1), 3)
	old := e.event("new_listener", `{"port":4444}`, e.min(-300), e.min(5), 1)
	e.incident(m)
	tl := e.timeline()
	en := entryByID(tl, old)
	if en == nil || !en.Ongoing || !en.At.Equal(tl.WindowStart) || !en.FirstSeen.Equal(e.min(-300)) {
		t.Fatalf("ongoing entry %+v", en)
	}
	if tl.Entries[0].EventID != old {
		t.Fatalf("ongoing entry not first: %+v", tl.Entries)
	}
}

func TestIncidentTimelineFoldsNonMemberBruteForce(t *testing.T) {
	e := newTLEnv(t)
	m := e.event("brute_force", ipEvidence, e.min(0), e.min(1), 3)
	for i, c := range []int{10, 20, 30} {
		e.event("brute_force", `{"ip":"198.51.100.1"}`, e.min(2+i), e.min(3+i), c)
	}
	e.incident(m)
	tl := e.timeline()
	if len(tl.Entries) != 2 {
		t.Fatalf("entries %+v", tl.Entries)
	}
	if en := entryByID(tl, m); en == nil || en.Folded != 0 {
		t.Fatalf("member folded: %+v", en)
	}
	var fold *SecurityTimelineEntry
	for i := range tl.Entries {
		if tl.Entries[i].Folded > 0 {
			fold = &tl.Entries[i]
		}
	}
	if fold == nil || fold.EventID != "" || fold.Folded != 3 || fold.Count != 60 || !fold.At.Equal(e.min(2)) || fold.Member {
		t.Fatalf("fold %+v", fold)
	}
}

func TestIncidentTimelineMembersSurviveTruncation(t *testing.T) {
	e := newTLEnv(t)
	m := e.event("brute_force", ipEvidence, e.min(9), e.min(9), 3)
	e.exec(`INSERT INTO host_security_events (id, host_id, type, severity, condition_key, evidence, first_seen, last_seen)
		SELECT $1 || '-t' || g, $1, 'new_listener', 'info', $1 || '-t' || g, '{}', $2::TIMESTAMP(3) + make_interval(secs => g), $2::TIMESTAMP(3) + make_interval(secs => g)
		FROM generate_series(1, $3::INT) g`, e.host, e.min(-20), timelineMaxEvents+5)
	e.incident(m)
	tl := e.timeline()
	if !tl.Truncated || len(tl.Entries) != timelineMaxEvents {
		t.Fatalf("truncated %v, %d entries", tl.Truncated, len(tl.Entries))
	}
	if en := entryByID(tl, m); en == nil || !en.Member {
		t.Fatal("member dropped by truncation")
	}
}

func TestIncidentTimelineNotFound(t *testing.T) {
	e := newTLEnv(t)
	if _, err := e.s.IncidentTimeline(e.ctx, uuid.NewString(), e.now); !errors.Is(err, ErrSecurityNotFound) {
		t.Fatalf("err %v", err)
	}
}

func TestIncidentTimelineDigestChangesOnNewEvent(t *testing.T) {
	e := newTLEnv(t)
	m := e.event("brute_force", ipEvidence, e.min(0), e.min(1), 3)
	e.incident(m)
	d1 := e.timeline().Digest
	e.event("new_outbound", `{"ip":"198.51.100.7","port":443}`, e.min(20), e.min(21), 1)
	if d2 := e.timeline().Digest; d2 == d1 {
		t.Fatal("digest unchanged by a new event")
	}
	d3 := e.timeline().Digest
	e.exec(`UPDATE host_security_events SET resolved_at = $2 WHERE id = $1`, m, e.min(30))
	if e.timeline().Digest == d3 {
		t.Fatal("digest unchanged by a resolve")
	}
}

func TestIncidentTimelineDigestStableOnCountAndLastSeen(t *testing.T) {
	e := newTLEnv(t)
	m := e.event("brute_force", ipEvidence, e.min(0), e.min(1), 3)
	e.event("brute_force", `{"ip":"198.51.100.1"}`, e.min(2), e.min(3), 40)
	e.incident(m)
	d1 := e.timeline().Digest
	e.exec(`UPDATE host_security_events SET count = count + 5, last_seen = last_seen + interval '2 minutes' WHERE host_id = $1`, e.host)
	if d2 := e.timeline().Digest; d2 != d1 {
		t.Fatal("digest moved on count and last_seen alone")
	}
	// A large jump in folded attempts is a new bucket.
	e.exec(`UPDATE host_security_events SET count = 5000 WHERE host_id = $1 AND id <> $2`, e.host, m)
	if e.timeline().Digest == d1 {
		t.Fatal("digest ignored a new attempt bucket")
	}
}

// A drift event with no diff of its own sits at its first_seen, not at an
// earlier event's change to the same file.
func TestIncidentTimelineDriftIgnoresEarlierEventsDiff(t *testing.T) {
	e := newTLEnv(t)
	m := e.event("brute_force", ipEvidence, e.min(0), e.min(1), 3)
	const path = "/etc/cron.d/backup"
	first := e.event("config_drift", cronEvidence(sha('b'), ""), e.min(2), e.min(3), 1)
	e.exec(`INSERT INTO host_security_config_diffs (id, host_id, path, source, sha256_before, sha256_after, status, lines, created_at)
		VALUES ($1, $2, $3, 'config', $4, $5, 'ok', '[]', $6)`, uuid.NewString(), e.host, path, sha('a'), sha('b'), e.min(2))
	second := e.event("config_drift", cronEvidence(sha('c'), ""), e.min(20), e.min(21), 1)
	e.incident(m)
	tl := e.timeline()
	if en := entryByID(tl, first); en == nil || !en.At.Equal(e.min(2)) {
		t.Fatalf("first drift %+v, want at %v", en, e.min(2))
	}
	if en := entryByID(tl, second); en == nil || !en.At.Equal(e.min(20)) {
		t.Fatalf("second drift %+v, want at its first_seen %v", en, e.min(20))
	}
}

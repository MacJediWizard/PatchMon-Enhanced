package store

import (
	"context"
	"testing"
	"time"

	"github.com/PatchMon/PatchMon/server-source-code/internal/db"
	"github.com/PatchMon/PatchMon/server-source-code/internal/pgtest"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"
)

func newSecurityTestHost(t *testing.T) (context.Context, *db.Queries, string) {
	t.Helper()
	ctx := context.Background()
	d := pgtest.Open(t)
	id := "sec-" + uuid.NewString()
	if _, err := d.Exec(ctx, `INSERT INTO hosts (id, friendly_name, os_type, os_version, updated_at, api_id, api_key)
		VALUES ($1, $1, 'linux', '1', now(), $1, $1)`, id); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(ctx, `DELETE FROM hosts WHERE id = $1`, id) })
	return ctx, d.Queries, id
}

func TestHostSecurityEventUpsertDedupsOpenEvent(t *testing.T) {
	ctx, q, host := newSecurityTestHost(t)
	ev := func() db.UpsertHostSecurityEventParams {
		return db.UpsertHostSecurityEventParams{ID: uuid.NewString(), HostID: host, Type: "new_listener",
			Severity: "warning", ConditionKey: host + ":listener:tcp:8080", Evidence: []byte(`{}`)}
	}
	first, err := q.UpsertHostSecurityEvent(ctx, ev())
	if err != nil || !first.Inserted {
		t.Fatalf("first upsert: %+v, %v", first, err)
	}
	again, err := q.UpsertHostSecurityEvent(ctx, ev())
	if err != nil || again.Inserted || again.ID != first.ID {
		t.Fatalf("repeat must bump the open event %s: %+v, %v", first.ID, again, err)
	}
	events, err := q.ListHostSecurityEvents(ctx, db.ListHostSecurityEventsParams{HostID: host, Limit: 10})
	if err != nil || len(events) != 1 || events[0].Count != 2 {
		t.Fatalf("want one open event with count 2, got %+v, %v", events, err)
	}

	if n, err := q.ResolveHostSecurityEvent(ctx, db.ResolveHostSecurityEventParams{HostID: host, ConditionKey: ev().ConditionKey}); err != nil || n != 1 {
		t.Fatalf("resolve: %d, %v", n, err)
	}
	reopened, err := q.UpsertHostSecurityEvent(ctx, ev())
	if err != nil || !reopened.Inserted || reopened.ID == first.ID {
		t.Fatalf("after resolve a new event must open: %+v, %v", reopened, err)
	}
	open, _ := q.ListHostSecurityEvents(ctx, db.ListHostSecurityEventsParams{HostID: host, Limit: 10})
	all, _ := q.ListHostSecurityEvents(ctx, db.ListHostSecurityEventsParams{HostID: host, Limit: 10, IncludeResolved: true})
	if len(open) != 1 || len(all) != 2 {
		t.Fatalf("open=%d all=%d, want 1 and 2", len(open), len(all))
	}
}

func TestHostSecurityBaselineKeysKeepOperatorChoices(t *testing.T) {
	ctx, q, host := newSecurityTestHost(t)
	pin := db.SetHostSecurityBaselineKeySourceParams{HostID: host, Kind: "listener", Key: "tcp:22", Source: "pinned"}
	if err := q.SetHostSecurityBaselineKeySource(ctx, pin); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"tcp:22", "tcp:80"} {
		if err := q.TouchHostSecurityBaselineKey(ctx, db.TouchHostSecurityBaselineKeyParams{HostID: host, Kind: "listener", Key: k}); err != nil {
			t.Fatal(err)
		}
	}
	if n, err := q.RefreshHostSecurityBaselineKey(ctx, db.RefreshHostSecurityBaselineKeyParams{HostID: host, Kind: "listener", Key: "tcp:9999"}); err != nil || n != 0 {
		t.Fatalf("refresh of unknown key must touch nothing: %d, %v", n, err)
	}
	if err := q.DeleteHostSecurityBaselineKeysByKind(ctx, db.DeleteHostSecurityBaselineKeysByKindParams{HostID: host, Kind: "listener"}); err != nil {
		t.Fatal(err)
	}
	keys, err := q.ListHostSecurityBaselineKeys(ctx, host)
	if err != nil || len(keys) != 1 || keys[0].Key != "tcp:22" || keys[0].Source != "pinned" {
		t.Fatalf("only the pinned key may survive, still pinned: %+v, %v", keys, err)
	}
	bad := db.TouchHostSecurityBaselineKeyParams{HostID: host, Kind: "argv", Key: "x"}
	if err := q.TouchHostSecurityBaselineKey(ctx, bad); err == nil {
		t.Fatal("unknown kind must be rejected by the CHECK constraint")
	}
}

func TestHostSecurityHourlyAccumulates(t *testing.T) {
	ctx, q, host := newSecurityTestHost(t)
	hour := pgtype.Timestamp{Time: time.Now().UTC().Truncate(time.Hour), Valid: true}
	for _, r := range []int32{10, 44, 6} {
		if err := q.UpsertHostSecurityHourly(ctx, db.UpsertHostSecurityHourlyParams{HostID: host, Hour: hour,
			MaxRisk: r, AuthFailures: 2, Events: 1, CoverageOk: 5, CoverageTotal: 7}); err != nil {
			t.Fatal(err)
		}
	}
	rows, err := q.ListHostSecurityHourly(ctx, db.ListHostSecurityHourlyParams{HostID: host, Hour: hour})
	if err != nil || len(rows) != 1 {
		t.Fatalf("rows: %+v, %v", rows, err)
	}
	r := rows[0]
	if r.MaxRisk != 44 || r.RiskSum != 60 || r.Reports != 3 || r.AuthFailures != 6 || r.Events != 3 {
		t.Fatalf("bad rollup: %+v", r)
	}
}

func TestHostSecuritySaltFirstWriteWins(t *testing.T) {
	ctx, q, host := newSecurityTestHost(t)
	a, err := q.InsertHostSecuritySaltIfMissing(ctx, db.InsertHostSecuritySaltIfMissingParams{HostID: host, SaltID: "s_a", Salt: []byte("aaaa")})
	if err != nil {
		t.Fatal(err)
	}
	b, err := q.InsertHostSecuritySaltIfMissing(ctx, db.InsertHostSecuritySaltIfMissingParams{HostID: host, SaltID: "s_b", Salt: []byte("bbbb")})
	if err != nil || a.SaltID != "s_a" || b.SaltID != "s_a" || string(b.Salt) != "aaaa" {
		t.Fatalf("concurrent first salt must win: a=%s b=%s err=%v", a.SaltID, b.SaltID, err)
	}
	rot, err := q.UpsertHostSecuritySalt(ctx, db.UpsertHostSecuritySaltParams{HostID: host, SaltID: "s_c", Salt: []byte("cccc")})
	if err != nil || rot.SaltID != "s_c" {
		t.Fatalf("rotation: %+v, %v", rot, err)
	}
}

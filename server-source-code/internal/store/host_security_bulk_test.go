package store

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"testing"

	"github.com/google/uuid"

	"github.com/PatchMon/PatchMon/server-source-code/internal/database"
	"github.com/PatchMon/PatchMon/server-source-code/internal/pgtest"
)

// bulkHost inserts a host with the given watchdog settings and no salt.
func bulkHost(t *testing.T, ctx context.Context, d *database.DB, prefix string, enabled bool, checks ...string) string {
	t.Helper()
	id := prefix + "-" + uuid.NewString()
	on := map[string]bool{}
	for _, c := range checks {
		on[c] = true
	}
	raw, err := json.Marshal(on)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(ctx, `INSERT INTO hosts (id, friendly_name, os_type, os_version, updated_at, api_id, api_key, security_enabled, security_collectors)
		VALUES ($1, $1, 'linux', '1', now(), $1, $1, $2, $3)`, id, enabled, raw); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(ctx, `DELETE FROM hosts WHERE id = $1`, id) })
	return id
}

type bulkState struct {
	enabled  bool
	checks   []string
	interval *int32
	salted   bool
}

func readBulkState(t *testing.T, ctx context.Context, d *database.DB, id string) bulkState {
	t.Helper()
	var st bulkState
	var raw []byte
	if err := d.RawQueryRow(ctx, `SELECT security_enabled, security_collectors, security_interval_s,
		EXISTS (SELECT 1 FROM host_security_salts WHERE host_id = $1) FROM hosts WHERE id = $1`, id).
		Scan(&st.enabled, &raw, &st.interval, &st.salted); err != nil {
		t.Fatal(err)
	}
	st.checks = enabledCollectors(raw)
	return st
}

func bulkAudits(t *testing.T, ctx context.Context, d *database.DB, requestID string) int {
	t.Helper()
	var n int
	if err := d.RawQueryRow(ctx, `SELECT COUNT(*) FROM audit_logs WHERE request_id = $1`, requestID).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func bulkAudit(requestID string) func(SecurityBulkHost) AuditEntry {
	return func(h SecurityBulkHost) AuditEntry {
		return AuditEntry{Event: "security_settings_bulk_test", RequestID: requestID, Success: true,
			Metadata: map[string]any{"host_id": h.HostID, "before": h.BeforeCollectors, "after": h.Collectors}}
	}
}

func TestBulkUpdateSettingsPatchesChecks(t *testing.T) {
	ctx := context.Background()
	d := pgtest.Open(t)
	s := NewSecurityStore(d)
	t.Cleanup(func() { _, _ = d.Exec(ctx, `DELETE FROM audit_logs WHERE event = 'security_settings_bulk_test'`) })
	a := bulkHost(t, ctx, d, "bulk-a", true, CollectorAuth, CollectorConfigs)
	b := bulkHost(t, ctx, d, "bulk-b", false, CollectorAuth)
	req := uuid.NewString()
	on := true
	hosts, missing, err := s.BulkUpdateSettings(ctx, SecurityBulkChange{
		HostIDs:    []string{a, b, "no-such-host"},
		Enabled:    &on,
		Collectors: map[string]bool{CollectorConfigs: false, CollectorListeners: true},
		Audit:      bulkAudit(req),
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(hosts) != 2 || !slices.Equal(missing, []string{"no-such-host"}) {
		t.Fatalf("hosts %+v missing %v", hosts, missing)
	}
	want := []string{CollectorAuth, CollectorListeners}
	for _, id := range []string{a, b} {
		st := readBulkState(t, ctx, d, id)
		// Checks not named keep their value; named ones are set either way.
		if !st.enabled || !slices.Equal(st.checks, want) {
			t.Fatalf("%s: %+v, want enabled with %v", id, st, want)
		}
		// Turning the watchdog on makes the salt the agent hashes with.
		if !st.salted {
			t.Fatalf("%s has the watchdog on with no salt", id)
		}
	}
	for _, h := range hosts {
		if h.HostID == b && (h.BeforeEnabled || !slices.Equal(h.BeforeCollectors, []string{CollectorAuth})) {
			t.Fatalf("before values for %s: %+v", b, h)
		}
	}
	if n := bulkAudits(t, ctx, d, req); n != 2 {
		t.Fatalf("%d audit rows, want one per host", n)
	}
}

func TestBulkUpdateSettingsAllOrNothing(t *testing.T) {
	ctx := context.Background()
	d := pgtest.Open(t)
	s := NewSecurityStore(d)
	t.Cleanup(func() { _, _ = d.Exec(ctx, `DELETE FROM audit_logs WHERE event = 'security_settings_bulk_test'`) })
	// The hosts are locked and changed in id order, so a is changed before
	// b fails: the rollback must undo a's change and its audit row.
	a := bulkHost(t, ctx, d, "bulk-a", true, CollectorAuth, CollectorConfigs)
	b := bulkHost(t, ctx, d, "bulk-b", true, CollectorConfigs)
	req := uuid.NewString()
	interval := 600
	_, _, err := s.BulkUpdateSettings(ctx, SecurityBulkChange{
		HostIDs:     []string{a, b},
		Collectors:  map[string]bool{CollectorConfigs: false},
		IntervalSet: true, IntervalS: &interval,
		Audit: bulkAudit(req),
	})
	var verr *SecurityValidationError
	if !errors.As(err, &verr) {
		t.Fatalf("want a validation error for a host left with no checks, got %v", err)
	}
	if st := readBulkState(t, ctx, d, a); !slices.Equal(st.checks, []string{CollectorAuth, CollectorConfigs}) || st.interval != nil {
		t.Fatalf("first host kept a change from a failed bulk update: %+v", st)
	}
	if n := bulkAudits(t, ctx, d, req); n != 0 {
		t.Fatalf("%d audit rows kept from a failed bulk update", n)
	}
}

func TestBulkUpdateSettingsInterval(t *testing.T) {
	ctx := context.Background()
	d := pgtest.Open(t)
	s := NewSecurityStore(d)
	a := bulkHost(t, ctx, d, "bulk-a", true, CollectorAuth)
	set := 900
	if _, _, err := s.BulkUpdateSettings(ctx, SecurityBulkChange{HostIDs: []string{a}, IntervalSet: true, IntervalS: &set}); err != nil {
		t.Fatal(err)
	}
	if st := readBulkState(t, ctx, d, a); st.interval == nil || *st.interval != 900 || !slices.Equal(st.checks, []string{CollectorAuth}) {
		t.Fatalf("after set: %+v", st)
	}
	// A change that leaves the interval out keeps it.
	off := false
	if _, _, err := s.BulkUpdateSettings(ctx, SecurityBulkChange{HostIDs: []string{a}, Enabled: &off}); err != nil {
		t.Fatal(err)
	}
	if st := readBulkState(t, ctx, d, a); st.enabled || st.interval == nil || *st.interval != 900 {
		t.Fatalf("after turning off: %+v", st)
	}
	// IntervalSet with nil goes back to the global interval.
	if _, _, err := s.BulkUpdateSettings(ctx, SecurityBulkChange{HostIDs: []string{a}, IntervalSet: true}); err != nil {
		t.Fatal(err)
	}
	if st := readBulkState(t, ctx, d, a); st.interval != nil {
		t.Fatalf("interval not cleared: %+v", st)
	}
	for _, bad := range []SecurityBulkChange{
		{HostIDs: []string{a}, IntervalSet: true, IntervalS: new(MinSecurityIntervalS - 1)},
		{HostIDs: []string{a}, IntervalSet: true, IntervalS: new(MaxSecurityIntervalS + 1)},
		{HostIDs: []string{a}, Collectors: map[string]bool{"made_up": true}},
		{HostIDs: []string{a}},
	} {
		var verr *SecurityValidationError
		if _, _, err := s.BulkUpdateSettings(ctx, bad); !errors.As(err, &verr) {
			t.Fatalf("%+v: want a validation error, got %v", bad, err)
		}
	}
}

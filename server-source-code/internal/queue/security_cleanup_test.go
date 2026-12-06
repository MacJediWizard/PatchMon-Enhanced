package queue

import (
	"context"
	"testing"
	"time"

	"github.com/PatchMon/PatchMon/server-source-code/internal/pgtest"
)

func TestCleanupHostSecurityRetention(t *testing.T) {
	ctx := context.Background()
	d := pgtest.OpenEmpty(t)
	now := time.Now().UTC()
	run := func(q string, args ...any) {
		t.Helper()
		if _, err := d.Exec(ctx, q, args...); err != nil {
			t.Fatal(err)
		}
	}
	run(`INSERT INTO hosts (id, friendly_name, os_type, os_version, updated_at, api_id, api_key) VALUES ('h1','h1','linux','1',now(),'h1','h1')`)
	ago := func(days int) time.Time { return now.Add(-time.Duration(days) * 24 * time.Hour) }

	// Reports: kept for 30 days.
	run(`INSERT INTO host_security_reports (id, host_id, collected_at, received_at, schema_version, posture) VALUES
		('r-old','h1',$1,$1,1,'HEALTHY'), ('r-new','h1',$2,$2,1,'HEALTHY')`, ago(31), ago(29))
	// Events: resolved ones go after 30 days; open ones never do.
	run(`INSERT INTO host_security_events (id, host_id, type, severity, condition_key, first_seen, last_seen, resolved_at) VALUES
		('e-old','h1','brute_force','warning','k1',$1,$1,$1),
		('e-new','h1','brute_force','warning','k2',$2,$2,$2),
		('e-open','h1','brute_force','warning','k3',$1,$1,NULL)`, ago(31), ago(29))
	// Hourly rollup: kept for 400 days.
	run(`INSERT INTO host_security_hourly (host_id, hour) VALUES ('h1',$1), ('h1',$2)`, ago(401), ago(399))
	// Learned keys not seen for 90 days are forgotten; accepted and pinned stay.
	run(`INSERT INTO host_security_baseline_keys (host_id, kind, key, source, last_seen) VALUES
		('h1','listener','tcp:1','learned',$1), ('h1','listener','tcp:2','learned',$2),
		('h1','listener','tcp:3','accepted',$1), ('h1','listener','tcp:4','pinned',$1)`, ago(91), ago(89))

	// Attacking addresses are kept 30 days after they were last seen.
	run(`INSERT INTO host_security_attack_ips (ip, host_id, first_seen, last_seen, failures) VALUES
		('192.0.2.1','h1',$1,$1,5), ('192.0.2.2','h1',$2,$2,5)`, ago(31), ago(29))
	// Resolved incidents go 30 days after they closed; open ones never do.
	run(`INSERT INTO security_incidents (id, kind, indicator, host_ids, first_seen, last_seen, status, resolved_at) VALUES
		('i-old','source_ip','192.0.2.1','{h1}',$1,$1,'resolved',$1),
		('i-new','source_ip','192.0.2.3','{h1}',$2,$2,'resolved',$2),
		('i-open','source_ip','192.0.2.1','{h1}',$1,$1,'open',NULL)`, ago(31), ago(29))

	n, err := cleanupHostSecurity(ctx, d, now)
	if err != nil {
		t.Fatal(err)
	}
	if n != 6 {
		t.Errorf("deleted %d rows, want 6", n)
	}
	for _, c := range []struct {
		query string
		want  string
	}{
		{`SELECT string_agg(id, ',' ORDER BY id) FROM host_security_reports`, "r-new"},
		{`SELECT string_agg(id, ',' ORDER BY id) FROM host_security_events`, "e-new,e-open"},
		{`SELECT count(*)::text FROM host_security_hourly`, "1"},
		{`SELECT string_agg(key, ',' ORDER BY key) FROM host_security_baseline_keys`, "tcp:2,tcp:3,tcp:4"},
		{`SELECT string_agg(ip, ',' ORDER BY ip) FROM host_security_attack_ips`, "192.0.2.2"},
		{`SELECT string_agg(id, ',' ORDER BY id) FROM security_incidents`, "i-new,i-open"},
	} {
		var got string
		if err := d.RawQueryRow(ctx, c.query).Scan(&got); err != nil {
			t.Fatal(err)
		}
		if got != c.want {
			t.Errorf("%s = %q, want %q", c.query, got, c.want)
		}
	}
}

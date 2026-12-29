package alerts

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/PatchMon/PatchMon/server-source-code/internal/db"
	"github.com/PatchMon/PatchMon/server-source-code/internal/notifications"
	"github.com/PatchMon/PatchMon/server-source-code/internal/pgtime"
	"github.com/google/uuid"
)

const gb = int64(1024 * 1024 * 1024)

// healthRun runs the host health monitor at start+offset. Every check is
// treated as due, so a test can step through time in any increments.
func (e *monitorEnv) healthRun(offset time.Duration) []notifications.NotificationDeliverPayload {
	e.t.Helper()
	for _, k := range e.mr.Keys() {
		if strings.Contains(k, "alerts:lastrun:") {
			e.mr.Del(k)
		}
	}
	return e.runMonitor(func() error {
		_, err := processHostHealthMonitor(e.ctx, e.d, "", e.emit, e.log, e.start.Add(offset))
		return err
	})
}

func (e *monitorEnv) enableHealth(alertType string) {
	e.t.Helper()
	e.sql(`UPDATE alert_config SET is_enabled = true WHERE alert_type = $1`, alertType)
}

func (e *monitorEnv) addPackage(name string) string {
	e.t.Helper()
	id := "pkg-" + uuid.NewString()
	e.sql(`INSERT INTO packages (id, name, updated_at) VALUES ($1, $2, now())`, id, name)
	return id
}

func (e *monitorEnv) markHostDown(hostID string) {
	e.t.Helper()
	meta := fmt.Sprintf(`{"host_id":%q}`, hostID)
	if _, err := e.d.Queries.CreateAlert(e.ctx, db.CreateAlertParams{
		ID: uuid.NewString(), Type: "host_down", Severity: "warning", Title: "down", Message: "down",
		Column6: []byte(meta), Column7: true,
	}); err != nil {
		e.t.Fatal(err)
	}
}

// wantEvents fails unless the run sent exactly these event types.
func wantEvents(t *testing.T, step string, got []notifications.NotificationDeliverPayload, want ...string) {
	t.Helper()
	if !slices.Equal(eventTypes(got), want) {
		t.Fatalf("%s: want %v, got %v", step, want, eventTypes(got))
	}
}

func TestHostHealth_OffByDefault(t *testing.T) {
	e := newMonitorEnv(t)
	e.sql(`UPDATE hosts SET needs_reboot = true, needs_reboot_since = $2 WHERE id = $1`, e.host, e.start.Add(-30*24*time.Hour))
	wantEvents(t, "all checks start off", e.healthRun(0))
	for _, typ := range HostHealthAlertTypes() {
		cfg, err := GetConfigForType(e.ctx, e.d, typ)
		if err != nil {
			t.Fatalf("%s: %v", typ, err)
		}
		if cfg.IsEnabled {
			t.Errorf("%s is on by default", typ)
		}
	}
}

func TestHostHealth_AlertsDisabledSendsNothing(t *testing.T) {
	e := newMonitorEnv(t)
	e.enableHealth("host_reboot_overdue")
	e.sql(`UPDATE settings SET alerts_enabled = false`)
	e.sql(`UPDATE hosts SET needs_reboot = true, needs_reboot_since = $2 WHERE id = $1`, e.host, e.start.Add(-30*24*time.Hour))
	wantEvents(t, "alerts off", e.healthRun(0))
}

func TestHostHealth_PatchSLA(t *testing.T) {
	e := newMonitorEnv(t)
	e.enableHealth("host_patch_sla_breached")
	old, fresh, plain := e.addPackage("openssl"), e.addPackage("curl"), e.addPackage("vim")
	e.sql(`INSERT INTO host_package_pending_since (host_id, package_id, is_security, first_seen_pending) VALUES
		($1, $2, true, $5), ($1, $3, true, $6), ($1, $4, false, $5)`,
		e.host, old, fresh, plain, e.start.Add(-20*24*time.Hour), e.start.Add(-2*24*time.Hour))

	got := e.healthRun(0)
	wantEvents(t, "raise", got, "host_patch_sla_breached")
	p := got[0]
	if p.ReferenceType != HostHealthReferenceType || p.ReferenceID != "patch_sla:"+e.host {
		t.Errorf("reference = %s/%s", p.ReferenceType, p.ReferenceID)
	}
	// Only the security update older than 14 days counts.
	if !strings.Contains(p.Message, "1 security update on web1 has been waiting more than 14 days") ||
		!strings.Contains(p.Message, "waited 20 days") {
		t.Errorf("message %q", p.Message)
	}
	if p.Metadata["host_id"] != e.host {
		t.Errorf("metadata %v", p.Metadata)
	}
	wantEvents(t, "still open", e.healthRun(2*time.Hour))

	e.sql(`DELETE FROM host_package_pending_since WHERE package_id = $1`, old)
	wantEvents(t, "installed", e.healthRun(4*time.Hour), "host_patch_sla_breached_resolved")
	if n := e.activeAlerts("host_patch_sla_breached"); n != 0 {
		t.Fatalf("active = %d after resolve", n)
	}
}

func TestHostHealth_ThresholdFromConfig(t *testing.T) {
	e := newMonitorEnv(t)
	e.enableHealth("host_patch_sla_breached")
	e.sql(`UPDATE alert_config SET metadata = '{"threshold": 30}' WHERE alert_type = 'host_patch_sla_breached'`)
	pkg := e.addPackage("openssl")
	e.sql(`INSERT INTO host_package_pending_since (host_id, package_id, is_security, first_seen_pending) VALUES ($1, $2, true, $3)`,
		e.host, pkg, e.start.Add(-20*24*time.Hour))
	wantEvents(t, "20 days is under a 30 day limit", e.healthRun(0))
}

func TestHostHealth_RebootOverdue(t *testing.T) {
	e := newMonitorEnv(t)
	e.enableHealth("host_reboot_overdue")
	e.sql(`UPDATE hosts SET needs_reboot = true, needs_reboot_since = $2, reboot_reason = 'kernel update' WHERE id = $1`,
		e.host, e.start.Add(-3*24*time.Hour))
	wantEvents(t, "3 days is under 7", e.healthRun(0))

	e.sql(`UPDATE hosts SET needs_reboot_since = $2 WHERE id = $1`, e.host, e.start.Add(-10*24*time.Hour))
	got := e.healthRun(2 * time.Hour)
	wantEvents(t, "raise", got, "host_reboot_overdue")
	if !strings.Contains(got[0].Message, "Reason: kernel update.") || !strings.Contains(got[0].Title, "web1") {
		t.Errorf("title %q message %q", got[0].Title, got[0].Message)
	}

	e.sql(`UPDATE hosts SET needs_reboot = false WHERE id = $1`, e.host)
	wantEvents(t, "rebooted", e.healthRun(4*time.Hour), "host_reboot_overdue_resolved")
}

func TestHostHealth_HostDown(t *testing.T) {
	e := newMonitorEnv(t)
	e.enableHealth("host_reboot_overdue")
	other := e.addHost("db1")
	for _, h := range []string{e.host, other} {
		e.sql(`UPDATE hosts SET needs_reboot = true, needs_reboot_since = $2 WHERE id = $1`, h, e.start.Add(-10*24*time.Hour))
	}
	e.markHostDown(other)
	got := e.healthRun(0)
	wantEvents(t, "a down host gets no new alert", got, "host_reboot_overdue")
	if got[0].Metadata["host_id"] != e.host {
		t.Fatalf("alert went to %v", got[0].Metadata["host_id"])
	}

	// web1 goes down with its alert open: the alert stays, with no resolve.
	e.markHostDown(e.host)
	wantEvents(t, "held while down", e.healthRun(2*time.Hour))
	if n := e.activeAlerts("host_reboot_overdue"); n != 1 {
		t.Fatalf("active = %d, want the open alert kept", n)
	}
}

// diskSeries adds samples every 4 hours for 5 days up to start, with use
// moving by perDay bytes a day and reaching last at start.
func (e *monitorEnv) diskSeries(hostID, mount string, total, last, perDay int64) {
	e.t.Helper()
	for i := 0; i <= 30; i++ {
		age := time.Duration(i) * 4 * time.Hour
		used := last - int64(float64(perDay)*age.Hours()/24)
		e.sql(`INSERT INTO host_disk_samples (host_id, mountpoint, sampled_at, total_bytes, used_bytes) VALUES ($1, $2, $3, $4, $5)`,
			hostID, mount, e.start.Add(-age), total, used)
	}
}

func TestHostHealth_DiskFilling(t *testing.T) {
	e := newMonitorEnv(t)
	e.enableHealth("host_disk_filling")
	// 80 of 100 GB used, growing 6 GB a day: full in about 3 days.
	e.diskSeries(e.host, "/var", 100*gb, 80*gb, 6*gb)
	// Too little data on another mount: no alert however fast it grows.
	for i := 0; i < 5; i++ {
		e.sql(`INSERT INTO host_disk_samples (host_id, mountpoint, sampled_at, total_bytes, used_bytes) VALUES ($1, '/tmp', $2, $3, $4)`,
			e.host, e.start.Add(-time.Duration(i)*time.Hour), 10*gb, (9*gb)-int64(i)*gb)
	}

	got := e.healthRun(0)
	wantEvents(t, "raise", got, "host_disk_filling")
	p := got[0]
	if p.ReferenceID != "disk:"+e.host+":/var" {
		t.Errorf("reference %s", p.ReferenceID)
	}
	if !strings.Contains(p.Message, "/var on web1 is 80% full") || !strings.Contains(p.Message, "6.0 GB a day") ||
		!strings.Contains(p.Message, "full in about 3 days") {
		t.Errorf("message %q", p.Message)
	}

	// Slower growth, about 17 days left: past the 14 day limit but within
	// 1.5 times it, so the open alert stays open.
	e.sql(`DELETE FROM host_disk_samples WHERE mountpoint = '/var'`)
	e.diskSeries(e.host, "/var", 100*gb, 50*gb, 50*gb/17)
	wantEvents(t, "near the limit stays open", e.healthRun(0))
	if n := e.activeAlerts("host_disk_filling"); n != 1 {
		t.Fatalf("active = %d", n)
	}
	// The same trend on a disk with no open alert does not raise one.
	other := e.addHost("db1")
	e.diskSeries(other, "/data", 100*gb, 50*gb, 50*gb/17)
	wantEvents(t, "17 days left is past the limit", e.healthRun(0))

	// Space freed and use flat: cleared.
	e.sql(`DELETE FROM host_disk_samples WHERE mountpoint = '/var'`)
	e.diskSeries(e.host, "/var", 100*gb, 30*gb, 0)
	wantEvents(t, "flat", e.healthRun(0), "host_disk_filling_resolved")
}

func TestHostHealth_DiskSamplesPruned(t *testing.T) {
	e := newMonitorEnv(t)
	e.sql(`INSERT INTO host_disk_samples (host_id, mountpoint, sampled_at, total_bytes, used_bytes) VALUES
		($1, '/', $2, 10, 1), ($1, '/', $3, 10, 1)`, e.host, e.start.Add(-100*24*time.Hour), e.start.Add(-time.Hour))
	e.healthRun(0)
	var n int
	if err := e.d.RawQueryRow(e.ctx, `SELECT count(*) FROM host_disk_samples WHERE host_id = $1`, e.host).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Fatalf("want only the recent sample kept, got %d", n)
	}
}

func TestHostHealth_InventoryStale(t *testing.T) {
	e := newMonitorEnv(t)
	e.enableHealth("host_inventory_stale")
	e.sql(`UPDATE hosts SET created_at = $2, last_full_report_at = $3 WHERE id = $1`,
		e.host, e.start.Add(-60*24*time.Hour), e.start.Add(-2*24*time.Hour))
	wantEvents(t, "2 days is under 3", e.healthRun(0))

	got := e.healthRun(2 * 24 * time.Hour)
	wantEvents(t, "raise", got, "host_inventory_stale")
	if !strings.Contains(got[0].Message, "(4 days)") {
		t.Errorf("message %q", got[0].Message)
	}

	// A check-in that says the package list has not changed counts.
	e.sql(`INSERT INTO update_history (id, host_id, packages_count, security_count, timestamp, status, sections_unchanged)
		VALUES ($1, $2, 0, 0, $3, 'success', '{packages}')`, uuid.NewString(), e.host, e.start.Add(2*24*time.Hour+time.Hour))
	wantEvents(t, "confirmed", e.healthRun(2*24*time.Hour+2*time.Hour), "host_inventory_stale_resolved")
}

func TestHostHealth_ContainerRestartLoop(t *testing.T) {
	e := newMonitorEnv(t)
	e.enableHealth("container_restart_loop")
	upsert := func(at time.Time, restarts int32) {
		t.Helper()
		ts := pgtime.From(at)
		if err := e.d.Queries.UpsertDockerContainer(e.ctx, db.UpsertDockerContainerParams{
			ID: "c-" + e.host, HostID: e.host, ContainerID: "abc123", Name: "api", ImageName: "acme/api", ImageTag: "latest",
			Status: "running", Ports: []byte("{}"), Labels: []byte("{}"),
			CreatedAt: ts, UpdatedAt: ts, LastChecked: ts, RestartCount: restarts,
		}); err != nil {
			t.Fatal(err)
		}
	}
	// Restarts from before the container was first seen do not count.
	upsert(e.start, 40)
	wantEvents(t, "first report", e.healthRun(0))

	upsert(e.start.Add(5*time.Minute), 42)
	wantEvents(t, "2 restarts is under 3", e.healthRun(5*time.Minute))

	upsert(e.start.Add(10*time.Minute), 44)
	got := e.healthRun(10 * time.Minute)
	wantEvents(t, "raise", got, "container_restart_loop")
	if !strings.Contains(got[0].Message, "restarted 4 times within 30 minutes, 44 times in all") {
		t.Errorf("message %q", got[0].Message)
	}

	// A new window began, but the window before it still shows the loop.
	upsert(e.start.Add(35*time.Minute), 44)
	wantEvents(t, "new window keeps the loop", e.healthRun(35*time.Minute))

	// Nothing more from the host: after 30 minutes the loop has aged out.
	wantEvents(t, "aged out", e.healthRun(70*time.Minute), "container_restart_loop_resolved")
}

func TestHostHealth_ComplianceDrop(t *testing.T) {
	e := newMonitorEnv(t)
	e.enableHealth("compliance_score_dropped")
	profile := "prof-" + uuid.NewString()
	e.sql(`INSERT INTO compliance_profiles (id, name, type, updated_at) VALUES ($1, 'CIS Level 1', 'openscap', now())`, profile)
	scan := func(day int, score float64, rules int) {
		t.Helper()
		e.sql(`INSERT INTO compliance_score_history (host_id, profile_id, score, total_rules, completed_at) VALUES ($1, $2, $3, $4, $5)`,
			e.host, profile, score, rules, e.start.Add(time.Duration(day)*24*time.Hour))
	}
	scan(-3, 90, 100)
	scan(-2, 50, 150) // half as many rules again: not compared
	wantEvents(t, "rule count changed", e.healthRun(0))

	scan(-1, 40, 150)
	got := e.healthRun(15 * time.Minute)
	wantEvents(t, "raise", got, "compliance_score_dropped")
	if !strings.Contains(got[0].Message, "CIS Level 1 score on web1 fell from 50.0% to 40.0%") {
		t.Errorf("message %q", got[0].Message)
	}

	// Partly back: still below the score it fell from, so it stays open.
	scan(0, 45, 150)
	wantEvents(t, "partly recovered", e.healthRun(30*time.Minute))
	if n := e.activeAlerts("compliance_score_dropped"); n != 1 {
		t.Fatalf("active = %d", n)
	}
	scan(1, 49.5, 150)
	wantEvents(t, "recovered", e.healthRun(45*time.Minute), "compliance_score_dropped_resolved")
}

// driftGroup puts web1 and three more Linux hosts in one group and returns
// the three others.
func (e *monitorEnv) driftGroup() (string, [3]string) {
	e.t.Helper()
	group := "grp-" + uuid.NewString()
	e.sql(`INSERT INTO host_groups (id, name, updated_at) VALUES ($1, 'web', now())`, group)
	peers := [3]string{e.addHost("web2"), e.addHost("web3"), e.addHost("web4")}
	for _, h := range append([]string{e.host}, peers[:]...) {
		e.sql(`INSERT INTO host_group_memberships (id, host_id, host_group_id) VALUES ($1, $2, $3)`, uuid.NewString(), h, group)
	}
	return group, peers
}

func (e *monitorEnv) installPackage(hostID, pkgID, version string) {
	e.t.Helper()
	e.sql(`INSERT INTO host_packages (id, host_id, package_id, current_version) VALUES ($1, $2, $3, $4)`,
		uuid.NewString(), hostID, pkgID, version)
}

func TestHostHealth_GroupDrift(t *testing.T) {
	e := newMonitorEnv(t)
	e.enableHealth("host_group_drift")
	group, peers := e.driftGroup()
	var pkgs []string
	for _, name := range []string{"auditd", "chrony", "fail2ban", "rsyslog", "sudo"} {
		id := e.addPackage(name + "-" + group[:12])
		pkgs = append(pkgs, id)
		for _, h := range peers {
			e.installPackage(h, id, "1.0")
		}
	}
	// web1 lacks four common packages and runs another version of the fifth.
	e.installPackage(e.host, pkgs[4], "0.9")
	// Winget and Windows Update rows for common packages do not count as having them.
	wingetRow, wuaRow := uuid.NewString(), uuid.NewString()
	e.sql(`INSERT INTO host_packages (id, host_id, package_id, current_version, winget_id) VALUES ($1, $2, $3, '1.0', 'Vendor.Auditd')`,
		wingetRow, e.host, pkgs[0])
	e.sql(`INSERT INTO host_packages (id, host_id, package_id, current_version, wua_guid) VALUES ($1, $2, $3, '1.0', 'c0ffee00-0000-4000-8000-000000000001')`,
		wuaRow, e.host, pkgs[1])
	for _, h := range peers {
		e.sql(`INSERT INTO host_security_configs (host_id, path, sha256) VALUES ($1, '/etc/ssh/sshd_config', 'aaa')`, h)
	}
	e.sql(`INSERT INTO host_security_configs (host_id, path, sha256) VALUES ($1, '/etc/ssh/sshd_config', 'bbb')`, e.host)

	got := e.healthRun(0)
	wantEvents(t, "raise", got, "host_group_drift")
	p := got[0]
	if p.Severity != "informational" || p.ReferenceID != "drift:"+group+":"+e.host {
		t.Errorf("severity %s reference %s", p.Severity, p.ReferenceID)
	}
	for _, s := range []string{"4 common packages missing", "1 package at a different version", "1 config file that differs", "/etc/ssh/sshd_config"} {
		if !strings.Contains(p.Message, s) {
			t.Errorf("message %q lacks %q", p.Message, s)
		}
	}

	// web1 gets the missing packages: 2 differences left, under 5.
	e.sql(`DELETE FROM host_packages WHERE id IN ($1, $2)`, wingetRow, wuaRow)
	for _, id := range pkgs[:4] {
		e.installPackage(e.host, id, "1.0")
	}
	wantEvents(t, "fixed", e.healthRun(2*time.Hour), "host_group_drift_resolved")
}

func TestHostHealthReport(t *testing.T) {
	e := newMonitorEnv(t)
	other := e.addHost("db1")
	for _, h := range []string{e.host, other} {
		e.sql(`UPDATE hosts SET needs_reboot = true, needs_reboot_since = $2 WHERE id = $1`, h, e.start.Add(-10*24*time.Hour))
	}
	e.sql(`UPDATE alert_config SET metadata = '{"threshold": 9}' WHERE alert_type = 'host_reboot_overdue'`)

	all, err := HostHealthReport(e.ctx, e.d, nil, e.start)
	if err != nil {
		t.Fatal(err)
	}
	if len(all) != len(healthChecks) {
		t.Fatalf("want %d checks, got %d", len(healthChecks), len(all))
	}
	var reboot HostHealthCheckReport
	for _, c := range all {
		if c.Findings == nil {
			t.Errorf("%s: findings must be an empty list, not null", c.AlertType)
		}
		if c.AlertType == "host_reboot_overdue" {
			reboot = c
		}
	}
	// Alerts are off, but the report still shows what the check finds.
	if reboot.Enabled || reboot.Threshold != 9 || reboot.Label != "Reboot overdue" || len(reboot.Findings) != 2 {
		t.Fatalf("reboot check %+v", reboot)
	}

	one, err := HostHealthReport(e.ctx, e.d, &other, e.start)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range one {
		for _, f := range c.Findings {
			if f.HostID != other {
				t.Errorf("%s: finding for %s in a report for %s", c.AlertType, f.HostID, other)
			}
		}
		if c.AlertType == "host_reboot_overdue" && (len(c.Findings) != 1 || c.Findings[0].HostName != "db1") {
			t.Errorf("one-host reboot findings %+v", c.Findings)
		}
	}
	// The report raises nothing.
	if n := e.activeAlerts("host_reboot_overdue"); n != 0 {
		t.Fatalf("report created %d alerts", n)
	}
}

func TestForecastDisk(t *testing.T) {
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	row := func(slope, r2 float64, samples int64, span time.Duration, age time.Duration) db.ListDiskFillTrendsRow {
		r := db.ListDiskFillTrendsRow{Slope: slope, R2: r2, Samples: samples, SpanSeconds: span.Seconds(), LastUsed: 60 * gb, LastTotal: 100 * gb}
		r.LastSampled.Time, r.LastSampled.Valid = now.Add(-age), true
		return r
	}
	perDay := float64(4*gb) / 86400
	for _, tc := range []struct {
		name     string
		row      db.ListDiskFillTrendsRow
		days     float64
		reliable bool
	}{
		{"steady growth", row(perDay, 0.9, 30, 5*24*time.Hour, time.Hour), 10, true},
		{"too few samples", row(perDay, 0.9, 10, 5*24*time.Hour, time.Hour), 10, false},
		{"too short", row(perDay, 0.9, 30, 2*24*time.Hour, time.Hour), 10, false},
		{"poor fit", row(perDay, 0.3, 30, 5*24*time.Hour, time.Hour), 10, false},
		{"stale", row(perDay, 0.9, 30, 5*24*time.Hour, 4*time.Hour), 10, false},
	} {
		f := forecastDisk(tc.row, now)
		if f.reliable != tc.reliable || f.daysLeft < tc.days-0.01 || f.daysLeft > tc.days+0.01 {
			t.Errorf("%s: days %.2f reliable %v", tc.name, f.daysLeft, f.reliable)
		}
	}
	if f := forecastDisk(row(-perDay, 0.9, 30, 5*24*time.Hour, time.Hour), now); !f.fresh || f.reliable || f.daysLeft < 1e9 {
		t.Errorf("shrinking disk: %+v", f)
	}
}

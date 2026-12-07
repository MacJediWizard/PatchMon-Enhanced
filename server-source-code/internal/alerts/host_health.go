package alerts

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"slices"
	"strings"
	"time"

	"github.com/PatchMon/PatchMon/server-source-code/internal/database"
	"github.com/PatchMon/PatchMon/server-source-code/internal/db"
	"github.com/PatchMon/PatchMon/server-source-code/internal/notifications"
	"github.com/PatchMon/PatchMon/server-source-code/internal/pgtime"
	"github.com/PatchMon/PatchMon/server-source-code/internal/store"
	"github.com/jackc/pgx/v5"
)

// HostHealthReferenceType marks notifications about one host health
// condition. The reference id is the condition key.
const HostHealthReferenceType = "host_health"

const (
	// diskSampleRetention is how long disk samples are kept.
	diskSampleRetention = 90 * 24 * time.Hour
	// diskTrendWindow is the stretch of samples the disk forecast fits.
	diskTrendWindow = 14 * 24 * time.Hour
	// A forecast needs this much data, and a line that fits it this well
	// (r2, 0 to 1), before it can raise an alert.
	diskMinSamples = 24
	diskMinSpan    = 3 * 24 * time.Hour
	diskMinR2      = 0.5
	// diskFreshness is how recent the latest sample must be.
	diskFreshness = 3 * time.Hour
	// diskClearFactor keeps a disk alert open until the forecast is this many
	// times the threshold, so a forecast near the limit does not flap.
	diskClearFactor = 1.5
	// restartWindow is the span container restarts are counted over.
	restartWindow = 30 * time.Minute
	// complianceRuleChange is how much the number of rules may change between
	// two scans for their scores to still be compared (0.2 = 20%).
	complianceRuleChange = 0.2
	// maxHealthExamples caps the names listed in one drift message.
	maxHealthExamples = 5
)

// healthInput is what a host health check reads besides the database.
type healthInput struct {
	threshold      int
	hostID         *string // nil: every host
	now            time.Time
	active         map[string]activeSecurityAlert // nil in the report
	updateInterval time.Duration
}

type healthCheck struct {
	alertType        string
	resolvedType     string
	label            string // plain words for titles, e.g. "Reboot overdue"
	defaultSeverity  string
	defaultThreshold int
	resolvedReason   string
	conditions       func(ctx context.Context, d *database.DB, in healthInput) ([]securityCondition, error)
}

var healthChecks = []healthCheck{
	{
		alertType: "host_patch_sla_breached", resolvedType: "host_patch_sla_breached_resolved",
		label: "Security updates waiting too long", defaultSeverity: "warning", defaultThreshold: 14,
		resolvedReason: "the overdue security updates were installed", conditions: patchSLAConditions,
	},
	{
		alertType: "host_reboot_overdue", resolvedType: "host_reboot_overdue_resolved",
		label: "Reboot overdue", defaultSeverity: "warning", defaultThreshold: 7,
		resolvedReason: "the host was rebooted", conditions: rebootOverdueConditions,
	},
	{
		alertType: "host_disk_filling", resolvedType: "host_disk_filling_resolved",
		label: "Disk filling up", defaultSeverity: "warning", defaultThreshold: 14,
		resolvedReason: "the disk is no longer on track to fill soon", conditions: diskFillingConditions,
	},
	{
		alertType: "host_inventory_stale", resolvedType: "host_inventory_stale_resolved",
		label: "Package list out of date", defaultSeverity: "warning", defaultThreshold: 3,
		resolvedReason: "the host sent its package list again", conditions: inventoryStaleConditions,
	},
	{
		alertType: "container_restart_loop", resolvedType: "container_restart_loop_resolved",
		label: "Container restarting", defaultSeverity: "warning", defaultThreshold: 3,
		resolvedReason: "the container stopped restarting", conditions: containerRestartConditions,
	},
	{
		alertType: "compliance_score_dropped", resolvedType: "compliance_score_dropped_resolved",
		label: "Compliance score dropped", defaultSeverity: "warning", defaultThreshold: 5,
		resolvedReason: "the compliance score recovered", conditions: complianceDropConditions,
	},
	{
		alertType: "host_group_drift", resolvedType: "host_group_drift_resolved",
		label: "Different from its group", defaultSeverity: "informational", defaultThreshold: 5,
		resolvedReason: "the host matches the rest of its group again", conditions: groupDriftConditions,
	},
}

func init() {
	for _, chk := range healthChecks {
		notifications.RegisterCancelPair(chk.resolvedType, chk.alertType)
	}
}

// HostHealthAlertTypes lists the alert types the host health monitor raises.
func HostHealthAlertTypes() []string {
	out := make([]string, len(healthChecks))
	for i, chk := range healthChecks {
		out[i] = chk.alertType
	}
	return out
}

// ProcessHostHealthMonitor runs the host health checks that are due and turns
// what they find into alerts. It also deletes old disk samples.
func ProcessHostHealthMonitor(ctx context.Context, d *database.DB, tenantHost string, emit *notifications.Emitter, log *slog.Logger) (int, error) {
	return processHostHealthMonitor(ctx, d, tenantHost, emit, log, time.Now())
}

func processHostHealthMonitor(ctx context.Context, d *database.DB, tenantHost string, emit *notifications.Emitter, log *slog.Logger, now time.Time) (int, error) {
	// Samples are recorded whether or not the disk alert is on, so they are
	// pruned whether or not it is on.
	if err := d.Queries.DeleteHostDiskSamplesBefore(ctx, pgtime.FromPtrTz(ptrTime(now.Add(-diskSampleRetention)))); err != nil {
		log.Warn("host_health: pruning disk samples failed", "error", err)
	}

	enabled, err := IsAlertsEnabled(ctx, d)
	if err != nil || !enabled {
		if err == nil {
			for _, chk := range healthChecks {
				emit.ClearConditions(ctx, tenantHost, chk.alertType)
			}
		}
		log.Debug("host_health: alerts disabled")
		return 0, nil
	}

	type dueCheck struct {
		healthCheck
		cfg *store.AlertConfigWithUser
	}
	var due []dueCheck
	for _, chk := range healthChecks {
		cfg, err := GetConfigForType(ctx, d, chk.alertType)
		if errors.Is(err, pgx.ErrNoRows) || (err == nil && !cfg.IsEnabled) {
			emit.ClearConditions(ctx, tenantHost, chk.alertType)
			continue
		}
		if err != nil {
			log.Debug("host_health: config lookup failed", "alert_type", chk.alertType, "error", err)
			continue
		}
		if !emit.ClaimCheckDue(ctx, tenantHost, chk.alertType, thresholdInterval(cfg), now) {
			continue
		}
		due = append(due, dueCheck{healthCheck: chk, cfg: cfg})
	}
	if len(due) == 0 {
		return 0, nil
	}

	release := func() {
		for _, chk := range due {
			emit.ReleaseCheck(ctx, tenantHost, chk.alertType)
		}
	}
	down, err := activeAlertsByHostID(ctx, d, "host_down")
	if err != nil {
		release()
		return 0, err
	}
	interval, err := hostUpdateInterval(ctx, d)
	if err != nil {
		release()
		return 0, err
	}

	created := 0
	for _, chk := range due {
		n, retry, err := evaluateHealthCheck(ctx, d, tenantHost, emit, chk.healthCheck, chk.cfg, down, interval, now)
		if err != nil {
			log.Warn("host_health: evaluation failed", "alert_type", chk.alertType, "error", err)
		}
		if err != nil || retry {
			emit.ReleaseCheck(ctx, tenantHost, chk.alertType)
		}
		created += n
	}
	return created, nil
}

func evaluateHealthCheck(ctx context.Context, d *database.DB, tenantHost string, emit *notifications.Emitter, chk healthCheck, cfg *store.AlertConfigWithUser, down map[string]activeThresholdAlert, interval time.Duration, now time.Time) (int, bool, error) {
	active, err := activeAlertsByCondition(ctx, d, chk.alertType)
	if err != nil {
		return 0, false, err
	}
	conds, err := chk.conditions(ctx, d, healthInput{
		threshold: parseThreshold(cfg, chk.defaultThreshold), now: now, active: active, updateInterval: interval,
	})
	if err != nil {
		return 0, false, err
	}
	// A host that is down already has a host_down alert, so it gets no new
	// health alert; one raised before it went down stays open without
	// reminders until it is back.
	kept := conds[:0]
	for _, c := range conds {
		if _, isDown := down[c.hostID]; isDown {
			if _, open := active[c.ref]; !open {
				continue
			}
			c.hold = true
		}
		kept = append(kept, c)
	}
	run := conditionRun{
		alertType: chk.alertType, resolvedType: chk.resolvedType, label: chk.label,
		defaultSeverity: chk.defaultSeverity, resolvedReason: chk.resolvedReason,
		referenceType: HostHealthReferenceType, cfg: cfg,
	}
	return evaluateConditions(ctx, d, tenantHost, emit, nil, run, kept, active, now)
}

// hostUpdateInterval is how often agents are told to send a full report.
func hostUpdateInterval(ctx context.Context, d *database.DB) (time.Duration, error) {
	s, err := d.Queries.GetFirstSettings(ctx)
	if errors.Is(err, pgx.ErrNoRows) {
		return time.Hour, nil
	}
	if err != nil {
		return 0, err
	}
	if s.UpdateInterval <= 0 {
		return time.Hour, nil
	}
	return time.Duration(s.UpdateInterval) * time.Minute, nil
}

// HostHealthFinding is one problem a host health check found.
type HostHealthFinding struct {
	Ref      string                 `json:"ref"`
	HostID   string                 `json:"host_id"`
	HostName string                 `json:"host_name"`
	Title    string                 `json:"title"`
	Message  string                 `json:"message"`
	Details  map[string]interface{} `json:"details,omitempty"`
}

// HostHealthCheckReport is one check's current findings, for the host health
// page. It is filled whether or not the check's alert is turned on.
type HostHealthCheckReport struct {
	AlertType string              `json:"alert_type"`
	Label     string              `json:"label"`
	Enabled   bool                `json:"enabled"`
	Threshold int                 `json:"threshold"`
	Findings  []HostHealthFinding `json:"findings"`
}

// HostHealthReport runs every host health check without raising alerts,
// for all hosts or for one (hostID).
func HostHealthReport(ctx context.Context, d *database.DB, hostID *string, now time.Time) ([]HostHealthCheckReport, error) {
	interval, err := hostUpdateInterval(ctx, d)
	if err != nil {
		return nil, err
	}
	out := make([]HostHealthCheckReport, 0, len(healthChecks))
	for _, chk := range healthChecks {
		r := HostHealthCheckReport{AlertType: chk.alertType, Label: chk.label, Threshold: chk.defaultThreshold, Findings: []HostHealthFinding{}}
		cfg, err := GetConfigForType(ctx, d, chk.alertType)
		switch {
		case err == nil:
			r.Enabled = cfg.IsEnabled
			r.Threshold = parseThreshold(cfg, chk.defaultThreshold)
		case !errors.Is(err, pgx.ErrNoRows):
			return nil, err
		}
		conds, err := chk.conditions(ctx, d, healthInput{threshold: r.Threshold, hostID: hostID, now: now, updateInterval: interval})
		if err != nil {
			return nil, fmt.Errorf("%s: %w", chk.alertType, err)
		}
		for _, c := range conds {
			r.Findings = append(r.Findings, HostHealthFinding{
				Ref: c.ref, HostID: c.hostID, HostName: c.hostName, Title: c.title, Message: c.message, Details: c.meta,
			})
		}
		out = append(out, r)
	}
	return out, nil
}

func ptrTime(t time.Time) *time.Time { return &t }

func days(n int) time.Duration { return time.Duration(n) * 24 * time.Hour }

func plural(n int64, one, many string) string {
	if n == 1 {
		return fmt.Sprintf("1 %s", one)
	}
	return fmt.Sprintf("%d %s", n, many)
}

func formatDay(t time.Time) string { return t.UTC().Format("2006-01-02") }

// patchSLAConditions flags hosts with security updates pending longer than
// the threshold, in days.
func patchSLAConditions(ctx context.Context, d *database.DB, in healthInput) ([]securityCondition, error) {
	rows, err := d.Queries.ListHostsSecurityPendingSince(ctx, db.ListHostsSecurityPendingSinceParams{
		Cutoff: pgtime.From(in.now.Add(-days(in.threshold))), HostID: in.hostID,
	})
	if err != nil {
		return nil, err
	}
	out := make([]securityCondition, 0, len(rows))
	for _, r := range rows {
		host := displayName(r.FriendlyName, r.Hostname, r.HostID)
		oldest := r.Oldest.Time
		waited := int(in.now.Sub(oldest).Hours() / 24)
		verb := "have"
		if r.Overdue == 1 {
			verb = "has"
		}
		out = append(out, securityCondition{
			ref: "patch_sla:" + r.HostID, hostID: r.HostID, hostName: host,
			title: fmt.Sprintf("Security updates waiting too long on %s", host),
			message: fmt.Sprintf("%s on %s %s been waiting more than %d days. The oldest has waited %d days, since %s. Install them or schedule a patch run.",
				plural(r.Overdue, "security update", "security updates"), host, verb, in.threshold, waited, formatDay(oldest)),
			meta: map[string]interface{}{"overdue": r.Overdue, "oldest_since": oldest.UTC().Format(time.RFC3339), "threshold_days": in.threshold},
		})
	}
	return out, nil
}

// rebootOverdueConditions flags hosts that have needed a reboot for longer
// than the threshold, in days.
func rebootOverdueConditions(ctx context.Context, d *database.DB, in healthInput) ([]securityCondition, error) {
	rows, err := d.Queries.ListHostsRebootOverdue(ctx, db.ListHostsRebootOverdueParams{
		Cutoff: pgtime.FromPtrTz(ptrTime(in.now.Add(-days(in.threshold)))), HostID: in.hostID,
	})
	if err != nil {
		return nil, err
	}
	out := make([]securityCondition, 0, len(rows))
	for _, r := range rows {
		host := displayName(r.FriendlyName, r.Hostname, r.HostID)
		since := r.NeedsRebootSince.Time
		waited := int(in.now.Sub(since).Hours() / 24)
		msg := fmt.Sprintf("%s has needed a reboot for %d days, since %s.", host, waited, formatDay(since))
		meta := map[string]interface{}{"needs_reboot_since": since.UTC().Format(time.RFC3339), "threshold_days": in.threshold}
		if r.RebootReason != nil && *r.RebootReason != "" {
			msg += " Reason: " + *r.RebootReason + "."
			meta["reboot_reason"] = *r.RebootReason
		}
		msg += " Updates that need a reboot are not in effect until it restarts."
		out = append(out, securityCondition{
			ref: "reboot:" + r.HostID, hostID: r.HostID, hostName: host,
			title: fmt.Sprintf("Reboot overdue on %s", host), message: msg, meta: meta,
		})
	}
	return out, nil
}

// diskForecast is what a disk's trend says about when it fills.
type diskForecast struct {
	daysLeft    float64 // +Inf when it is not growing
	growthDay   float64 // bytes per day
	usedPercent float64
	reliable    bool // enough recent data and a good enough fit to alert on
	fresh       bool // the latest sample is recent
}

func forecastDisk(r db.ListDiskFillTrendsRow, now time.Time) diskForecast {
	f := diskForecast{daysLeft: math.Inf(1), growthDay: r.Slope * 86400}
	if r.LastTotal > 0 {
		f.usedPercent = float64(r.LastUsed) / float64(r.LastTotal) * 100
	}
	f.fresh = now.Sub(r.LastSampled.Time) <= diskFreshness
	if r.Slope > 0 && r.LastTotal > 0 {
		free := float64(r.LastTotal - r.LastUsed)
		f.daysLeft = math.Max(free, 0) / r.Slope / 86400
	}
	f.reliable = f.fresh && r.Samples >= diskMinSamples &&
		r.SpanSeconds >= diskMinSpan.Seconds() && r.R2 >= diskMinR2 && r.Slope > 0
	return f
}

func formatBytes(b float64) string {
	const unit = 1024
	if b < unit {
		return fmt.Sprintf("%.0f B", b)
	}
	div, exp := float64(unit), 0
	for n := b / unit; n >= unit && exp < 4; n /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %cB", b/div, "KMGTP"[exp])
}

// diskFillingConditions flags disks whose use is growing steadily enough to
// fill them within the threshold, in days. An open alert stays open until
// the forecast moves past 1.5 times the threshold.
func diskFillingConditions(ctx context.Context, d *database.DB, in healthInput) ([]securityCondition, error) {
	rows, err := d.Queries.ListDiskFillTrends(ctx, db.ListDiskFillTrendsParams{
		Since: pgtime.FromPtrTz(ptrTime(in.now.Add(-diskTrendWindow))), HostID: in.hostID,
	})
	if err != nil {
		return nil, err
	}
	var out []securityCondition
	for _, r := range rows {
		ref := "disk:" + r.HostID + ":" + r.Mountpoint
		f := forecastDisk(r, in.now)
		limit := float64(in.threshold)
		_, open := in.active[ref]
		switch {
		case f.reliable && f.daysLeft < limit:
		case open && f.fresh && f.daysLeft < limit*diskClearFactor:
		default:
			continue
		}
		host := displayName(r.FriendlyName, r.Hostname, r.HostID)
		left := int(math.Floor(f.daysLeft))
		full := in.now.Add(time.Duration(f.daysLeft * float64(24*time.Hour)))
		out = append(out, securityCondition{
			ref: ref, hostID: r.HostID, hostName: host,
			title: fmt.Sprintf("Disk %s on %s is filling up", r.Mountpoint, host),
			message: fmt.Sprintf("%s on %s is %.0f%% full and has grown about %s a day over the last two weeks. At this rate it is full in about %s, around %s.",
				r.Mountpoint, host, f.usedPercent, formatBytes(f.growthDay), plural(int64(left), "day", "days"), formatDay(full)),
			meta: map[string]interface{}{
				"mountpoint": r.Mountpoint, "days_left": math.Round(f.daysLeft*10) / 10,
				"used_percent": math.Round(f.usedPercent*10) / 10, "growth_bytes_per_day": math.Round(f.growthDay),
				"full_on": formatDay(full),
			},
		})
	}
	return out, nil
}

// inventoryStaleConditions flags hosts that have not sent or confirmed their
// package list for longer than the threshold, in days, or twice the report
// interval if that is longer.
func inventoryStaleConditions(ctx context.Context, d *database.DB, in healthInput) ([]securityCondition, error) {
	rows, err := d.Queries.ListHostInventoryFreshness(ctx, in.hostID)
	if err != nil {
		return nil, err
	}
	limit := max(days(in.threshold), 2*in.updateInterval)
	var out []securityCondition
	for _, r := range rows {
		if !r.PackagesAt.Valid || in.now.Sub(r.PackagesAt.Time) <= limit {
			continue
		}
		host := displayName(r.FriendlyName, r.Hostname, r.HostID)
		at := r.PackagesAt.Time
		out = append(out, securityCondition{
			ref: "inventory:" + r.HostID, hostID: r.HostID, hostName: host,
			title: fmt.Sprintf("Package list out of date on %s", host),
			message: fmt.Sprintf("PatchMon has not had a package list from %s since %s (%d days). Its updates and security status may be out of date. The host is still checking in, so the agent may be failing to read its packages.",
				host, formatDay(at), int(in.now.Sub(at).Hours()/24)),
			meta: map[string]interface{}{"packages_at": at.UTC().Format(time.RFC3339), "threshold_days": in.threshold},
		})
	}
	return out, nil
}

// containerRestartConditions flags containers that restarted at least the
// threshold number of times within 30 minutes.
func containerRestartConditions(ctx context.Context, d *database.DB, in healthInput) ([]securityCondition, error) {
	rows, err := d.Queries.ListContainerRestartWindows(ctx, db.ListContainerRestartWindowsParams{
		FreshSince: pgtime.From(in.now.Add(-restartWindow)), HostID: in.hostID, MinRestarts: int32(in.threshold),
	})
	if err != nil {
		return nil, err
	}
	out := make([]securityCondition, 0, len(rows))
	for _, r := range rows {
		host := displayName(r.FriendlyName, r.Hostname, r.HostID)
		out = append(out, securityCondition{
			ref: "restart:" + r.HostID + ":" + r.ContainerID, hostID: r.HostID, hostName: host,
			title: fmt.Sprintf("Container %s keeps restarting on %s", r.Name, host),
			message: fmt.Sprintf("Container %s (image %s) on %s restarted %s within 30 minutes, %d times in all. Check its logs for why it stops.",
				r.Name, r.ImageName, host, plural(int64(r.RecentRestarts), "time", "times"), r.RestartCount),
			meta: map[string]interface{}{
				"container_id": r.ContainerID, "container_name": r.Name, "image_name": r.ImageName,
				"recent_restarts": r.RecentRestarts, "restart_count": r.RestartCount,
			},
		})
	}
	return out, nil
}

// complianceDropConditions flags compliance scores that fell by more than the
// threshold, in percentage points, between a host's last two scans of one
// profile. Scans whose number of rules changed a lot are not compared. An
// open alert stays open until the score is back within a point of the score
// it fell from.
func complianceDropConditions(ctx context.Context, d *database.DB, in healthInput) ([]securityCondition, error) {
	rows, err := d.Queries.ListComplianceScorePairs(ctx, in.hostID)
	if err != nil {
		return nil, err
	}
	var out []securityCondition
	for _, r := range rows {
		ref := "compliance:" + r.HostID + ":" + r.ProfileID
		prev := r.PrevScore
		comparable := r.PrevTotalRules > 0 &&
			math.Abs(float64(r.TotalRules-r.PrevTotalRules))/float64(r.PrevTotalRules) <= complianceRuleChange
		dropped := comparable && r.Score < prev-float64(in.threshold)
		if !dropped {
			a, open := in.active[ref]
			from, ok := a.meta["prev_score"].(float64)
			if !open || !ok || r.Score >= from-1 {
				continue
			}
			prev = from
		}
		host := displayName(r.FriendlyName, r.Hostname, r.HostID)
		out = append(out, securityCondition{
			ref: ref, hostID: r.HostID, hostName: host,
			title: fmt.Sprintf("Compliance score dropped on %s", host),
			message: fmt.Sprintf("The %s score on %s fell from %.1f%% to %.1f%% (scan of %s). A change on the host may have undone a hardening setting.",
				r.ProfileName, host, prev, r.Score, formatDay(r.CompletedAt.Time)),
			meta: map[string]interface{}{
				"profile_id": r.ProfileID, "profile_name": r.ProfileName,
				"score": r.Score, "prev_score": prev, "threshold_points": in.threshold,
			},
		})
	}
	return out, nil
}

type groupDrift struct {
	groupID, groupName, hostID, hostName string
	missing, different, configs          int64
	packages, paths                      []string
}

// groupDriftConditions flags hosts that differ from most hosts of the same
// OS in one of their groups by at least the threshold: common packages they
// lack, packages at a different version, and config files with different
// content.
func groupDriftConditions(ctx context.Context, d *database.DB, in healthInput) ([]securityCondition, error) {
	pkgRows, err := d.Queries.ListGroupPackageDrift(ctx, in.hostID)
	if err != nil {
		return nil, err
	}
	cfgRows, err := d.Queries.ListGroupConfigDrift(ctx, in.hostID)
	if err != nil {
		return nil, err
	}
	byRef := map[string]*groupDrift{}
	get := func(groupID, groupName, hostID, friendly string, hostname *string) *groupDrift {
		ref := "drift:" + groupID + ":" + hostID
		g := byRef[ref]
		if g == nil {
			g = &groupDrift{groupID: groupID, groupName: groupName, hostID: hostID, hostName: displayName(friendly, hostname, hostID)}
			byRef[ref] = g
		}
		return g
	}
	for _, r := range pkgRows {
		g := get(r.GroupID, r.GroupName, r.HostID, r.FriendlyName, r.Hostname)
		g.missing, g.different, g.packages = r.Missing, r.Different, r.Examples
	}
	for _, r := range cfgRows {
		g := get(r.GroupID, r.GroupName, r.HostID, r.FriendlyName, r.Hostname)
		g.configs, g.paths = r.Different, r.Paths
	}

	var out []securityCondition
	for ref, g := range byRef {
		total := g.missing + g.different + g.configs
		if total < int64(in.threshold) {
			continue
		}
		var parts []string
		if g.missing > 0 {
			parts = append(parts, plural(g.missing, "common package missing", "common packages missing"))
		}
		if g.different > 0 {
			parts = append(parts, plural(g.different, "package at a different version", "packages at a different version"))
		}
		if g.configs > 0 {
			parts = append(parts, plural(g.configs, "config file that differs", "config files that differ"))
		}
		examples := append(append([]string{}, g.paths...), g.packages...)
		msg := fmt.Sprintf("%s differs from most hosts with the same OS in group %q: %s.", g.hostName, g.groupName, strings.Join(parts, ", "))
		if len(examples) > 0 {
			msg += " For example: " + strings.Join(examples[:min(len(examples), maxHealthExamples)], ", ") + "."
		}
		out = append(out, securityCondition{
			ref: ref, hostID: g.hostID, hostName: g.hostName,
			title:   fmt.Sprintf("%s differs from its group %s", g.hostName, g.groupName),
			message: msg,
			meta: map[string]interface{}{
				"group_id": g.groupID, "group_name": g.groupName,
				"missing_packages": g.missing, "different_packages": g.different, "different_configs": g.configs,
				"package_examples": g.packages, "config_paths": g.paths,
			},
		})
	}
	// Map order is random; keep the report and alert order stable.
	slices.SortFunc(out, func(a, b securityCondition) int { return strings.Compare(a.ref, b.ref) })
	return out, nil
}

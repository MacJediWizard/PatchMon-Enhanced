package notifications

import (
	"context"
	"encoding/csv"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/PatchMon/PatchMon/server-source-code/internal/ai/insights"
	"github.com/PatchMon/PatchMon/server-source-code/internal/database"
	"github.com/PatchMon/PatchMon/server-source-code/internal/store"
)

// aiBriefHeading warns that the brief is written by AI.
const aiBriefHeading = "AI summary (may be wrong; check before acting)"

// writeSecuritySection writes the security watchdog section: host counts,
// the AI brief when it is on, events seen in the period and shared problems.
func writeSecuritySection(ctx context.Context, body *strings.Builder, cw *csv.Writer, d *database.DB,
	scope map[string]struct{}, top int, baseURL string, opts ReportOptions,
) {
	esc := TemplateEscape
	now := opts.Now
	if now.IsZero() {
		now = time.Now()
	}
	b, err := store.NewSecurityStore(d).Brief(ctx, opts.Hours, scope, now)
	body.WriteString(sectionHeader("Security Watchdog"))
	if err != nil {
		body.WriteString(`<p style="color:#64748b;font-size:14px;">Security data is not available.</p>`)
		return
	}
	sum := b.Summary
	fmt.Fprintf(body, `<p style="color:#64748b;font-size:13px;margin:0 0 12px;">Last %s.</p>`, esc(periodText(b.Hours)))
	if sum.EnabledHosts == 0 {
		body.WriteString(`<p style="color:#64748b;font-size:14px;">The security watchdog is not on for any host in this report.</p>`)
		_ = cw.Write([]string{"security_watchdog", "watched_hosts", "0"})
		return
	}

	body.WriteString(`<table width="100%" cellpadding="0" cellspacing="0" style="margin-bottom:16px;"><tr>`)
	writeKPICard(body, strconv.Itoa(sum.EnabledHosts), "Watched Hosts", "#2563eb")
	writeKPICard(body, strconv.Itoa(b.Input.AttentionHosts), "Need a Look", criticalColor(b.Input.AttentionHosts))
	writeKPICard(body, strconv.Itoa(sum.OpenEvents), "Open Events", "#d97706")
	writeKPICard(body, strconv.Itoa(sum.CriticalEvents), "Critical Events", criticalColor(sum.CriticalEvents))
	body.WriteString(`</tr></table>`)
	_ = cw.Write([]string{"security_watchdog", "watched_hosts", strconv.Itoa(sum.EnabledHosts)})
	_ = cw.Write([]string{"security_watchdog", "need_a_look", strconv.Itoa(b.Input.AttentionHosts)})
	_ = cw.Write([]string{"security_watchdog", "open_events", strconv.Itoa(sum.OpenEvents)})
	_ = cw.Write([]string{"security_watchdog", "critical_events", strconv.Itoa(sum.CriticalEvents)})

	if opts.SecurityBrief != nil {
		if run := opts.SecurityBrief(ctx, b); run != nil && run.Status == insights.StatusOK && run.Output != nil && len(run.Output.Items) > 0 {
			body.WriteString(`<div style="background-color:#f5f3ff;border-left:3px solid #7c3aed;border-radius:4px;padding:12px 16px;margin-bottom:16px;">`)
			fmt.Fprintf(body, `<div style="font-size:12px;font-weight:600;color:#5b21b6;margin-bottom:6px;">%s</div><ul style="margin:0;padding-left:18px;">`, esc(aiBriefHeading))
			for _, it := range run.Output.Items {
				fmt.Fprintf(body, `<li style="font-size:13px;color:#334155;margin:4px 0;">%s</li>`, esc(it.Text))
				_ = cw.Write([]string{"security_ai_brief", run.ID, it.Text})
			}
			body.WriteString(`</ul></div>`)
		}
	}

	body.WriteString(`<h3 style="color:#0f172a;font-size:15px;font-weight:600;margin:16px 0 8px;">Events</h3>`)
	if len(sum.Events) == 0 {
		body.WriteString(`<p style="color:#64748b;font-size:14px;">No open events in this period.</p>`)
	} else {
		body.WriteString(tableOpen([]string{"Host", "Event", "Severity", "Last Seen"}))
		for n, e := range sum.Events {
			if n >= top {
				break
			}
			host := esc(e.HostName)
			if baseURL != "" {
				host = fmt.Sprintf(`<a href="%s/hosts/%s" style="color:#2563eb;text-decoration:none;">%s</a>`, esc(baseURL), esc(e.HostID), esc(e.HostName))
			}
			body.WriteString(tableRow([]string{host, esc(eventLabel(e.Type)), severityBadgeHTML(e.Severity), esc(e.LastSeen.UTC().Format("Jan 2, 2006 15:04 UTC"))}, n%2 == 1))
			_ = cw.Write([]string{"security_event", e.HostName, e.Type + "|" + e.Severity})
		}
		body.WriteString(`</table>`)
	}

	if len(sum.Incidents) > 0 {
		body.WriteString(`<h3 style="color:#0f172a;font-size:15px;font-weight:600;margin:16px 0 8px;">Problems on Several Hosts</h3>`)
		body.WriteString(tableOpen([]string{"What", "Hosts", "Status"}))
		for n, i := range sum.Incidents {
			if n >= top {
				break
			}
			what := eventLabel(i.Kind) + ": " + i.Indicator
			if i.AITitle != nil && *i.AITitle != "" {
				what = *i.AITitle + " (AI name)"
			}
			body.WriteString(tableRow([]string{esc(what), esc(strings.Join(i.HostNames, ", ")), statusBadgeHTML(i.Status)}, n%2 == 1))
			_ = cw.Write([]string{"security_incident", i.Kind + "|" + i.Indicator, i.Status})
		}
		body.WriteString(`</table>`)
	}
}

func periodText(hours int) string {
	switch {
	case hours == 1:
		return "hour"
	case hours%24 == 0 && hours > 24:
		return fmt.Sprintf("%d days", hours/24)
	case hours == 24:
		return "24 hours"
	}
	return fmt.Sprintf("%d hours", hours)
}

// eventLabel turns brute_force into "Brute force".
func eventLabel(code string) string {
	s := strings.ReplaceAll(code, "_", " ")
	if s == "" {
		return s
	}
	return strings.ToUpper(s[:1]) + s[1:]
}

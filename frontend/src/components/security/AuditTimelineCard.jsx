import { useQuery } from "@tanstack/react-query";
import { useState } from "react";
import {
	Legend,
	Line,
	LineChart,
	ResponsiveContainer,
	Tooltip,
	XAxis,
	YAxis,
} from "recharts";
import {
	adminHostsAPI,
	formatError,
	formatRelativeTime,
} from "../../utils/api";
import { describeEvent, EVENT_TYPES } from "./securityLabels";
import { Badge, Card } from "./ui";

export const auditTimelineKey = (hostId, hours) => [
	"host-security-audit-timeline",
	hostId,
	hours,
];

export const AUDIT_RANGES = [
	{ hours: 24, label: "24 hours" },
	{ hours: 168, label: "7 days" },
	{ hours: 720, label: "30 days" },
];

// The counts each report carries, as the server names them. A count is null
// when that report did not carry it (the check is off, or the agent is too
// old to send it), and the line shows a gap there rather than a zero.
export const AUDIT_SERIES = [
	{ key: "privesc", name: "Admin commands", color: "#dc2626" },
	{ key: "su", name: "su use", color: "#7c3aed" },
	{ key: "file_access", name: "Sensitive file changes", color: "#2563eb" },
	{ key: "perm_changes", name: "Permission changes", color: "#0891b2" },
	{ key: "tmp_exec", name: "Programs run from temp folders", color: "#d97706" },
	{ key: "denials", name: "Security module denials", color: "#4b5563" },
];

// The audit events listed under the chart.
export const AUDIT_EVENT_TYPES = new Set([
	"tmp_exec",
	"privesc_anomaly",
	"mac_denial",
	"config_perm_change",
	"sensitive_file_change",
	"audit_anomaly",
]);

const MAX_EVENTS = 10;

const timeLabel = (iso) =>
	new Date(iso).toLocaleString(undefined, {
		month: "short",
		day: "numeric",
		hour: "2-digit",
		minute: "2-digit",
	});

const tickLabel = (hours) => (iso) =>
	hours <= 24
		? new Date(iso).toLocaleTimeString(undefined, {
				hour: "2-digit",
				minute: "2-digit",
			})
		: new Date(iso).toLocaleDateString(undefined, {
				month: "short",
				day: "numeric",
			});

const count = (v) => (typeof v === "number" && Number.isFinite(v) ? v : null);

// auditTotals sums each series over the points; null when no point carried
// it.
export function auditTotals(points) {
	const out = {};
	for (const s of AUDIT_SERIES) {
		let total = null;
		for (const p of points) {
			const v = count(p[s.key]);
			if (v !== null) total = (total ?? 0) + v;
		}
		out[s.key] = total;
	}
	return out;
}

// AuditTimelineChart plots each report's audit counts. Series no report
// carried are left out.
export function AuditTimelineChart({ points, hours, totals }) {
	const series = AUDIT_SERIES.filter((s) => totals[s.key] !== null);
	if (points.length === 0 || series.length === 0) {
		return (
			<p className="text-sm text-secondary-500 dark:text-secondary-300">
				No audit counts in this period. They appear once the admin commands,
				sensitive files or temp folder checks report.
			</p>
		);
	}
	return (
		<div className="h-64" data-testid="audit-timeline-chart">
			<ResponsiveContainer width="100%" height="100%">
				<LineChart data={points}>
					<XAxis
						dataKey="at"
						tickFormatter={tickLabel(hours)}
						minTickGap={40}
						fontSize={12}
					/>
					<YAxis allowDecimals={false} fontSize={12} />
					<Tooltip labelFormatter={timeLabel} />
					<Legend />
					{series.map((s) => (
						<Line
							key={s.key}
							type="monotone"
							dataKey={s.key}
							name={s.name}
							stroke={s.color}
							connectNulls={false}
							dot={false}
						/>
					))}
				</LineChart>
			</ResponsiveContainer>
		</div>
	);
}

// AuditEventList is the host's audit events, newest first, read-only: the
// event list above has the buttons.
export function AuditEventList({ events }) {
	const list = events
		.filter((e) => AUDIT_EVENT_TYPES.has(e.type))
		.sort((a, b) =>
			String(b.last_seen ?? b.first_seen ?? "").localeCompare(
				String(a.last_seen ?? a.first_seen ?? ""),
			),
		);
	return (
		<div className="mt-4">
			<h5 className="text-sm font-medium text-secondary-900 dark:text-white">
				Audit events
			</h5>
			{list.length === 0 ? (
				<p className="mt-1 text-sm text-secondary-500 dark:text-secondary-400">
					None recorded.
				</p>
			) : (
				<ul className="mt-1 divide-y divide-secondary-100 dark:divide-secondary-700">
					{list.slice(0, MAX_EVENTS).map((e) => (
						<li
							key={e.id}
							className="flex flex-wrap items-center gap-2 py-2 text-sm text-secondary-700 dark:text-secondary-200"
						>
							<Badge
								tone={
									e.severity === "critical"
										? "bad"
										: e.severity === "warning"
											? "warn"
											: "info"
								}
							>
								{EVENT_TYPES[e.type] ?? e.type}
							</Badge>
							{e.resolved_at && <Badge tone="muted">Resolved</Badge>}
							<span className="min-w-0 flex-1 break-words">
								{describeEvent(e.type, e.evidence)}
							</span>
							<span className="text-xs text-secondary-500 dark:text-secondary-400">
								{formatRelativeTime(e.last_seen ?? e.first_seen)}
							</span>
						</li>
					))}
				</ul>
			)}
			{list.length > MAX_EVENTS && (
				<p className="mt-1 text-xs text-secondary-500 dark:text-secondary-400">
					Showing the {MAX_EVENTS} most recent of {list.length}. The event list
					above has them all.
				</p>
			)}
		</div>
	);
}

// AuditTimelineCard charts the audit counts of each report over a chosen
// period, with the totals, and lists the host's audit events.
export function AuditTimelineCard({ hostId, events }) {
	const [hours, setHours] = useState(AUDIT_RANGES[0].hours);
	const q = useQuery({
		queryKey: auditTimelineKey(hostId, hours),
		queryFn: () =>
			adminHostsAPI
				.getSecurityAuditTimeline(hostId, hours)
				.then((res) => res.data),
		enabled: !!hostId,
		refetchInterval: 60_000,
	});
	const points = Array.isArray(q.data?.points) ? q.data.points : [];
	const totals = auditTotals(points);
	return (
		<Card
			title="Audit activity over time"
			actions={
				<fieldset className="flex gap-1" aria-label="Period">
					{AUDIT_RANGES.map((r) => (
						<button
							key={r.hours}
							type="button"
							aria-pressed={hours === r.hours}
							className={`rounded px-2 py-1 text-xs ${
								hours === r.hours ? "bg-primary-600 text-white" : "btn-outline"
							}`}
							onClick={() => setHours(r.hours)}
						>
							{r.label}
						</button>
					))}
				</fieldset>
			}
		>
			<p className="mb-2 text-sm text-secondary-600 dark:text-secondary-300">
				What each report counted since the one before it. A gap means that
				report did not include the count.
			</p>
			{q.isLoading ? (
				<p className="text-sm text-secondary-500">Loading…</p>
			) : q.error ? (
				<p className="text-sm text-red-700 dark:text-red-300">
					Could not load the audit activity: {formatError(q.error)}
				</p>
			) : (
				<>
					<AuditTimelineChart points={points} hours={hours} totals={totals} />
					{points.length > 0 && (
						<dl
							className="mt-3 grid grid-cols-2 gap-3 sm:grid-cols-3"
							data-testid="audit-timeline-totals"
						>
							{AUDIT_SERIES.map((s) => (
								<div
									key={s.key}
									className="rounded border border-secondary-200 p-2 dark:border-secondary-600"
								>
									<dt className="text-xs text-secondary-500 dark:text-secondary-400">
										{s.name}
									</dt>
									<dd className="text-sm font-semibold text-secondary-900 dark:text-white">
										{totals[s.key] === null ? "Not reported" : totals[s.key]}
									</dd>
								</div>
							))}
						</dl>
					)}
					{q.data?.truncated && (
						<p className="mt-2 text-xs text-secondary-500 dark:text-secondary-400">
							This period has more reports than the chart can show, so it starts
							at the oldest of the {points.length} most recent.
						</p>
					)}
				</>
			)}
			<AuditEventList events={events ?? []} />
		</Card>
	);
}

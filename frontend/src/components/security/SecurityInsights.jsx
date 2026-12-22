import { keepPreviousData, useQuery } from "@tanstack/react-query";
import { RefreshCw, ShieldCheck } from "lucide-react";
import { useState } from "react";
import { Link } from "react-router-dom";
import { formatError, formatRelativeTime, securityAPI } from "../../utils/api";
import { AiWarning, SecurityAiCard } from "./AiInsights";
import CheckNowButton from "./CheckNowButton";
import { HostHealthCard } from "./HostHealthCard";
import { IncidentTimeline } from "./IncidentTimeline";
import { FleetPatchPriorityCard } from "./PatchPriorityCard";
import SecurityAsk from "./SecurityAsk";
import SecurityHostTable from "./SecurityHostTable";
import SecurityTrendChart from "./SecurityTrendChart";
import SummaryTiles from "./SummaryTiles";
import {
	describeEvent,
	EVENT_TYPES,
	keyLabel,
	POSTURE_ORDER,
	postureInfo,
	TONE_CLASSES,
} from "./securityLabels";
import { Badge, Card, ProcessChain } from "./ui";

const DAY_OPTIONS = [7, 30, 90];

const SEVERITY_TONE = { critical: "bad", warning: "warn", info: "info" };

export const securitySummaryKey = (days) => ["security-summary", days];

const hostLink = (hostId) => `/hosts/${hostId}?tab=security`;

function PostureBreakdown({ postures, total }) {
	const rows = POSTURE_ORDER.filter((k) => postures[k] > 0);
	// Anything the server sends that the list above does not know yet.
	for (const k of Object.keys(postures)) {
		if (!rows.includes(k) && postures[k] > 0) rows.push(k);
	}
	return (
		<ul className="space-y-2" aria-label="Hosts by status">
			{rows.map((k) => {
				const p = postureInfo(k);
				const n = postures[k];
				return (
					<li key={k} className="flex items-center gap-3">
						<span className="w-48 shrink-0">
							<Badge tone={p.tone} title={p.text}>
								{p.label}
							</Badge>
						</span>
						<div className="h-2 flex-1 rounded bg-secondary-100 dark:bg-secondary-700">
							<div
								className="h-2 rounded bg-primary-500"
								style={{ width: `${Math.round((n / total) * 100)}%` }}
							/>
						</div>
						<span className="w-16 text-right text-sm text-secondary-700 dark:text-secondary-200">
							{n} {n === 1 ? "host" : "hosts"}
						</span>
					</li>
				);
			})}
		</ul>
	);
}

export function EventList({ events, openTotal }) {
	if (!events.length) {
		return (
			<p className="text-sm text-secondary-500 dark:text-secondary-300">
				No open events on any host.
			</p>
		);
	}
	return (
		<>
			{openTotal > events.length && (
				<p className="mb-2 text-xs text-secondary-500 dark:text-secondary-300">
					Showing the {events.length} most important of {openTotal} open events.
					Open a host to see all of its events.
				</p>
			)}
			<ul className="divide-y divide-secondary-100 dark:divide-secondary-700">
				{events.map((e) => (
					<li key={e.id} className="flex flex-wrap items-start gap-2 py-2">
						<Badge tone={SEVERITY_TONE[e.severity] ?? "muted"}>
							{e.severity}
						</Badge>
						<div className="min-w-0 flex-1">
							<p className="text-sm font-medium text-secondary-900 dark:text-white">
								{EVENT_TYPES[e.type] ?? e.type}
								{" on "}
								<Link
									to={hostLink(e.host_id)}
									className="text-primary-600 hover:underline dark:text-primary-400"
								>
									{e.host_name || e.host_id}
								</Link>
							</p>
							<p className="text-sm text-secondary-600 dark:text-secondary-300">
								{describeEvent(e.type, e.evidence)}
							</p>
							{e.type === "suspicious_process" && (
								<ProcessChain evidence={e.evidence} />
							)}
						</div>
						<span className="text-xs text-secondary-500 dark:text-secondary-300">
							{e.count > 1 ? `${e.count} times, last ` : ""}
							{formatRelativeTime(e.last_seen)}
						</span>
					</li>
				))}
			</ul>
		</>
	);
}

function HostLinks({ ids, names }) {
	return ids.map((id, i) => (
		<span key={id}>
			{i > 0 && (i === ids.length - 1 ? " and " : ", ")}
			<Link
				to={hostLink(id)}
				className="text-primary-600 hover:underline dark:text-primary-400"
			>
				{names?.[i] || id}
			</Link>
		</span>
	));
}

// indicatorPath is the path of a "<path>@<sha256>" incident indicator.
function indicatorPath(indicator) {
	const at = indicator.lastIndexOf("@");
	return at > 0 ? indicator.slice(0, at) : indicator;
}

// Incident kinds shown as "bad" while open: the same file run or installed
// on several hosts can mean an attack is spreading.
const BAD_INCIDENT_KINDS = new Set(["tmp_program", "setuid"]);

// What the hosts of an incident share, in plain words.
function incidentText(inc) {
	const n = inc.host_ids.length;
	switch (inc.kind) {
		case "source_ip":
			return {
				title: `Repeated failed logins from ${inc.indicator} on ${n} hosts`,
				detail:
					"The same address tried passwords on these hosts at the same time.",
			};
		case "tmp_program":
			return {
				title: `The same program ran from a temp folder on ${n} hosts`,
				detail: `File fingerprint (sha256) ${inc.indicator}. The same file on several hosts can mean an attack is spreading.`,
			};
		case "config_change":
			return {
				title: `${indicatorPath(inc.indicator)} changed the same way on ${n} hosts`,
				detail:
					"Changed to identical content outside a package update. Fine if you rolled it out yourself.",
			};
		case "ssh_key":
			return {
				title: `The same SSH key was added on ${n} hosts`,
				detail: `Key fingerprint ${inc.indicator}. Fine if you rolled it out yourself; otherwise someone may be spreading access.`,
			};
		case "setuid":
			return {
				title: `${indicatorPath(inc.indicator)} changed the same way on ${n} hosts`,
				detail:
					"A program that runs with elevated rights changed to identical content outside a package update.",
			};
		case "perm_change": {
			const at = inc.indicator.lastIndexOf("@");
			const mode = at > 0 ? inc.indicator.slice(at + 1).split(":")[0] : "";
			return {
				title: `${indicatorPath(inc.indicator)} got the same permissions on ${n} hosts`,
				detail: `The mode${mode ? ` (now ${mode})` : ""} or owner changed the same way, with the content unchanged. Fine if you rolled it out yourself.`,
			};
		}
		case "listener":
			return {
				title: `The same new listening port on ${n} hosts`,
				detail: `${keyLabel("listener", inc.indicator)} started listening, which these hosts had not done before.`,
			};
		default:
			return {
				title: `Same problem on ${n} hosts`,
				detail: inc.indicator,
			};
	}
}

// TimelineToggle shows an incident's timeline under it on request.
function TimelineToggle({ incidentId }) {
	const [open, setOpen] = useState(false);
	return (
		<>
			<button
				type="button"
				className="mt-1 text-xs text-primary-600 hover:underline dark:text-primary-400"
				aria-expanded={open}
				onClick={() => setOpen((v) => !v)}
			>
				{open ? "Hide timeline" : "Show timeline"}
			</button>
			{open && <IncidentTimeline incidentId={incidentId} />}
		</>
	);
}

export function IncidentList({ incidents }) {
	if (!incidents.length) {
		return (
			<p className="text-sm text-secondary-500 dark:text-secondary-300">
				Nothing seen on more than one host at once in this range.
			</p>
		);
	}
	return (
		<ul className="divide-y divide-secondary-100 dark:divide-secondary-700">
			{incidents.map((inc) => {
				const t = incidentText(inc);
				const open = inc.status === "open";
				return (
					<li key={inc.id} className="flex flex-wrap items-start gap-2 py-2">
						<Badge
							tone={
								open
									? BAD_INCIDENT_KINDS.has(inc.kind)
										? "bad"
										: "warn"
									: "muted"
							}
						>
							{open ? "Open" : "Closed"}
						</Badge>
						<div className="min-w-0 flex-1">
							<p className="text-sm font-medium text-secondary-900 dark:text-white">
								{inc.ai_title || t.title}
							</p>
							{inc.ai_title && (
								<p className="text-xs text-secondary-500 dark:text-secondary-300">
									{t.title}
								</p>
							)}
							<p className="text-sm text-secondary-600 dark:text-secondary-300">
								{t.detail}
							</p>
							{inc.ai_summary && (
								<div className="mt-1 rounded border border-secondary-200 p-2 dark:border-secondary-600">
									<p className="text-sm text-secondary-700 dark:text-secondary-200">
										{inc.ai_summary}
									</p>
									<AiWarning />
								</div>
							)}
							{inc.ai_title && !inc.ai_summary && <AiWarning />}
							<p className="text-sm text-secondary-600 dark:text-secondary-300">
								Hosts: <HostLinks ids={inc.host_ids} names={inc.host_names} />
							</p>
							<TimelineToggle incidentId={inc.id} />
						</div>
						<span className="text-xs text-secondary-500 dark:text-secondary-300">
							{open
								? `last seen ${formatRelativeTime(inc.last_seen)}`
								: `closed ${formatRelativeTime(inc.resolved_at)}`}
						</span>
					</li>
				);
			})}
		</ul>
	);
}

export function AttackerList({ attackers }) {
	if (!attackers.length) {
		return (
			<p className="text-sm text-secondary-500 dark:text-secondary-300">
				No address failed logins on 3 or more hosts in the last 24 hours.
			</p>
		);
	}
	return (
		<ul className="divide-y divide-secondary-100 dark:divide-secondary-700">
			{attackers.map((a) => (
				<li key={a.ip} className="flex flex-wrap items-start gap-2 py-2">
					<div className="min-w-0 flex-1">
						<p className="font-mono text-sm font-medium text-secondary-900 dark:text-white">
							{a.ip}
						</p>
						<p className="text-sm text-secondary-600 dark:text-secondary-300">
							{a.failures} failed {a.failures === 1 ? "login" : "logins"} on{" "}
							<HostLinks ids={a.host_ids} names={a.host_names} />
						</p>
					</div>
					<span className="text-xs text-secondary-500 dark:text-secondary-300">
						last seen {formatRelativeTime(a.last_seen)}
					</span>
				</li>
			))}
		</ul>
	);
}

// TrendCard is the trend across every watched host, with its time range.
export function TrendCard({ data, days, onDays, isFetching }) {
	return (
		<Card
			title="Trend across all watched hosts"
			actions={
				<div className="flex items-center gap-2">
					{isFetching && (
						<RefreshCw
							className="h-4 w-4 animate-spin text-secondary-400"
							aria-label="Updating"
						/>
					)}
					<fieldset className="inline-flex rounded-md border border-secondary-300 dark:border-secondary-600">
						<legend className="sr-only">Time range</legend>
						{DAY_OPTIONS.map((d) => (
							<button
								key={d}
								type="button"
								aria-pressed={days === d}
								onClick={() => onDays(d)}
								className={`px-3 py-1 text-sm first:rounded-l-md last:rounded-r-md ${
									days === d
										? "bg-primary-600 text-white"
										: "text-secondary-700 hover:bg-secondary-50 dark:text-secondary-200 dark:hover:bg-secondary-700"
								}`}
							>
								{d} days
							</button>
						))}
					</fieldset>
				</div>
			}
		>
			<p className="mb-2 text-xs text-secondary-500 dark:text-secondary-300">
				One point per {data.bucket === "hour" ? "hour" : "day"}. Highest risk is
				the worst single host in that {data.bucket === "hour" ? "hour" : "day"}.
			</p>
			<SecurityTrendChart trend={data.trend} />
		</Card>
	);
}

// SecurityInsights is the Reporting > Insights tab: the security watchdog
// across every host where it is turned on.
export default function SecurityInsights({ canManage = false }) {
	const [days, setDays] = useState(30);
	const { data, isLoading, error, refetch, isFetching } = useQuery({
		queryKey: securitySummaryKey(days),
		queryFn: () => securityAPI.getSummary(days).then((res) => res.data),
		placeholderData: keepPreviousData,
		refetchInterval: 60_000,
	});

	if (isLoading) {
		return (
			<div className="flex items-center gap-2 p-6 text-sm text-secondary-500 dark:text-secondary-300">
				<RefreshCw className="h-4 w-4 animate-spin" />
				Loading security insights…
			</div>
		);
	}
	if (error || !data) {
		return (
			<div className={`rounded-md border p-4 ${TONE_CLASSES.bad}`}>
				<p className="text-sm">
					Could not load security insights:{" "}
					{error ? formatError(error) : "empty response"}
				</p>
				<button
					type="button"
					className="btn-outline mt-2 text-sm"
					onClick={() => refetch()}
				>
					Try again
				</button>
			</div>
		);
	}

	if (data.enabled_hosts === 0) {
		return (
			<div className={`rounded-md border p-4 ${TONE_CLASSES.info}`}>
				<p className="text-sm font-medium">
					The security watchdog is not on for any host yet
				</p>
				<p className="mt-1 text-sm">
					Open a host, go to its Security tab and turn the watchdog on. This
					page then shows every watched host in one place: which ones need a
					look, which checks are working, and what changed.
				</p>
			</div>
		);
	}

	return (
		<div className="space-y-6">
			{canManage && (
				<div className="flex justify-end">
					<CheckNowButton refreshKeys={[["security-summary"]]} />
				</div>
			)}
			<SecurityAsk />
			<SummaryTiles data={data} />

			<Card title="Hosts by status">
				<PostureBreakdown postures={data.postures} total={data.enabled_hosts} />
			</Card>

			<TrendCard
				data={data}
				days={days}
				onDays={setDays}
				isFetching={isFetching}
			/>

			<Card
				title={
					<span className="flex items-center gap-2">
						<ShieldCheck className="h-4 w-4" />
						Highest risk first
					</span>
				}
			>
				<SecurityHostTable hosts={data.hosts} />
			</Card>

			<HostHealthCard />

			<Card title="Same problem on several hosts">
				<p className="mb-2 text-xs text-secondary-500 dark:text-secondary-300">
					When two or more hosts show the same thing within 30 minutes. Closes
					after a day with nothing new.
				</p>
				<IncidentList incidents={data.incidents ?? []} />
			</Card>

			<FleetPatchPriorityCard />
			<SecurityAiCard canManage={canManage} />

			<Card title="Addresses attacking several hosts">
				<p className="mb-2 text-xs text-secondary-500 dark:text-secondary-300">
					Addresses with failed logins on 3 or more hosts in the last 24 hours.
					Usually someone scanning your network.
				</p>
				<AttackerList attackers={data.attackers ?? []} />
			</Card>

			<Card title={`Open events (${data.open_events})`}>
				<EventList events={data.events} openTotal={data.open_events} />
			</Card>
		</div>
	);
}

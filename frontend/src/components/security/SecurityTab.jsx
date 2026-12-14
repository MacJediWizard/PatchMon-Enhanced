import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import {
	AlertTriangle,
	Check,
	Copy,
	Pin,
	PinOff,
	RefreshCw,
	RotateCcw,
	ShieldCheck,
	Trash2,
	Unplug,
	X,
} from "lucide-react";
import { lazy, Suspense, useEffect, useRef, useState } from "react";
import { useConfirm } from "../../contexts/ConfirmContext";
import { useToast } from "../../contexts/ToastContext";
import {
	adminHostsAPI,
	formatError,
	formatRelativeTime,
} from "../../utils/api";
import { HostAiHistory } from "./AiInsights";
import { AuditTimelineCard } from "./AuditTimelineCard";
import {
	AUDIT_RULES,
	AUDIT_RULES_PATH,
	AUDIT_RULES_VERSION,
} from "./auditRules";
import CheckNowButton from "./CheckNowButton";
import { ConfigDiff } from "./ConfigDiff";
import { EventContext } from "./EventContext";
import { CheckIntervalCard, ResetBaselineDialog } from "./HostCheckControls";
import { HostHealthCard } from "./HostHealthCard";
import { ListenersCard, listenersKey } from "./ListenersCard";
import { HostPatchPriorityCard } from "./PatchPriorityCard";
import { PeerAddress } from "./PeerAddress";
import SecurityAsk from "./SecurityAsk";
import { SecurityHistoryCard } from "./SecurityHistory";
import SecurityTrendChart from "./SecurityTrendChart";
import {
	AGENT_UPDATE_REASON,
	CHECK_STATUS,
	COLLECTORS,
	describeEvent,
	EVENT_TYPES,
	FACTOR_EVENT_TYPE,
	KEY_KINDS,
	KEY_SOURCES,
	keyLabel,
	POSTURES,
	TONE_CLASSES,
} from "./securityLabels";
import { Badge, Card, ProcessChain } from "./ui";
import { WatchedFilesCard } from "./WatchedFiles";

// The process explorer is loaded only when a host's tab shows it.
const ProcessTreeCard = lazy(() => import("./ProcessTree"));

// How often, and for how long, to ask about an auditd install still running.
const AUDITD_POLL_MS = 3000;
const AUDITD_INSTALL_WAIT_MS = 6 * 60 * 1000;

const AUDIT_COLLECTORS = ["privesc", "file_access", "tmp_exec"];

const securityKey = (hostId) => ["host-security", hostId];

function Switch({ checked, onChange, disabled, label }) {
	return (
		<button
			type="button"
			role="switch"
			aria-checked={checked}
			aria-label={label}
			disabled={disabled}
			onClick={() => onChange(!checked)}
			className={`relative inline-flex h-5 w-9 flex-shrink-0 items-center rounded-full transition-colors focus:outline-none focus:ring-2 focus:ring-primary-500 focus:ring-offset-2 disabled:cursor-not-allowed disabled:opacity-50 ${
				checked ? "bg-primary-600" : "bg-secondary-300 dark:bg-secondary-600"
			}`}
		>
			<span
				className={`inline-block h-4 w-4 transform rounded-full bg-white transition-transform ${
					checked ? "translate-x-4" : "translate-x-0.5"
				}`}
			/>
		</button>
	);
}

// checkStatus says what a turned-on check is doing, from the latest report.
function checkStatus(settings, latest, name) {
	if (!settings.enabled || !settings.collectors?.[name]) {
		return { label: "Off", tone: "muted", reason: "" };
	}
	const check = latest?.checks?.[name];
	if (!check) {
		return {
			label: "Waiting",
			tone: "info",
			reason: "Starts with the agent's next security report.",
		};
	}
	// An agent older than the server reports new checks as unsupported with
	// a reason asking for an update; that is fixable, so say so.
	const needsUpdate =
		check.status === "unsupported" &&
		typeof check.reason === "string" &&
		check.reason.includes(AGENT_UPDATE_REASON);
	const s = (needsUpdate
		? CHECK_STATUS.agent_update
		: CHECK_STATUS[check.status]) ?? {
		label: check.status,
		tone: "muted",
	};
	return { ...s, reason: check.reason ?? "" };
}

function SettingsCard({ overview, recommended, canManage, saving, onSave }) {
	const { settings, latest } = overview;
	const collectors = settings.collectors ?? {};
	const recommendedOn = recommended.every((n) => collectors[n]);

	const setEnabled = (on) => {
		const anyOn = Object.values(collectors).some(Boolean);
		const next =
			on && !anyOn
				? Object.fromEntries(recommended.map((n) => [n, true]))
				: collectors;
		onSave({ enabled: on, collectors: next });
	};
	const setCollector = (name, on) => {
		const next = { ...collectors, [name]: on };
		const anyOn = Object.values(next).some(Boolean);
		onSave({ enabled: settings.enabled && anyOn, collectors: next });
	};
	const turnOnRecommended = () => {
		const next = { ...collectors };
		for (const n of recommended) next[n] = true;
		onSave({ enabled: true, collectors: next });
	};

	return (
		<Card
			title="Security watchdog"
			actions={
				canManage &&
				!(settings.enabled && recommendedOn) && (
					<button
						type="button"
						className="btn-outline text-sm"
						disabled={saving}
						onClick={turnOnRecommended}
					>
						{settings.enabled
							? "Turn on recommended checks"
							: "Turn on with recommended checks"}
					</button>
				)
			}
		>
			<div className="flex items-start gap-3">
				{canManage ? (
					<Switch
						checked={settings.enabled}
						onChange={setEnabled}
						disabled={saving}
						label="Security watchdog"
					/>
				) : (
					<Badge tone={settings.enabled ? "good" : "muted"}>
						{settings.enabled ? "On" : "Off"}
					</Badge>
				)}
				<p className="text-sm text-secondary-600 dark:text-secondary-300">
					When on, the agent checks this host for signs of trouble (password
					guessing, new open ports, changed config files and more) and sends a
					short report every few minutes. It never sends file contents,
					passwords or command arguments.
				</p>
			</div>

			<ul className="mt-4 divide-y divide-secondary-200 dark:divide-secondary-700">
				{COLLECTORS.map((c) => {
					const status = checkStatus(settings, latest, c.name);
					return (
						<li
							key={c.name}
							className="flex items-start justify-between gap-4 py-3"
						>
							<div className="min-w-0">
								<div className="flex flex-wrap items-center gap-2">
									<span className="text-sm font-medium text-secondary-900 dark:text-white">
										{c.label}
									</span>
									{recommended.includes(c.name) && (
										<Badge tone="info">Recommended</Badge>
									)}
									<Badge tone={status.tone}>{status.label}</Badge>
								</div>
								<p className="mt-1 text-xs text-secondary-500 dark:text-secondary-400">
									{c.help}
								</p>
								{status.reason && (
									<p className="mt-1 text-xs text-secondary-700 dark:text-secondary-200">
										Why: {status.reason}
									</p>
								)}
							</div>
							{canManage && (
								<Switch
									checked={!!collectors[c.name]}
									onChange={(on) => setCollector(c.name, on)}
									disabled={saving}
									label={c.label}
								/>
							)}
						</li>
					);
				})}
			</ul>
		</Card>
	);
}

function PostureBanner({ overview }) {
	const { state, latest, learning } = overview;
	if (!state) {
		return (
			<div className={`rounded-md border p-4 ${TONE_CLASSES.info}`}>
				<p className="text-sm font-medium">No security report yet</p>
				<p className="mt-1 text-sm">
					The first report arrives a few minutes after the watchdog is turned on
					and the agent picks up the change.
				</p>
			</div>
		);
	}
	const postureKey = state.stale ? "STALE" : state.posture;
	const posture = POSTURES[postureKey] ?? {
		label: postureKey,
		tone: "muted",
		text: "",
	};
	const learningPhase = state.phase !== "learned";
	const target = learning?.learned_samples ?? 50;
	const pct = Math.min(100, Math.round((state.sample_count / target) * 100));

	return (
		<div
			className={`rounded-md border p-4 ${TONE_CLASSES[posture.tone]}`}
			data-testid="security-posture"
		>
			<div className="flex flex-wrap items-center justify-between gap-2">
				<div className="flex items-center gap-2">
					<ShieldCheck className="h-5 w-5" />
					<span className="text-base font-semibold">{posture.label}</span>
					{state.risk_score !== null && !learningPhase && (
						<span className="text-sm">Risk score {state.risk_score} / 100</span>
					)}
				</div>
				<div className="text-xs">
					{latest &&
						`${latest.coverage_ok} of ${latest.coverage_total} checks working`}
					{state.last_report_at &&
						` · last report ${formatRelativeTime(state.last_report_at)}`}
				</div>
			</div>
			<p className="mt-2 text-sm">{posture.text}</p>
			{learningPhase && (
				<div className="mt-3">
					<div className="flex justify-between text-xs">
						<span>
							{state.phase === "learning"
								? "Learning what is normal"
								: "Fine-tuning"}
						</span>
						<span>
							{state.sample_count} / {target} reports
						</span>
					</div>
					<div
						className="mt-1 h-2 w-full rounded bg-white/60 dark:bg-black/30"
						role="progressbar"
						aria-valuenow={state.sample_count}
						aria-valuemin={0}
						aria-valuemax={target}
						aria-label="Learning progress"
					>
						<div
							className="h-2 rounded bg-current opacity-60"
							style={{ width: `${pct}%` }}
						/>
					</div>
				</div>
			)}
		</div>
	);
}

function FactorList({ factors, eventFilter, onShowEvents }) {
	if (!factors?.length) return null;
	const sorted = factors.toSorted((a, b) => b.points - a.points);
	return (
		<Card title="Why this score">
			<ul className="space-y-3">
				{sorted.map((f) => {
					const eventType = FACTOR_EVENT_TYPE[f.code];
					return (
						<li key={`${f.code}:${f.origin}`} className="text-sm">
							<div className="flex flex-wrap items-center gap-2">
								<Badge tone={f.points > 0 ? "warn" : "muted"}>
									{f.points > 0 ? `+${f.points}` : "0"}
								</Badge>
								<span className="font-medium text-secondary-900 dark:text-white">
									{f.label}
								</span>
								{eventType && (
									<button
										type="button"
										className="text-xs text-primary-600 hover:underline dark:text-primary-400"
										onClick={() =>
											onShowEvents(eventFilter === eventType ? "" : eventType)
										}
									>
										{eventFilter === eventType
											? "Show all events"
											: "Show events"}
									</button>
								)}
							</div>
							{f.evidence?.length > 0 && (
								<ul className="mt-1 ml-1 list-inside list-disc text-xs text-secondary-600 dark:text-secondary-300">
									{f.evidence.map((e) => (
										<li key={e} className="break-all">
											{e}
										</li>
									))}
								</ul>
							)}
						</li>
					);
				})}
			</ul>
		</Card>
	);
}

// Event types the server builds "Why did this happen?" facts for
// (factTypes in store/security_event_context.go).
const CONTEXT_TYPES = new Set([
	"new_outbound",
	"new_listener",
	"ssh_key_change",
	"unit_change",
	"new_kernel_module",
	"setuid_change",
	"mac_denial",
]);

// Event types whose captured file change "What changed?" shows.
const DIFF_TYPES = new Set(["config_drift", "unit_change"]);

function EventRow({
	event,
	hostId,
	canManage,
	busy,
	onAccept,
	onResolve,
	onStopExpecting,
	focusEventId,
}) {
	const open = !event.resolved_at;
	// A link such as ?tab=security&event=<id> (Ask results) points at one
	// event: it is scrolled to, marked and has its change shown.
	const focused = !!focusEventId && event.id === focusEventId;
	// Captured changes exist for file events, open or resolved.
	const hasDiff = DIFF_TYPES.has(event.type) && !!hostId;
	const [showWhy, setShowWhy] = useState(false);
	const [showDiff, setShowDiff] = useState(focused && hasDiff);
	const rowRef = useRef(null);
	useEffect(() => {
		if (focused) rowRef.current?.scrollIntoView?.({ block: "center" });
	}, [focused]);
	// Facts exist for open, acceptable events of the fact types. The panel
	// sits under the event text, away from the Accept button, which it never
	// touches.
	const hasContext =
		open && event.acceptable && CONTEXT_TYPES.has(event.type) && !!hostId;
	return (
		<li
			ref={rowRef}
			data-focused={focused || undefined}
			aria-current={focused ? "true" : undefined}
			className={`flex flex-wrap items-start justify-between gap-3 py-3 ${focused ? "rounded-md ring-2 ring-primary-500 px-2" : ""}`}
		>
			<div className="min-w-0 flex-1">
				<div className="flex flex-wrap items-center gap-2">
					<Badge
						tone={
							event.severity === "critical"
								? "bad"
								: event.severity === "warning"
									? "warn"
									: "info"
						}
					>
						{event.severity}
					</Badge>
					<span className="text-sm font-medium text-secondary-900 dark:text-white">
						{EVENT_TYPES[event.type] ?? event.type}
					</span>
					{!open && <Badge tone="muted">Resolved</Badge>}
				</div>
				<p className="mt-1 break-all text-sm text-secondary-700 dark:text-secondary-200">
					{describeEvent(event.type, event.evidence)}
				</p>
				{event.type === "suspicious_process" && (
					<ProcessChain evidence={event.evidence} />
				)}
				<p className="mt-1 text-xs text-secondary-500 dark:text-secondary-400">
					First seen {formatRelativeTime(event.first_seen)}
					{event.count > 1 &&
						` · seen ${event.count} times, last ${formatRelativeTime(event.last_seen)}`}
				</p>
				{hasContext && (
					<button
						type="button"
						className="mt-1 text-xs text-primary-600 hover:underline dark:text-primary-400"
						aria-expanded={showWhy}
						onClick={() => setShowWhy((v) => !v)}
					>
						Why did this happen?
					</button>
				)}
				{hasContext && showWhy && (
					<EventContext
						hostId={hostId}
						eventId={event.id}
						canAsk={canManage && open && !!event.acceptable}
					/>
				)}
				{hasDiff && (
					<button
						type="button"
						className="mt-1 block text-xs text-primary-600 hover:underline dark:text-primary-400"
						aria-expanded={showDiff}
						onClick={() => setShowDiff((v) => !v)}
					>
						What changed?
					</button>
				)}
				{hasDiff && showDiff && (
					<ConfigDiff hostId={hostId} eventId={event.id} canAsk />
				)}
			</div>
			{canManage && open && (
				<div className="flex flex-wrap gap-2">
					{event.type === "listener_missing" && onStopExpecting && (
						<button
							type="button"
							className="btn-outline inline-flex items-center gap-1 text-xs"
							disabled={busy}
							title="Forget this port so a closed port no longer raises events"
							onClick={() => onStopExpecting(event)}
						>
							<Unplug className="h-3 w-3" />
							Stop expecting this port
						</button>
					)}
					{event.acceptable && (
						<button
							type="button"
							className="btn-outline inline-flex items-center gap-1 text-xs"
							disabled={busy}
							title="Add it to this host's known-good list so it stops raising events"
							onClick={() => onAccept(event.id)}
						>
							<Check className="h-3 w-3" />
							Accept as normal
						</button>
					)}
					<button
						type="button"
						className="btn-outline inline-flex items-center gap-1 text-xs"
						disabled={busy}
						title="Close this event. It opens again if it happens again."
						onClick={() => onResolve(event.id)}
					>
						<X className="h-3 w-3" />
						Mark resolved
					</button>
				</div>
			)}
		</li>
	);
}

function EventList({
	events,
	filter,
	onFilter,
	showResolved,
	onShowResolved,
	...rowProps
}) {
	// The linked event is shown even when resolved or filtered out.
	const visible = events.filter(
		(e) =>
			e.id === rowProps.focusEventId ||
			((showResolved || !e.resolved_at) && (!filter || e.type === filter)),
	);
	const openCount = events.filter((e) => !e.resolved_at).length;
	return (
		<Card
			title={`Events (${openCount} open)`}
			actions={
				<div className="flex items-center gap-3 text-sm">
					{filter && (
						<button
							type="button"
							className="text-primary-600 hover:underline dark:text-primary-400"
							onClick={() => onFilter("")}
						>
							Showing: {EVENT_TYPES[filter] ?? filter} · clear
						</button>
					)}
					<label className="inline-flex items-center gap-2 text-secondary-600 dark:text-secondary-300">
						<input
							type="checkbox"
							checked={showResolved}
							onChange={(e) => onShowResolved(e.target.checked)}
						/>
						Show resolved
					</label>
				</div>
			}
		>
			{visible.length === 0 ? (
				<p className="text-sm text-secondary-500 dark:text-secondary-300">
					{openCount === 0 && !filter
						? "No open events. Nothing needs your attention."
						: "No events match."}
				</p>
			) : (
				<ul className="divide-y divide-secondary-200 dark:divide-secondary-700">
					{visible.map((e) => (
						<EventRow key={e.id} event={e} {...rowProps} />
					))}
				</ul>
			)}
		</Card>
	);
}

function BaselineCard({ keys, canManage, busy, onChange, onReset }) {
	const [kind, setKind] = useState("listener");
	const [confirmRemove, setConfirmRemove] = useState("");
	const rows = keys.filter((k) => k.kind === kind);
	const counts = Object.fromEntries(
		KEY_KINDS.map((k) => [
			k.kind,
			keys.filter((x) => x.kind === k.kind).length,
		]),
	);

	return (
		<Card
			title="Known-good list"
			actions={
				canManage &&
				onReset && (
					<button
						type="button"
						className="btn-outline inline-flex items-center gap-1 text-sm"
						disabled={busy}
						onClick={onReset}
					>
						<RotateCcw className="h-4 w-4" />
						Reset baseline
					</button>
				)
			}
		>
			<p className="mb-3 text-sm text-secondary-600 dark:text-secondary-300">
				What PatchMon treats as normal on this host. Anything new that is not on
				this list raises an event. Pin an item to keep it even if it goes away
				for a while; remove it to be alerted the next time it appears.
			</p>
			<div className="mb-3 flex flex-wrap gap-2" role="tablist">
				{KEY_KINDS.map((k) => (
					<button
						key={k.kind}
						type="button"
						role="tab"
						aria-selected={kind === k.kind}
						onClick={() => {
							setKind(k.kind);
							setConfirmRemove("");
						}}
						className={`rounded px-3 py-1 text-sm ${
							kind === k.kind
								? "bg-primary-600 text-white"
								: "bg-secondary-100 text-secondary-700 hover:bg-secondary-200 dark:bg-secondary-700 dark:text-secondary-200"
						}`}
					>
						{k.label} ({counts[k.kind]})
					</button>
				))}
			</div>
			{rows.length === 0 ? (
				<p className="text-sm text-secondary-500 dark:text-secondary-300">
					Nothing here yet.
				</p>
			) : (
				<div className="overflow-x-auto">
					<table className="min-w-full text-sm">
						<thead>
							<tr className="text-left text-xs uppercase text-secondary-500 dark:text-secondary-400">
								<th className="py-2 pr-4 font-medium">Item</th>
								<th className="py-2 pr-4 font-medium">How it got here</th>
								<th className="py-2 pr-4 font-medium">Last seen</th>
								{canManage && <th className="py-2 font-medium" />}
							</tr>
						</thead>
						<tbody className="divide-y divide-secondary-200 dark:divide-secondary-700">
							{rows.map((k) => {
								const id = `${k.kind}:${k.key}`;
								const src = KEY_SOURCES[k.source] ?? { label: k.source };
								const pinned = k.source === "pinned";
								return (
									<tr key={id}>
										<td className="break-all py-2 pr-4 font-mono text-xs text-secondary-900 dark:text-white">
											{keyLabel(k.kind, k.key)}
										</td>
										<td className="py-2 pr-4">
											<Badge tone={pinned ? "info" : "muted"} title={src.help}>
												{src.label}
											</Badge>
										</td>
										<td className="py-2 pr-4 text-xs text-secondary-500 dark:text-secondary-400">
											{formatRelativeTime(k.last_seen)}
										</td>
										{canManage && (
											<td className="py-2">
												<div className="flex justify-end gap-2">
													<button
														type="button"
														className="btn-outline inline-flex items-center gap-1 text-xs"
														disabled={busy}
														onClick={() =>
															onChange({
																kind: k.kind,
																key: k.key,
																action: pinned ? "unpin" : "pin",
															})
														}
													>
														{pinned ? (
															<PinOff className="h-3 w-3" />
														) : (
															<Pin className="h-3 w-3" />
														)}
														{pinned ? "Unpin" : "Pin"}
													</button>
													{confirmRemove === id ? (
														<button
															type="button"
															className="btn-danger inline-flex items-center gap-1 text-xs"
															disabled={busy}
															onClick={() => {
																setConfirmRemove("");
																onChange({
																	kind: k.kind,
																	key: k.key,
																	action: "remove",
																});
															}}
														>
															<Trash2 className="h-3 w-3" />
															Confirm remove
														</button>
													) : (
														<button
															type="button"
															className="btn-outline inline-flex items-center gap-1 text-xs"
															disabled={busy}
															onClick={() => setConfirmRemove(id)}
														>
															<Trash2 className="h-3 w-3" />
															Remove
														</button>
													)}
												</div>
											</td>
										)}
									</tr>
								);
							})}
						</tbody>
					</table>
				</div>
			)}
		</Card>
	);
}

const num = (v) => (typeof v === "number" && Number.isFinite(v) ? v : null);

// ActivityCard shows what the latest report saw in running programs and
// network connections. Both parts are optional: older agents and servers send
// neither, and the card then stays hidden.
export function ActivityCard({ latest }) {
	const procs =
		latest?.processes && typeof latest.processes === "object"
			? latest.processes
			: null;
	const conns =
		latest?.connections && typeof latest.connections === "object"
			? latest.connections
			: null;
	if (!procs && !conns) return null;

	const highMem = Array.isArray(procs?.high_mem) ? procs.high_mem : [];
	const highThreads = Array.isArray(procs?.high_threads)
		? procs.high_threads
		: [];
	// Thread counts come from newer agents only; without them the column
	// and the tile stay hidden rather than showing 0.
	const memThreads = highMem.some((p) => num(p.threads) !== null);
	const peers = Array.isArray(conns?.peers) ? conns.peers : [];
	const counts = procs
		? [
				[
					"Stuck",
					num(procs.stuck),
					"Waiting on the disk or network for over a minute",
				],
				[
					"Zombies",
					num(procs.zombies),
					"Finished but not cleaned up by their parent",
				],
				[
					"Running over 30 days",
					num(procs.long_running),
					"Long-running programs",
				],
				["Using over 1 GB", highMem.length, "Programs using a lot of memory"],
				[
					"All threads",
					num(procs.threads),
					"Threads across all running programs",
				],
				[
					"Over 1000 threads",
					Array.isArray(procs.high_threads) ? highThreads.length : null,
					"Programs running very many threads",
				],
			].filter(([, v]) => v !== null)
		: [];

	return (
		<Card title="Programs and connections">
			{counts.length > 0 && (
				<dl className="grid grid-cols-2 gap-3 sm:grid-cols-4">
					{counts.map(([label, value, help]) => (
						<div
							key={label}
							title={help}
							className="rounded border border-secondary-200 p-2 dark:border-secondary-600"
						>
							<dt className="text-xs text-secondary-500 dark:text-secondary-400">
								{label}
							</dt>
							<dd
								className={`text-lg font-semibold ${
									label === "Stuck" && value > 0
										? "text-warning-700 dark:text-warning-300"
										: "text-secondary-900 dark:text-white"
								}`}
							>
								{value}
							</dd>
						</div>
					))}
				</dl>
			)}

			{highMem.length > 0 && (
				<div className="mt-4">
					<h4 className="text-sm font-medium text-secondary-900 dark:text-white">
						Using a lot of memory
					</h4>
					<div className="mt-2 overflow-x-auto">
						<table className="min-w-full text-sm">
							<thead>
								<tr className="text-left text-xs text-secondary-500 dark:text-secondary-400">
									<th className="py-1 pr-4 font-medium">Program</th>
									<th className="py-1 pr-4 font-medium">Memory</th>
									{memThreads && (
										<th className="py-1 pr-4 font-medium">Threads</th>
									)}
									<th className="py-1 font-medium">User code</th>
								</tr>
							</thead>
							<tbody className="divide-y divide-secondary-100 dark:divide-secondary-700">
								{highMem.map((p, i) => (
									<tr
										// biome-ignore lint/suspicious/noArrayIndexKey: rows have no id
										key={i}
										className="text-secondary-700 dark:text-secondary-200"
									>
										<td className="py-1 pr-4">
											<span className="font-mono">{p.comm ?? "?"}</span>
											{p.exe && p.exe !== p.comm && (
												<span className="ml-2 break-all text-xs text-secondary-500">
													{p.exe}
												</span>
											)}
										</td>
										<td className="py-1 pr-4 whitespace-nowrap">
											{num(p.rss_mb) !== null
												? `${Math.round(p.rss_mb).toLocaleString()} MB`
												: "?"}
										</td>
										{memThreads && (
											<td className="py-1 pr-4">
												{num(p.threads) !== null
													? p.threads.toLocaleString()
													: "?"}
											</td>
										)}
										<td className="py-1 font-mono text-xs">{p.user ?? ""}</td>
									</tr>
								))}
							</tbody>
						</table>
					</div>
				</div>
			)}

			{highThreads.length > 0 && (
				<div className="mt-4">
					<h4 className="text-sm font-medium text-secondary-900 dark:text-white">
						Running very many threads
					</h4>
					<div className="mt-2 overflow-x-auto">
						<table className="min-w-full text-sm">
							<thead>
								<tr className="text-left text-xs text-secondary-500 dark:text-secondary-400">
									<th className="py-1 pr-4 font-medium">Program</th>
									<th className="py-1 font-medium">Threads</th>
								</tr>
							</thead>
							<tbody className="divide-y divide-secondary-100 dark:divide-secondary-700">
								{highThreads.map((p, i) => (
									<tr
										// biome-ignore lint/suspicious/noArrayIndexKey: rows have no id
										key={i}
										className="text-secondary-700 dark:text-secondary-200"
									>
										<td className="py-1 pr-4">
											<span className="font-mono">{p.comm ?? "?"}</span>
											{p.exe && p.exe !== p.comm && (
												<span className="ml-2 break-all text-xs text-secondary-500">
													{p.exe}
												</span>
											)}
										</td>
										<td className="py-1">
											{num(p.threads) !== null
												? p.threads.toLocaleString()
												: "?"}
										</td>
									</tr>
								))}
							</tbody>
						</table>
					</div>
				</div>
			)}

			{conns && (
				<div
					className={
						counts.length > 0 || highMem.length > 0 || highThreads.length > 0
							? "mt-4"
							: ""
					}
				>
					<h4 className="text-sm font-medium text-secondary-900 dark:text-white">
						Outbound connections
						{num(conns.total) !== null && (
							<span className="ml-2 font-normal text-secondary-500">
								{conns.total} open
							</span>
						)}
					</h4>
					{peers.length === 0 ? (
						<p className="mt-1 text-sm text-secondary-500 dark:text-secondary-400">
							No outbound connections in the last report.
						</p>
					) : (
						<div className="mt-2 overflow-x-auto">
							<table className="min-w-full text-sm">
								<thead>
									<tr className="text-left text-xs text-secondary-500 dark:text-secondary-400">
										<th className="py-1 pr-4 font-medium">Program</th>
										<th className="py-1 pr-4 font-medium">Remote address</th>
										<th className="py-1 pr-4 font-medium">Protocol</th>
										<th className="py-1 font-medium">Count</th>
									</tr>
								</thead>
								<tbody className="divide-y divide-secondary-100 dark:divide-secondary-700">
									{peers.map((c, i) => (
										<tr
											// biome-ignore lint/suspicious/noArrayIndexKey: rows have no id
											key={i}
											className="text-secondary-700 dark:text-secondary-200"
										>
											<td className="py-1 pr-4 font-mono">
												{c.comm || "unknown"}
											</td>
											<td className="py-1 pr-4 break-all font-mono">
												<PeerAddress raddr={c.raddr} rport={c.rport} />
											</td>
											<td className="py-1 pr-4 uppercase">{c.proto ?? ""}</td>
											<td className="py-1">{c.count ?? 1}</td>
										</tr>
									))}
								</tbody>
							</table>
						</div>
					)}
					{conns.truncated && (
						<p className="mt-2 text-xs text-secondary-500 dark:text-secondary-400">
							Only the busiest connections are shown; the host had more.
						</p>
					)}
				</div>
			)}
		</Card>
	);
}

const LSM_LABELS = { apparmor: "AppArmor", selinux: "SELinux" };

function MiniTable({ title, note, headers, rows }) {
	return (
		<div className="mt-4">
			<h4 className="text-sm font-medium text-secondary-900 dark:text-white">
				{title}
			</h4>
			{note && (
				<p className="mt-1 text-xs text-secondary-500 dark:text-secondary-400">
					{note}
				</p>
			)}
			{rows.length > 0 && (
				<div className="mt-2 overflow-x-auto">
					<table className="min-w-full text-sm">
						<thead>
							<tr className="text-left text-xs text-secondary-500 dark:text-secondary-400">
								{headers.map((h) => (
									<th key={h} className="py-1 pr-4 font-medium">
										{h}
									</th>
								))}
							</tr>
						</thead>
						<tbody className="divide-y divide-secondary-100 dark:divide-secondary-700">
							{rows.map((cells, i) => (
								<tr
									// biome-ignore lint/suspicious/noArrayIndexKey: rows have no id
									key={i}
									className="text-secondary-700 dark:text-secondary-200"
								>
									{cells.map((c, j) => (
										<td
											// biome-ignore lint/suspicious/noArrayIndexKey: fixed columns
											key={j}
											className="py-1 pr-4 break-all font-mono text-xs"
										>
											{c}
										</td>
									))}
								</tr>
							))}
						</tbody>
					</table>
				</div>
			)}
		</div>
	);
}

const program = (comm, exe) =>
	[comm, exe && exe !== comm ? exe : ""].filter(Boolean).join(" ") || "?";

// AuditActivityCard shows the latest report's admin command split, security
// module denials and permission changes to sensitive files. Each part shows
// only what the agent sent: an older agent's privesc report is a total with
// no split, and it sends no denials or permission changes at all. No user
// names are shown.
export function AuditActivityCard({ latest }) {
	const privesc =
		latest?.privesc && typeof latest.privesc === "object"
			? latest.privesc
			: null;
	const mac =
		latest?.mac_denials && typeof latest.mac_denials === "object"
			? latest.mac_denials
			: null;
	const perms = Array.isArray(latest?.file_access?.perm_changes)
		? latest.file_access.perm_changes
		: null;
	if (!privesc && !mac && !perms) return null;

	const tiles = privesc
		? [
				["All admin commands", num(privesc.count)],
				["sudo", num(privesc.sudo)],
				["su", num(privesc.su)],
				["pkexec", num(privesc.pkexec)],
				["doas", num(privesc.doas)],
			].filter(([, v]) => v !== null)
		: [];
	const denials = Array.isArray(mac?.denials) ? mac.denials : [];
	const lsm = LSM_LABELS[mac?.lsm] ?? mac?.lsm ?? "Security module";
	const macTotal = num(mac?.total) ?? denials.length;

	return (
		<Card title="Admin commands and file access">
			{tiles.length > 0 && (
				<>
					<h4 className="text-sm font-medium text-secondary-900 dark:text-white">
						Admin commands since the last report
					</h4>
					<dl className="mt-2 grid grid-cols-2 gap-3 sm:grid-cols-5">
						{tiles.map(([label, value]) => (
							<div
								key={label}
								className="rounded border border-secondary-200 p-2 dark:border-secondary-600"
							>
								<dt className="text-xs text-secondary-500 dark:text-secondary-400">
									{label}
								</dt>
								<dd className="text-lg font-semibold text-secondary-900 dark:text-white">
									{value}
								</dd>
							</div>
						))}
					</dl>
				</>
			)}

			{mac && (
				<MiniTable
					title={`${lsm} denials${mac.mode ? ` (${mac.mode})` : ""}: ${macTotal}`}
					note={
						denials.length === 0
							? "No denials in the latest report."
							: mac.truncated
								? `Showing the ${denials.length} most frequent; the agent left out the rest.`
								: ""
					}
					headers={["Profile", "Action", "Program", "Target", "Count"]}
					rows={denials.map((d) => [
						d.profile || "?",
						[d.op, d.denied && `(${d.denied})`].filter(Boolean).join(" ") ||
							"?",
						program(d.comm, d.exe),
						d.target || "?",
						num(d.count) ?? "?",
					])}
				/>
			)}

			{perms && (
				<MiniTable
					title="Permission or owner changes to sensitive files"
					note={perms.length === 0 ? "None in the latest report." : undefined}
					headers={["File", "Program", "Count"]}
					rows={perms.map((p) => [
						p.path || "?",
						p.exe || "?",
						num(p.count) ?? "?",
					])}
				/>
			)}
		</Card>
	);
}

function AuditRulesCard({ overview, canManage, installing, onInstall }) {
	const toast = useToast();
	const { settings, latest } = overview;
	const reasons = AUDIT_COLLECTORS.map((n) => latest?.checks?.[n])
		.filter((c) => c && c.status !== "ok" && c.reason)
		.map((c) => c.reason);
	// Only a reported version below the built-in one is outdated; an agent
	// that does not report it (older, or not Linux) is left alone.
	const loadedVersion = latest?.audit_rules_version;
	const outdated =
		typeof loadedVersion === "number" &&
		loadedVersion > 0 &&
		loadedVersion < AUDIT_RULES_VERSION;
	const copy = async () => {
		try {
			await navigator.clipboard.writeText(AUDIT_RULES);
			toast.success("Audit rules copied");
		} catch {
			toast.error("Could not copy. Select the text and copy it by hand.");
		}
	};
	return (
		<Card
			title="Audit rules"
			actions={
				<div className="flex gap-2">
					<button
						type="button"
						className="btn-outline inline-flex items-center gap-1 text-sm"
						onClick={copy}
					>
						<Copy className="h-4 w-4" />
						Copy rules
					</button>
					{canManage && (
						<button
							type="button"
							className="btn-primary inline-flex items-center gap-1 text-sm"
							disabled={installing || !settings.enabled}
							title={
								settings.enabled
									? "Ask the agent to install auditd if it is missing, then install and load these rules"
									: "Turn on the security watchdog first"
							}
							onClick={onInstall}
						>
							{installing && <RefreshCw className="h-4 w-4 animate-spin" />}
							{installing
								? "Installing…"
								: outdated
									? "Update audit rules"
									: "Install auditd and rules"}
						</button>
					)}
				</div>
			}
		>
			<p className="text-sm text-secondary-600 dark:text-secondary-300">
				"Admin command use", "Sensitive file changes" and "Programs run from
				temp folders" read the system audit log. On Linux they need auditd and
				these rules, saved as{" "}
				<code className="font-mono">{AUDIT_RULES_PATH}</code>. One click
				installs both: the agent adds the auditd package with the host's package
				manager if it is missing, starts it, then writes and loads its own
				built-in copy of the rules (never one sent by the server). Installing
				the package can take a few minutes. Or copy the rules and install by
				hand with <code className="font-mono">sudo augenrules --load</code>.
			</p>
			<p className="mt-2 text-sm text-secondary-600 dark:text-secondary-300">
				On FreeBSD they read the BSM audit trail instead. Turn on auditd (
				<code className="font-mono">sysrc auditd_enable=YES</code> and{" "}
				<code className="font-mono">service auditd start</code>) and make sure
				the <code className="font-mono">flags</code> line in{" "}
				<code className="font-mono">/etc/security/audit_control</code> includes{" "}
				<code className="font-mono">lo,ex,fw,fm</code>. One-click install is
				Linux only. Other systems do not have these checks.
			</p>
			{outdated && (
				<div className="mt-3 flex items-start gap-2 text-sm text-warning-800 dark:text-warning-200">
					<AlertTriangle className="mt-0.5 h-4 w-4 flex-shrink-0" />
					<span>
						This host has version {loadedVersion} of the audit rules; version{" "}
						{AUDIT_RULES_VERSION} adds newer checks. Update the rules to use
						them.
					</span>
				</div>
			)}
			{reasons.length > 0 && (
				<div className="mt-3 flex items-start gap-2 text-sm text-warning-800 dark:text-warning-200">
					<AlertTriangle className="mt-0.5 h-4 w-4 flex-shrink-0" />
					<span>{[...new Set(reasons)].join(" · ")}</span>
				</div>
			)}
			<details className="mt-3">
				<summary className="cursor-pointer text-sm text-primary-600 dark:text-primary-400">
					Show the rules
				</summary>
				<pre className="mt-2 overflow-x-auto rounded bg-secondary-900 p-3 text-xs text-secondary-100">
					{AUDIT_RULES}
				</pre>
			</details>
		</Card>
	);
}

export default function SecurityTab({ hostId, canManage, focusEventId = "" }) {
	const toast = useToast();
	const confirm = useConfirm();
	const queryClient = useQueryClient();
	const [eventFilter, setEventFilter] = useState("");
	const [showResolved, setShowResolved] = useState(false);
	const [resetOpen, setResetOpen] = useState(false);

	const { data, isLoading, error, refetch, isFetching } = useQuery({
		queryKey: securityKey(hostId),
		queryFn: () =>
			adminHostsAPI.getSecurityOverview(hostId).then((res) => res.data),
		enabled: !!hostId,
		refetchInterval: 60_000,
	});

	// The ports table reads the same events and baseline, so it refreshes
	// with the overview.
	const refresh = () => {
		queryClient.invalidateQueries({ queryKey: securityKey(hostId) });
		queryClient.invalidateQueries({ queryKey: listenersKey(hostId) });
	};
	const onError = (err) => toast.error(formatError(err));

	const settingsMutation = useMutation({
		mutationFn: (settings) =>
			adminHostsAPI.updateSecuritySettings(hostId, settings),
		onSuccess: () => {
			toast.success("Security settings saved");
			refresh();
		},
		onError,
	});
	// The host PUT replaces enabled and collectors, so they are sent as saved.
	const intervalMutation = useMutation({
		mutationFn: ({ settings, intervalS }) =>
			adminHostsAPI.updateSecuritySettings(hostId, {
				enabled: settings.enabled,
				collectors: settings.collectors ?? {},
				interval_s: intervalS,
			}),
		onSuccess: () => {
			toast.success("Check interval saved");
			refresh();
		},
		onError,
	});
	const resetMutation = useMutation({
		mutationFn: (keepAccepted) =>
			adminHostsAPI.resetSecurityBaseline(hostId, keepAccepted),
		onSuccess: () => {
			setResetOpen(false);
			toast.success("Baseline reset. PatchMon is learning this host again.");
			refresh();
		},
		onError,
	});
	const acceptMutation = useMutation({
		mutationFn: (eventId) => adminHostsAPI.acceptSecurityEvent(hostId, eventId),
		onSuccess: (res) => {
			const r = res.data;
			toast.success(
				`Added to the known-good list${r?.resolved > 1 ? ` and closed ${r.resolved} events` : ""}`,
			);
			refresh();
		},
		onError,
	});
	const resolveMutation = useMutation({
		mutationFn: (eventId) =>
			adminHostsAPI.resolveSecurityEvent(hostId, eventId),
		onSuccess: () => {
			toast.success("Event marked resolved");
			refresh();
		},
		onError,
	});
	const stopExpectingMutation = useMutation({
		mutationFn: (eventId) =>
			adminHostsAPI.stopExpectingSecurityListener(hostId, eventId),
		onSuccess: () => {
			toast.success("This port is no longer expected to listen");
			refresh();
		},
		onError,
	});
	const stopExpecting = async (event) => {
		const ev = event.evidence ?? {};
		const port = `${String(ev.proto ?? "").toUpperCase() || "port"} ${ev.port ?? "?"}`;
		const ok = await confirm({
			title: `Stop expecting ${port}?`,
			subtitle: "It is removed from this host's known-good listeners",
			message: `${port}${ev.proc ? ` (${ev.proc})` : ""} is forgotten and this event is closed. If the port opens again, it is reported as a new listener.`,
			confirmLabel: "Stop expecting",
			variant: "danger",
		});
		if (ok) stopExpectingMutation.mutate(event.id);
	};
	const baselineMutation = useMutation({
		mutationFn: (change) =>
			adminHostsAPI.changeSecurityBaseline(hostId, change),
		onSuccess: (_res, change) => {
			toast.success(
				change.action === "remove"
					? "Removed from the known-good list"
					: change.action === "pin"
						? "Pinned"
						: "Unpinned",
			);
			refresh();
		},
		onError,
	});
	const installMutation = useMutation({
		mutationFn: async () => {
			let res = await adminHostsAPI.installAuditRules(hostId, {
				installAuditd: true,
			});
			// Installing the package can outlast the server's wait. It then
			// answers "pending" with a request id to ask about.
			const deadline = Date.now() + AUDITD_INSTALL_WAIT_MS;
			while (res.data?.code === "pending") {
				if (Date.now() > deadline) {
					throw new Error(
						"The agent is still installing auditd. Check this host again in a few minutes.",
					);
				}
				await new Promise((r) => setTimeout(r, AUDITD_POLL_MS));
				res = await adminHostsAPI.auditRulesInstallStatus(
					hostId,
					res.data.request_id,
				);
			}
			return res;
		},
		onSuccess: (res) => {
			const r = res.data ?? {};
			if (r.success === false) {
				toast.error(r.message || r.error || "Install failed");
			} else {
				toast.success(r.message || "Audit rules installed");
			}
			refresh();
		},
		onError,
	});

	if (isLoading) {
		return (
			<div className="flex items-center gap-2 p-6 text-sm text-secondary-500 dark:text-secondary-300">
				<RefreshCw className="h-4 w-4 animate-spin" />
				Loading security…
			</div>
		);
	}
	if (error || !data?.overview) {
		return (
			<div className={`rounded-md border p-4 ${TONE_CLASSES.bad}`}>
				<p className="text-sm">
					Could not load security data:{" "}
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

	const { overview } = data;
	const recommended = data.recommended ?? [];
	const eventBusy =
		acceptMutation.isPending ||
		resolveMutation.isPending ||
		stopExpectingMutation.isPending;

	return (
		<div className="space-y-6">
			<div className="flex items-center justify-between">
				<h3 className="text-lg font-medium text-secondary-900 dark:text-white">
					Security
				</h3>
				<div className="flex items-center gap-2">
					{canManage && overview.settings.enabled && (
						<CheckNowButton
							hostId={hostId}
							refreshKeys={[
								securityKey(hostId),
								listenersKey(hostId),
								// Every period of the audit timeline.
								["host-security-audit-timeline", hostId],
							]}
						/>
					)}
					<button
						type="button"
						className="btn-outline inline-flex items-center gap-1 text-sm"
						onClick={() => refetch()}
						disabled={isFetching}
					>
						<RefreshCw
							className={`h-4 w-4 ${isFetching ? "animate-spin" : ""}`}
						/>
						Refresh
					</button>
				</div>
			</div>

			{overview.settings.enabled && <PostureBanner overview={overview} />}

			<SettingsCard
				overview={overview}
				recommended={recommended}
				canManage={canManage}
				saving={settingsMutation.isPending}
				onSave={(s) => settingsMutation.mutate(s)}
			/>

			<CheckIntervalCard
				settings={overview.settings}
				canManage={canManage}
				saving={intervalMutation.isPending}
				onSave={(intervalS) =>
					intervalMutation.mutate({ settings: overview.settings, intervalS })
				}
			/>

			<HostHealthCard hostId={hostId} />

			<SecurityAsk hostId={hostId} compact />

			{(overview.settings.enabled || overview.state) && (
				<>
					<HostPatchPriorityCard hostId={hostId} />
					<FactorList
						factors={overview.latest?.factors}
						eventFilter={eventFilter}
						onShowEvents={setEventFilter}
					/>
					<EventList
						events={overview.events ?? []}
						filter={eventFilter}
						onFilter={setEventFilter}
						showResolved={showResolved}
						onShowResolved={setShowResolved}
						hostId={hostId}
						canManage={canManage}
						focusEventId={focusEventId}
						busy={eventBusy}
						onAccept={(id) => acceptMutation.mutate(id)}
						onResolve={(id) => resolveMutation.mutate(id)}
						onStopExpecting={stopExpecting}
					/>
					<ActivityCard latest={overview.latest} />
					{overview.latest?.checks?.processes?.status === "ok" && (
						<Suspense fallback={null}>
							<ProcessTreeCard hostId={hostId} />
						</Suspense>
					)}
					<AuditActivityCard latest={overview.latest} />
					<AuditTimelineCard hostId={hostId} events={overview.events ?? []} />
					<ListenersCard
						hostId={hostId}
						canManage={canManage}
						busy={eventBusy || baselineMutation.isPending}
						onAccept={(id) => acceptMutation.mutate(id)}
						onBaselineChange={(c) => baselineMutation.mutate(c)}
						onStopExpecting={stopExpecting}
					/>
					<WatchedFilesCard hostId={hostId} canManage={canManage} />
					<SecurityHistoryCard hostId={hostId} />
					<HostAiHistory hostId={hostId} />
					<BaselineCard
						keys={overview.baseline_keys ?? []}
						canManage={canManage}
						busy={baselineMutation.isPending || resetMutation.isPending}
						onChange={(c) => baselineMutation.mutate(c)}
						onReset={() => setResetOpen(true)}
					/>
					<Card title="Last 30 days">
						<SecurityTrendChart trend={overview.trend} />
					</Card>
				</>
			)}

			<AuditRulesCard
				overview={overview}
				canManage={canManage}
				installing={installMutation.isPending}
				onInstall={() => installMutation.mutate()}
			/>

			<ResetBaselineDialog
				open={resetOpen}
				busy={resetMutation.isPending}
				onConfirm={(keep) => resetMutation.mutate(keep)}
				onCancel={() => setResetOpen(false)}
			/>
		</div>
	);
}

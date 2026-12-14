import { useInfiniteQuery, useQuery } from "@tanstack/react-query";
import { useState } from "react";
import {
	adminHostsAPI,
	formatDate,
	formatError,
	formatRelativeTime,
} from "../../utils/api";
import { PeerAddress } from "./PeerAddress";
import { COLLECTORS, EVENT_TYPES, POSTURES } from "./securityLabels";
import { Badge, Card } from "./ui";

const historyKey = (hostId) => ["host-security-history", hostId];
const compareKey = (hostId, from, to) => [
	"host-security-compare",
	hostId,
	from,
	to,
];

const PAGE = 25;

const PROCESS_LABELS = {
	zombies: "Zombie processes",
	stuck: "Stuck processes",
	long_running: "Long-running processes",
	threads: "Threads",
};

const FILE_CHANGES = {
	content: "content",
	mode: "permissions",
	owner: "owner",
	package: "package",
};

const collectorLabel = (name) =>
	COLLECTORS.find((c) => c.name === name)?.label ?? name;

const postureLabel = (p) => POSTURES[p]?.label ?? (p || "unknown");

const blank = (v) => (v === "" || v === null || v === undefined ? "none" : v);

const list = (v) => (Array.isArray(v) ? v : []);

const program = (p) => p.exe || p.comm || "unknown";

// hasChanges says whether a comparison found anything that differs.
export function hasChanges(c) {
	if (!c) return false;
	if ((c.risk_delta ?? 0) !== 0 || c.posture_changed || c.audit_rules_version)
		return true;
	const lists = [
		c.collectors,
		c.factors_added,
		c.factors_removed,
		c.factors_changed,
		c.metrics,
		c.listeners?.added,
		c.listeners?.removed,
		c.listeners_changed,
		c.files?.added,
		c.files?.removed,
		c.files_changed,
		c.events_opened,
		c.events_closed,
		c.processes,
		c.high_mem?.added,
		c.high_mem?.removed,
		c.high_threads?.added,
		c.high_threads?.removed,
		c.peers?.added,
		c.peers?.removed,
	];
	return lists.some((l) => list(l).length > 0);
}

// orderPair puts two history entries oldest first.
export function orderPair(a, b) {
	return new Date(a.received_at) <= new Date(b.received_at) ? [a, b] : [b, a];
}

function Section({ title, children }) {
	return (
		<div>
			<h5 className="mb-1 text-sm font-medium text-secondary-900 dark:text-white">
				{title}
			</h5>
			<ul className="space-y-1 text-sm text-secondary-700 dark:text-secondary-200">
				{children}
			</ul>
		</div>
	);
}

function Added({ children }) {
	return (
		<li className="flex flex-wrap items-center gap-2">
			<Badge tone="warn">added</Badge>
			<span className="break-all">{children}</span>
		</li>
	);
}

function Removed({ children }) {
	return (
		<li className="flex flex-wrap items-center gap-2">
			<Badge tone="muted">removed</Badge>
			<span className="break-all">{children}</span>
		</li>
	);
}

function Changed({ children }) {
	return (
		<li className="flex flex-wrap items-center gap-2">
			<Badge tone="info">changed</Badge>
			<span className="break-all">{children}</span>
		</li>
	);
}

function DiffList({ title, diff, render, keyOf }) {
	const added = list(diff?.added);
	const removed = list(diff?.removed);
	if (added.length === 0 && removed.length === 0) return null;
	return (
		<Section title={title}>
			{added.map((x) => (
				<Added key={`+${keyOf(x)}`}>{render(x)}</Added>
			))}
			{removed.map((x) => (
				<Removed key={`-${keyOf(x)}`}>{render(x)}</Removed>
			))}
		</Section>
	);
}

const listenerText = (l) =>
	`${String(l.proto ?? "").toUpperCase()} ${l.addr}:${l.port}${l.proc ? ` (${l.proc})` : ""}`;

const metricValue = (v) =>
	v === null || v === undefined
		? "not reported"
		: Number.isInteger(v)
			? String(v)
			: v.toFixed(2);

// CompareResult shows what changed from the older report to the newer one.
export function CompareResult({ c }) {
	const delta = c.risk_delta;
	return (
		<div className="space-y-4">
			<div className="flex flex-wrap items-center gap-2 text-sm text-secondary-700 dark:text-secondary-200">
				<span>
					{formatDate(c.from.received_at)} to {formatDate(c.to.received_at)}
				</span>
				{delta !== null && delta !== undefined && (
					<Badge tone={delta > 0 ? "warn" : delta < 0 ? "good" : "muted"}>
						Risk {delta > 0 ? `+${delta}` : delta}
					</Badge>
				)}
				{c.posture_changed && (
					<Badge tone="info">
						{postureLabel(c.from.posture)} to {postureLabel(c.to.posture)}
					</Badge>
				)}
			</div>
			{!c.detail_compared && (
				<p className="text-sm text-secondary-600 dark:text-secondary-300">
					One of these reports is older than the kept history, so only the
					score, factors, checks and counts are compared.
				</p>
			)}
			{!hasChanges(c) && (
				<p className="text-sm text-secondary-600 dark:text-secondary-300">
					Nothing changed between these reports.
				</p>
			)}

			{list(c.collectors).length > 0 && (
				<Section title="Checks">
					{c.collectors.map((x) => (
						<Changed key={x.name}>
							{collectorLabel(x.name)}: {blank(x.from)} to {blank(x.to)}
						</Changed>
					))}
				</Section>
			)}
			{(list(c.factors_added).length > 0 ||
				list(c.factors_removed).length > 0 ||
				list(c.factors_changed).length > 0) && (
				<Section title="Why the score changed">
					{list(c.factors_added).map((f) => (
						<Added key={`+${f.code}:${f.origin}`}>
							{f.label || f.code} (+{f.points})
						</Added>
					))}
					{list(c.factors_removed).map((f) => (
						<Removed key={`-${f.code}:${f.origin}`}>
							{f.label || f.code} (+{f.points})
						</Removed>
					))}
					{list(c.factors_changed).map((f) => (
						<Changed key={`~${f.code}`}>
							{f.label || f.code}: {f.from_points} to {f.to_points} points
						</Changed>
					))}
				</Section>
			)}
			{(list(c.events_opened).length > 0 ||
				list(c.events_closed).length > 0) && (
				<Section title="Open events">
					{list(c.events_opened).map((e) => (
						<Added key={`+${e.id}`}>
							{EVENT_TYPES[e.type] ?? e.type}
							{e.severity ? ` (${e.severity})` : ""}
						</Added>
					))}
					{list(c.events_closed).map((e) => (
						<Removed key={`-${e.id}`}>
							{EVENT_TYPES[e.type] ?? e.type} closed
						</Removed>
					))}
				</Section>
			)}
			{(list(c.listeners?.added).length > 0 ||
				list(c.listeners?.removed).length > 0 ||
				list(c.listeners_changed).length > 0) && (
				<Section title="Open ports">
					{list(c.listeners?.added).map((l) => (
						<Added key={`+${l.proto}|${l.addr}|${l.port}`}>
							<span className="font-mono">{listenerText(l)}</span>
						</Added>
					))}
					{list(c.listeners?.removed).map((l) => (
						<Removed key={`-${l.proto}|${l.addr}|${l.port}`}>
							<span className="font-mono">{listenerText(l)}</span>
						</Removed>
					))}
					{list(c.listeners_changed).map((l) => (
						<Changed key={`~${l.proto}|${l.addr}|${l.port}`}>
							<span className="font-mono">
								{String(l.proto ?? "").toUpperCase()} {l.addr}:{l.port}
							</span>{" "}
							now {blank(l.to_proc)} (was {blank(l.from_proc)})
						</Changed>
					))}
				</Section>
			)}
			{(list(c.files?.added).length > 0 ||
				list(c.files?.removed).length > 0 ||
				list(c.files_changed).length > 0) && (
				<Section title="Watched files">
					{list(c.files?.added).map((f) => (
						<Added key={`+${f.kind}|${f.path}`}>
							<span className="font-mono">{f.path}</span>
						</Added>
					))}
					{list(c.files?.removed).map((f) => (
						<Removed key={`-${f.kind}|${f.path}`}>
							<span className="font-mono">{f.path}</span>
						</Removed>
					))}
					{list(c.files_changed).map((f) => (
						<Changed key={`~${f.kind}|${f.path}`}>
							<span className="font-mono">{f.path}</span>:{" "}
							{list(f.changed)
								.map((k) => FILE_CHANGES[k] ?? k)
								.join(", ")}
							{list(f.changed).includes("mode") &&
								` (${blank(f.from?.mode)} to ${blank(f.to?.mode)})`}
							{list(f.changed).includes("owner") &&
								` (owner ${blank(f.from?.owner)} to ${blank(f.to?.owner)})`}
							{list(f.changed).includes("package") &&
								` (package ${blank(f.from?.pkg)} to ${blank(f.to?.pkg)})`}
						</Changed>
					))}
				</Section>
			)}
			<DiffList
				title="Outbound connections"
				diff={c.peers}
				keyOf={(p) => `${p.proto}|${p.raddr}|${p.rport}|${program(p)}`}
				render={(p) => (
					<>
						<span className="font-mono">{p.comm || "unknown"}</span> to{" "}
						<span className="font-mono">
							<PeerAddress raddr={p.raddr} rport={p.rport} />
						</span>
					</>
				)}
			/>
			{list(c.processes).length > 0 && (
				<Section title="Processes">
					{c.processes.map((p) => (
						<Changed key={p.name}>
							{PROCESS_LABELS[p.name] ?? p.name}: {blank(p.from)} to{" "}
							{blank(p.to)}
						</Changed>
					))}
				</Section>
			)}
			<DiffList
				title="Programs using the most memory"
				diff={c.high_mem}
				keyOf={program}
				render={(p) => <span className="font-mono">{program(p)}</span>}
			/>
			<DiffList
				title="Programs with the most threads"
				diff={c.high_threads}
				keyOf={program}
				render={(p) => <span className="font-mono">{program(p)}</span>}
			/>
			{c.audit_rules_version && (
				<Section title="Audit rules">
					<Changed>
						Version {blank(c.audit_rules_version.from)} to{" "}
						{blank(c.audit_rules_version.to)}
					</Changed>
				</Section>
			)}
			{list(c.metrics).length > 0 && (
				<Section title="Counts">
					{c.metrics.map((m) => (
						<Changed key={m.name}>
							<span className="font-mono">{m.name}</span>: {metricValue(m.from)}{" "}
							to {metricValue(m.to)}
						</Changed>
					))}
				</Section>
			)}
		</div>
	);
}

// SecurityHistoryCard lists the host's reports newest first. Pick two (or
// use "vs previous") to see what changed between them. Snapshots are kept
// for the days and count set in Settings > Security; older reports list
// without detail.
export function SecurityHistoryCard({ hostId }) {
	const [picked, setPicked] = useState([]);
	const [pair, setPair] = useState(null);

	const history = useInfiniteQuery({
		queryKey: historyKey(hostId),
		queryFn: ({ pageParam }) =>
			adminHostsAPI
				.getSecurityHistory(hostId, { limit: PAGE, before: pageParam })
				.then((res) => res.data),
		initialPageParam: undefined,
		getNextPageParam: (last) => last?.next_before ?? undefined,
		enabled: !!hostId,
	});
	const compare = useQuery({
		queryKey: compareKey(hostId, pair?.[0]?.id, pair?.[1]?.id),
		queryFn: () =>
			adminHostsAPI
				.compareSecurityHistory(hostId, pair[0].id, pair[1].id)
				.then((res) => res.data),
		enabled: !!pair,
	});

	const pages = history.data?.pages ?? [];
	const reports = pages.flatMap((p) => list(p?.reports));
	const retention = pages[0]?.retention;

	const toggle = (r) => {
		setPicked((cur) =>
			cur.some((x) => x.id === r.id)
				? cur.filter((x) => x.id !== r.id)
				: [...cur.slice(-1), r],
		);
	};
	const showPair = (a, b) => {
		setPicked([a, b]);
		setPair(orderPair(a, b));
	};

	return (
		<Card
			title="History"
			actions={
				<button
					type="button"
					className="btn-outline text-sm"
					disabled={picked.length !== 2}
					onClick={() => setPair(orderPair(picked[0], picked[1]))}
				>
					Compare selected
				</button>
			}
		>
			<p className="mb-3 text-sm text-secondary-600 dark:text-secondary-300">
				Each report the agent sent. Choose two to see what changed between them.
				{retention &&
					` Details are kept for ${retention.days} ${retention.days === 1 ? "day" : "days"}, at most ${retention.max} reports.`}
			</p>
			{history.isLoading ? (
				<p className="text-sm text-secondary-500">Loading…</p>
			) : history.error ? (
				<p className="text-sm text-red-700 dark:text-red-300">
					Could not load the history: {formatError(history.error)}
				</p>
			) : reports.length === 0 ? (
				<p className="text-sm text-secondary-500 dark:text-secondary-400">
					No reports yet.
				</p>
			) : (
				<>
					<div className="max-h-96 overflow-auto">
						<table className="min-w-full text-sm">
							<thead>
								<tr className="text-left text-xs text-secondary-500 dark:text-secondary-400">
									<th className="py-1 pr-2 font-medium">
										<span className="sr-only">Select</span>
									</th>
									<th className="py-1 pr-4 font-medium">Received</th>
									<th className="py-1 pr-4 font-medium">Risk</th>
									<th className="py-1 pr-4 font-medium">Posture</th>
									<th className="py-1 pr-4 font-medium">Checks</th>
									<th className="py-1 pr-4 font-medium">Open events</th>
									<th className="py-1 font-medium">
										<span className="sr-only">Actions</span>
									</th>
								</tr>
							</thead>
							<tbody className="divide-y divide-secondary-100 dark:divide-secondary-700">
								{reports.map((r, i) => {
									const prev = reports[i + 1];
									const checked = picked.some((x) => x.id === r.id);
									return (
										<tr
											key={r.id}
											className="text-secondary-700 dark:text-secondary-200"
										>
											<td className="py-1 pr-2">
												<input
													type="checkbox"
													checked={checked}
													onChange={() => toggle(r)}
													aria-label={`Select report from ${formatDate(r.received_at)}`}
												/>
											</td>
											<td className="py-1 pr-4 whitespace-nowrap">
												{formatRelativeTime(r.received_at)}
												<span className="ml-2 text-xs text-secondary-500 dark:text-secondary-400">
													{formatDate(r.received_at)}
												</span>
												{!r.has_detail && (
													<span
														className="ml-2 text-xs text-secondary-500"
														title="Older than the kept history: compared by summary only"
													>
														summary only
													</span>
												)}
											</td>
											<td className="py-1 pr-4">{r.risk_score ?? "?"}</td>
											<td className="py-1 pr-4">
												<Badge tone={POSTURES[r.posture]?.tone ?? "muted"}>
													{postureLabel(r.posture)}
												</Badge>
											</td>
											<td className="py-1 pr-4">
												{r.coverage_ok}/{r.coverage_total}
											</td>
											<td className="py-1 pr-4">{r.open_events}</td>
											<td className="py-1 whitespace-nowrap">
												{prev && (
													<button
														type="button"
														className="text-xs text-primary-600 hover:underline dark:text-primary-400"
														onClick={() => showPair(prev, r)}
													>
														vs previous
													</button>
												)}
											</td>
										</tr>
									);
								})}
							</tbody>
						</table>
					</div>
					{history.hasNextPage && (
						<button
							type="button"
							className="btn-outline mt-2 text-sm"
							disabled={history.isFetchingNextPage}
							onClick={() => history.fetchNextPage()}
						>
							{history.isFetchingNextPage ? "Loading…" : "Load older reports"}
						</button>
					)}
				</>
			)}

			{pair && (
				<div className="mt-4 border-t border-secondary-200 pt-4 dark:border-secondary-700">
					<div className="mb-3 flex items-center justify-between gap-2">
						<h5 className="text-sm font-medium text-secondary-900 dark:text-white">
							What changed
						</h5>
						<button
							type="button"
							className="text-xs text-primary-600 hover:underline dark:text-primary-400"
							onClick={() => setPair(null)}
						>
							Close
						</button>
					</div>
					{compare.isLoading ? (
						<p className="text-sm text-secondary-500">Comparing…</p>
					) : compare.error ? (
						<p className="text-sm text-red-700 dark:text-red-300">
							Could not compare these reports: {formatError(compare.error)}
						</p>
					) : compare.data ? (
						<CompareResult c={compare.data} />
					) : null}
				</div>
			)}
		</Card>
	);
}

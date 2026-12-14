import { useQuery } from "@tanstack/react-query";
import { Check, Pin, PinOff, Unplug } from "lucide-react";
import {
	adminHostsAPI,
	formatError,
	formatRelativeTime,
} from "../../utils/api";
import { KEY_SOURCES, LISTENER_STATES } from "./securityLabels";
import { Badge, Card } from "./ui";

export const listenersKey = (hostId) => ["host-security-listeners", hostId];

const portLabel = (proto, port) =>
	`${String(proto ?? "").toUpperCase() || "?"} ${port ?? "?"}`;

function StateBadge({ state }) {
	const s = LISTENER_STATES[state];
	if (!s)
		return <span className="text-xs text-secondary-500">{state || "?"}</span>;
	return (
		<Badge tone={s.tone} title={s.help}>
			{s.label}
		</Badge>
	);
}

// ListenersTable lists what is listening on the host now, from the latest
// full report: port, address, program, package, where it stands and how it
// got on the known-good list. With canManage a new port can be accepted and
// a known one pinned or unpinned.
export function ListenersTable({
	listeners,
	canManage,
	busy,
	onAccept,
	onBaselineChange,
}) {
	if (listeners.length === 0) {
		return (
			<p className="text-sm text-secondary-500 dark:text-secondary-400">
				No listening ports reported yet.
			</p>
		);
	}
	return (
		<div className="overflow-x-auto">
			<table className="min-w-full text-sm">
				<thead>
					<tr className="text-left text-xs text-secondary-500 dark:text-secondary-400">
						<th className="py-1 pr-4 font-medium">Port</th>
						<th className="py-1 pr-4 font-medium">Address</th>
						<th className="py-1 pr-4 font-medium">Program</th>
						<th className="py-1 pr-4 font-medium">Package</th>
						<th className="py-1 pr-4 font-medium">State</th>
						<th className="py-1 pr-4 font-medium">Known-good list</th>
						{canManage && (
							<th className="py-1 font-medium">
								<span className="sr-only">Actions</span>
							</th>
						)}
					</tr>
				</thead>
				<tbody className="divide-y divide-secondary-100 dark:divide-secondary-700">
					{listeners.map((l) => {
						const src = KEY_SOURCES[l.source];
						const pinned = l.source === "pinned";
						return (
							<tr
								key={`${l.proto}:${l.addr}:${l.port}`}
								className="text-secondary-700 dark:text-secondary-200"
							>
								<td className="py-1 pr-4 whitespace-nowrap font-mono text-xs">
									{portLabel(l.proto, l.port)}
								</td>
								<td className="py-1 pr-4 font-mono text-xs">{l.addr || "?"}</td>
								<td className="py-1 pr-4 font-mono text-xs">
									{l.proc || (
										<span className="font-sans text-secondary-500">
											unknown
										</span>
									)}
								</td>
								<td className="py-1 pr-4 font-mono text-xs">
									{l.pkg || (
										<span className="font-sans text-secondary-500">none</span>
									)}
								</td>
								<td className="py-1 pr-4 whitespace-nowrap">
									<StateBadge state={l.state} />
								</td>
								<td className="py-1 pr-4 whitespace-nowrap text-xs">
									{src ? (
										<span title={src.help}>{src.label}</span>
									) : (
										<span className="text-secondary-500">Not on the list</span>
									)}
								</td>
								{canManage && (
									<td className="py-1">
										<div className="flex justify-end gap-2">
											{l.event_id && (
												<button
													type="button"
													className="btn-outline inline-flex items-center gap-1 text-xs"
													disabled={busy}
													title="Add it to this host's known-good list so it stops raising events"
													onClick={() => onAccept(l.event_id)}
												>
													<Check className="h-3 w-3" />
													Accept as normal
												</button>
											)}
											{l.source && (
												<button
													type="button"
													className="btn-outline inline-flex items-center gap-1 text-xs"
													disabled={busy}
													title={
														pinned
															? "Let it drop off the list if it goes away"
															: "Keep it on the list, and report it if it stops listening"
													}
													onClick={() =>
														onBaselineChange({
															kind: "listener",
															key: l.key,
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
	);
}

// MissingListeners lists expected ports the latest reports did not show,
// with how many reports in a row they were absent.
export function MissingListeners({
	missing,
	missingAfter,
	canManage,
	busy,
	onStopExpecting,
}) {
	if (missing.length === 0) return null;
	return (
		<div className="mt-4">
			<h5 className="text-sm font-medium text-secondary-900 dark:text-white">
				Expected but not listening
			</h5>
			<ul className="mt-2 divide-y divide-secondary-100 dark:divide-secondary-700">
				{missing.map((m) => (
					<li
						key={m.key}
						className="flex flex-wrap items-center justify-between gap-2 py-2 text-sm text-secondary-700 dark:text-secondary-200"
					>
						<div className="flex flex-wrap items-center gap-2">
							<span className="font-mono text-xs">
								{portLabel(m.proto, m.port)}
							</span>
							{m.proc && (
								<span className="text-xs text-secondary-500 dark:text-secondary-400">
									last used by <span className="font-mono">{m.proc}</span>
								</span>
							)}
							<StateBadge state={m.state} />
							<span className="text-xs text-secondary-500 dark:text-secondary-400">
								Absent from {m.misses} report{m.misses === 1 ? "" : "s"} in a
								row
								{m.state === "pending" && missingAfter
									? `; an event opens at ${missingAfter}`
									: ""}
							</span>
						</div>
						{canManage && m.event_id && (
							<button
								type="button"
								className="btn-outline inline-flex items-center gap-1 text-xs"
								disabled={busy}
								title="Forget this port so a closed port no longer raises events"
								onClick={() =>
									onStopExpecting({
										id: m.event_id,
										type: "listener_missing",
										evidence: { proto: m.proto, port: m.port, proc: m.proc },
									})
								}
							>
								<Unplug className="h-3 w-3" />
								Stop expecting this port
							</button>
						)}
					</li>
				))}
			</ul>
		</div>
	);
}

// ListenersCard is the host's ports table: what is listening now, and the
// expected ports that went away.
export function ListenersCard({
	hostId,
	canManage,
	busy,
	onAccept,
	onBaselineChange,
	onStopExpecting,
}) {
	const q = useQuery({
		queryKey: listenersKey(hostId),
		queryFn: () =>
			adminHostsAPI.getSecurityListeners(hostId).then((res) => res.data),
		enabled: !!hostId,
		refetchInterval: 60_000,
	});
	const listeners = Array.isArray(q.data?.listeners) ? q.data.listeners : [];
	const missing = Array.isArray(q.data?.missing) ? q.data.missing : [];
	const newest = listeners.reduce(
		(acc, l) =>
			l.updated_at && (!acc || l.updated_at > acc) ? l.updated_at : acc,
		"",
	);
	return (
		<Card title="Listening ports">
			<p className="mb-2 text-sm text-secondary-600 dark:text-secondary-300">
				Every port open for connections on this host, the program behind it and
				whether it is on the known-good list.
				{newest && ` Updated ${formatRelativeTime(newest)}.`}
			</p>
			{q.data?.learning && (
				<p className="mb-2 text-sm text-secondary-500 dark:text-secondary-400">
					PatchMon is still learning this host, so no port is expected yet.
				</p>
			)}
			{q.isLoading ? (
				<p className="text-sm text-secondary-500">Loading…</p>
			) : q.error ? (
				<p className="text-sm text-red-700 dark:text-red-300">
					Could not load the listening ports: {formatError(q.error)}
				</p>
			) : (
				<>
					<ListenersTable
						listeners={listeners}
						canManage={canManage}
						busy={busy}
						onAccept={onAccept}
						onBaselineChange={onBaselineChange}
					/>
					<MissingListeners
						missing={missing}
						missingAfter={q.data?.missing_after}
						canManage={canManage}
						busy={busy}
						onStopExpecting={onStopExpecting}
					/>
				</>
			)}
		</Card>
	);
}

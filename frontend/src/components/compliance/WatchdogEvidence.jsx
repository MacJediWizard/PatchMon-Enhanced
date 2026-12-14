import { formatDistanceToNow } from "date-fns";
import { Eye } from "lucide-react";
import { Link } from "react-router-dom";

const TH =
	"px-4 py-2 text-left text-xs font-medium text-secondary-500 dark:text-white uppercase tracking-wider whitespace-nowrap";

const MAX_HOSTS_SHOWN = 5;

const ago = (ts) => {
	if (!ts) return null;
	const d = new Date(ts);
	if (Number.isNaN(d.getTime())) return null;
	return formatDistanceToNow(d, { addSuffix: true });
};

const hostLink = (hostId) =>
	`/hosts/${encodeURIComponent(hostId)}?tab=security`;

// WatchdogBadge marks a control in a framework's list that the security
// watchdog has findings for. It renders nothing when there are none.
export function WatchdogBadge({ watchdog }) {
	if (!watchdog?.total) return null;
	const open = watchdog.open ?? 0;
	const label =
		open > 0
			? `${open} open watchdog finding${open === 1 ? "" : "s"}`
			: `${watchdog.total} recent watchdog finding${watchdog.total === 1 ? "" : "s"}`;
	return (
		<span
			className={`inline-flex items-center gap-1 px-2 py-0.5 rounded text-xs font-medium ${
				open > 0
					? "bg-orange-100 text-orange-800 dark:bg-orange-900/30 dark:text-orange-300"
					: "bg-secondary-100 text-secondary-700 dark:bg-secondary-700 dark:text-white"
			}`}
			title="Security watchdog evidence. It does not change the control's status."
		>
			<Eye className="h-3 w-3" />
			{label}
		</span>
	);
}

function SignalHosts({ hosts }) {
	if (hosts.length === 0) {
		return <span className="text-secondary-400">-</span>;
	}
	const shown = hosts.slice(0, MAX_HOSTS_SHOWN);
	const more = hosts.length - shown.length;
	return (
		<span className="flex flex-wrap gap-x-2 gap-y-1">
			{shown.map((h) => (
				<Link
					key={h.host_id}
					to={hostLink(h.host_id)}
					className="text-primary-600 dark:text-primary-400 hover:underline"
					title={h.hostname || undefined}
				>
					{h.friendly_name || h.hostname || "Host"}
					{h.open > 0 ? ` (${h.open} open)` : ""}
				</Link>
			))}
			{more > 0 && (
				<span className="text-secondary-500 dark:text-secondary-300">
					+{more} more
				</span>
			)}
		</span>
	);
}

// WatchdogEvidence lists what the security watchdog watches for a control
// and what it found, host by host. The evidence sits beside the scan
// verdict and never changes it.
export default function WatchdogEvidence({ watchdog }) {
	if (!watchdog) return null;
	const signals = watchdog.signals || [];
	const found = signals.filter((s) => s.total > 0).length;
	return (
		<div className="card">
			<div className="px-4 py-3 border-b border-secondary-200 dark:border-secondary-600">
				<h2 className="text-base font-semibold text-secondary-900 dark:text-white">
					Watchdog evidence ({found} of {signals.length} signals)
				</h2>
				<p className="mt-1 text-xs text-secondary-500 dark:text-secondary-300">
					Findings from the security watchdog on {watchdog.watched_hosts ?? 0}{" "}
					watched host
					{watchdog.watched_hosts === 1 ? "" : "s"}: open events, plus events
					seen in the last {watchdog.window_days ?? 30} days. This is supporting
					evidence and does not change the control's status.
				</p>
			</div>
			{(watchdog.watched_hosts ?? 0) === 0 ? (
				<div className="py-8 px-4 text-center text-secondary-500 dark:text-white text-sm">
					No host has the security watchdog turned on, so there is no evidence
					for this control.
				</div>
			) : (
				<div className="overflow-x-auto">
					<table className="min-w-full divide-y divide-secondary-200 dark:divide-secondary-600">
						<thead className="bg-secondary-50 dark:bg-secondary-700">
							<tr>
								<th className={TH}>Signal</th>
								<th className={TH}>Maps to</th>
								<th className={TH}>Findings</th>
								<th className={TH}>Last seen</th>
								<th className={TH}>Hosts</th>
							</tr>
						</thead>
						<tbody className="bg-white dark:bg-secondary-800 divide-y divide-secondary-200 dark:divide-secondary-600 text-sm">
							{signals.map((s) => (
								<tr key={`${s.kind}/${s.code}`}>
									<td className="px-4 py-2">
										<span className="font-medium text-secondary-900 dark:text-white">
											{s.label || s.code}
										</span>
										<p className="text-xs font-mono text-secondary-500 dark:text-secondary-300">
											{s.kind === "factor" ? "risk factor " : ""}
											{s.code}
										</p>
									</td>
									<td className="px-4 py-2 text-xs font-mono text-secondary-600 dark:text-secondary-200">
										{(s.refs || []).join(", ") || "-"}
									</td>
									<td className="px-4 py-2 whitespace-nowrap text-xs">
										{s.total > 0 ? (
											s.kind === "factor" ? (
												<span className="text-orange-600 dark:text-orange-400 font-medium">
													{s.total} host{s.total === 1 ? "" : "s"} scored
												</span>
											) : (
												<>
													<span className="text-orange-600 dark:text-orange-400 font-medium">
														{s.open ?? 0} open
													</span>
													<span className="text-secondary-500 dark:text-secondary-300">
														{" · "}
														{s.total} in window
													</span>
												</>
											)
										) : (
											<span className="text-green-600 dark:text-green-400">
												None
											</span>
										)}
									</td>
									<td className="px-4 py-2 whitespace-nowrap text-xs text-secondary-600 dark:text-secondary-300">
										{ago(s.last_seen) || "-"}
									</td>
									<td className="px-4 py-2 text-xs">
										<SignalHosts hosts={s.hosts || []} />
									</td>
								</tr>
							))}
						</tbody>
					</table>
				</div>
			)}
		</div>
	);
}

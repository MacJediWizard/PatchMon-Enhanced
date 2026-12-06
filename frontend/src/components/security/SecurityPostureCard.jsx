import { useQuery } from "@tanstack/react-query";
import { Shield } from "lucide-react";
import { Link } from "react-router-dom";
import { securityAPI } from "../../utils/api";
import { securitySummaryKey } from "./SecurityInsights";
import { NEEDS_ATTENTION, POSTURE_ORDER, POSTURES } from "./securityLabels";
import { Badge } from "./ui";

const INSIGHTS = "/reporting?tab=insights";

// SecurityPostureCard is the "Security Watchdog" dashboard card: how many
// watched hosts need a look, with a link to Reporting > Insights.
export default function SecurityPostureCard() {
	// Same key as the Insights tab's default range, so they share the cache.
	const { data, isLoading, error } = useQuery({
		queryKey: securitySummaryKey(30),
		queryFn: () => securityAPI.getSummary(30).then((res) => res.data),
		staleTime: 60_000,
		refetchInterval: 60_000,
	});

	let body;
	if (isLoading) {
		body = (
			<p className="text-sm text-secondary-500 dark:text-secondary-300">
				Loading…
			</p>
		);
	} else if (error || !data) {
		body = (
			<p className="text-sm text-red-600 dark:text-red-400">
				Could not load security status.
			</p>
		);
	} else if (data.enabled_hosts === 0) {
		body = (
			<p className="text-sm text-secondary-600 dark:text-secondary-300">
				Not turned on for any host yet. Turn it on from a host's Security tab.
			</p>
		);
	} else {
		const attention = NEEDS_ATTENTION.reduce(
			(n, k) => n + (data.postures[k] ?? 0),
			0,
		);
		const rows = POSTURE_ORDER.filter((k) => data.postures[k] > 0);
		body = (
			<>
				<p
					className={`text-3xl font-semibold ${attention > 0 ? "text-red-600 dark:text-red-400" : "text-green-600 dark:text-green-400"}`}
				>
					{attention}
					<span className="ml-2 text-sm font-normal text-secondary-600 dark:text-secondary-300">
						of {data.enabled_hosts} watched{" "}
						{data.enabled_hosts === 1 ? "host needs" : "hosts need"} a look
					</span>
				</p>
				<ul className="mt-3 flex flex-wrap gap-2">
					{rows.map((k) => {
						const p = POSTURES[k];
						return (
							<li key={k}>
								<Badge tone={p.tone} title={p.text}>
									{p.label}: {data.postures[k]}
								</Badge>
							</li>
						);
					})}
				</ul>
				<dl className="mt-3 grid grid-cols-2 gap-2 text-sm">
					<div>
						<dt className="text-secondary-500 dark:text-secondary-300">
							Checks working
						</dt>
						<dd className="font-medium text-secondary-900 dark:text-white">
							{data.coverage_ok} of {data.coverage_total}
						</dd>
					</div>
					<div>
						<dt className="text-secondary-500 dark:text-secondary-300">
							Open events
						</dt>
						<dd className="font-medium text-secondary-900 dark:text-white">
							{data.open_events}
							{data.critical_events > 0 &&
								` (${data.critical_events} critical)`}
						</dd>
					</div>
				</dl>
			</>
		);
	}

	return (
		<div className="card flex h-full w-full flex-col p-4 sm:p-6">
			<div className="mb-3 flex items-center justify-between">
				<h3 className="flex items-center gap-2 text-lg font-medium text-secondary-900 dark:text-white">
					<Shield className="h-5 w-5 text-primary-600" />
					Security Watchdog
				</h3>
				<Link
					to={INSIGHTS}
					className="text-sm text-primary-600 hover:underline dark:text-primary-400"
				>
					Open Insights
				</Link>
			</div>
			<div className="min-h-0 flex-1 overflow-y-auto">{body}</div>
		</div>
	);
}

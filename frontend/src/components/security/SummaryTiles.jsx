import { NEEDS_ATTENTION, TONE_CLASSES } from "./securityLabels";

export function Tile({ label, value, detail, tone }) {
	return (
		<div
			className={`rounded-md border p-4 ${tone ? TONE_CLASSES[tone] : "border-secondary-200 dark:border-secondary-600"}`}
		>
			<p className="text-sm text-secondary-600 dark:text-secondary-300">
				{label}
			</p>
			<p className="mt-1 text-2xl font-semibold text-secondary-900 dark:text-white">
				{value}
			</p>
			{detail && (
				<p className="mt-1 text-xs text-secondary-500 dark:text-secondary-300">
					{detail}
				</p>
			)}
		</div>
	);
}

// SummaryTiles is the row of totals from /security/summary, shared by
// Insights and the Security page so both count the same way.
export default function SummaryTiles({ data }) {
	const attention = NEEDS_ATTENTION.reduce(
		(n, k) => n + (data.postures[k] ?? 0),
		0,
	);
	const notReporting =
		(data.postures.STALE ?? 0) + (data.postures.WAITING ?? 0);
	const coveragePct = data.coverage_total
		? Math.round((data.coverage_ok / data.coverage_total) * 100)
		: 0;

	return (
		<div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
			<Tile
				label="Hosts watched"
				value={`${data.enabled_hosts} of ${data.total_hosts}`}
				detail="Hosts with the security watchdog turned on"
			/>
			<Tile
				label="Need a look"
				value={attention}
				tone={attention > 0 ? "bad" : "good"}
				detail={
					notReporting > 0
						? `${notReporting} more not reporting`
						: "Elevated, high or critical"
				}
			/>
			<Tile
				label="Checks working"
				value={`${data.coverage_ok} of ${data.coverage_total}`}
				tone={coveragePct < 100 ? "warn" : undefined}
				detail={`${coveragePct}%. Hosts without a recent report count as not working.`}
			/>
			<Tile
				label="Open events"
				value={data.open_events}
				tone={data.critical_events > 0 ? "bad" : undefined}
				detail={`${data.critical_events} critical`}
			/>
		</div>
	);
}

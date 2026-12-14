import { postureInfo, SCORED_POSTURES } from "./securityLabels";
import { Badge } from "./ui";

// PostureBadge shows a host's security status, and its risk score when the
// status has one. No posture means the watchdog is off for the host.
// showScore={false} shows the status alone, for tables with a score column.
export default function PostureBadge({
	posture,
	riskScore = null,
	showScore = true,
}) {
	if (!posture) {
		return (
			<span
				className="text-secondary-400 dark:text-secondary-500"
				title="The security watchdog is off for this host"
			>
				—
			</span>
		);
	}
	const p = postureInfo(posture);
	const scored =
		showScore &&
		SCORED_POSTURES.includes(posture) &&
		riskScore !== null &&
		riskScore !== undefined;
	const badge = (
		<Badge tone={p.tone} title={p.text}>
			{p.label}
		</Badge>
	);
	if (!scored) return badge;
	return (
		<span className="inline-flex items-center gap-1.5">
			{badge}
			<span
				className="text-xs font-medium text-secondary-700 dark:text-secondary-200"
				title={`Risk score ${riskScore} out of 100`}
			>
				<span className="sr-only">Risk score </span>
				{riskScore}
				<span className="sr-only"> out of 100</span>
			</span>
		</span>
	);
}

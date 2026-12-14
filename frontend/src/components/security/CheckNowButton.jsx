import { useMutation, useQueryClient } from "@tanstack/react-query";
import { ScanSearch } from "lucide-react";
import { useToast } from "../../contexts/ToastContext";
import { adminHostsAPI, formatError, securityAPI } from "../../utils/api";
import { AGENT_UPDATE_REASON } from "./securityLabels";

// How long after a check-now to refresh: the agent checks within seconds and
// the report is in well before this.
const REFRESH_AFTER_MS = 20_000;

// checkNowSummary turns a bulk check-now answer into one sentence.
export function checkNowSummary(r) {
	const parts = [];
	const queued = (r.queued ?? 0) + (r.already_queued ?? 0);
	if (queued > 0) {
		parts.push(`${queued} host${queued === 1 ? "" : "s"} asked to check now`);
	}
	if (r.offline > 0) {
		parts.push(`${r.offline} offline`);
	}
	if (r.unsupported > 0) {
		parts.push(`${r.unsupported} with an agent too old to check now`);
	}
	if (r.failed > 0) {
		parts.push(`${r.failed} could not be asked`);
	}
	const skipped = r.skipped?.length ?? 0;
	if (skipped > 0) {
		parts.push(
			`${skipped} skipped because the watchdog is off or the host is gone`,
		);
	}
	if (parts.length === 0) return "No watched hosts to check.";
	const sentence = `${parts.join(", ")}.`;
	return r.unsupported > 0
		? `${sentence} To check ${r.unsupported === 1 ? "it" : "them"}, ${AGENT_UPDATE_REASON}.`
		: sentence;
}

// The words for each per-host answer, for lists of results.
export const CHECK_NOW_OUTCOMES = {
	queued: { label: "Asked to check now", tone: "good" },
	already_queued: {
		label: "Already asked, waiting for the agent",
		tone: "good",
	},
	offline: {
		label: "Offline, checks when it reconnects",
		tone: "muted",
	},
	unsupported: {
		label: `Agent too old to check now: ${AGENT_UPDATE_REASON}`,
		tone: "warn",
	},
	failed: { label: "Could not be asked", tone: "bad" },
};

// CheckNowButton asks one host (hostId), the chosen hosts (hostIds) or every
// watched host (neither) to run the security checks now. Agents ignore a
// request made within 30 seconds of their last check. onResults gets the
// answer of a request for several hosts, with the outcome for each host.
export default function CheckNowButton({
	hostId,
	hostIds,
	refreshKeys = [],
	onResults,
}) {
	const chosen = Array.isArray(hostIds);
	const toast = useToast();
	const queryClient = useQueryClient();
	const refreshLater = () =>
		setTimeout(() => {
			for (const key of refreshKeys) {
				queryClient.invalidateQueries({ queryKey: key });
			}
		}, REFRESH_AFTER_MS);

	const mutation = useMutation({
		mutationFn: () =>
			(hostId
				? adminHostsAPI.securityCheckNow(hostId)
				: chosen
					? securityAPI.checkNow(hostIds)
					: securityAPI.checkNow()
			).then((res) => res.data),
		onSuccess: (r) => {
			if (!hostId) {
				const warn = (r.failed ?? 0) > 0 || (r.unsupported ?? 0) > 0;
				(warn ? toast.warning : toast.success)(checkNowSummary(r));
				onResults?.(r);
				refreshLater();
				return;
			}
			switch (r.status) {
				case "queued":
				case "already_queued":
					toast.success(
						"Check requested. Results show here in about 20 seconds.",
					);
					refreshLater();
					break;
				case "offline":
					toast.warning(
						"The agent is offline, so it cannot check now. It checks when it reconnects.",
					);
					break;
				case "unsupported":
					toast.warning(
						`This host's agent is too old to check now. To use this, ${AGENT_UPDATE_REASON}.`,
					);
					break;
				default:
					toast.error("Could not ask the agent to check now.");
			}
		},
		onError: (err) => toast.error(formatError(err)),
	});

	return (
		<button
			type="button"
			className="btn-outline inline-flex items-center gap-1 text-sm"
			onClick={() => mutation.mutate()}
			disabled={mutation.isPending || (chosen && hostIds.length === 0)}
			title={
				hostId
					? "Run the security checks on this host now"
					: chosen
						? "Run the security checks on the selected hosts now"
						: "Run the security checks on every watched host now"
			}
		>
			<ScanSearch
				className={`h-4 w-4 ${mutation.isPending ? "animate-pulse" : ""}`}
			/>
			{hostId
				? "Check now"
				: chosen
					? hostIds.length > 0
						? `Check ${hostIds.length} selected now`
						: "Check selected now"
					: "Check all now"}
		</button>
	);
}

import { useMutation, useQueryClient } from "@tanstack/react-query";
import { ScanSearch } from "lucide-react";
import { useToast } from "../../contexts/ToastContext";
import { adminHostsAPI, formatError, securityAPI } from "../../utils/api";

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
	if (r.failed > 0) {
		parts.push(`${r.failed} could not be asked`);
	}
	return parts.length > 0
		? `${parts.join(", ")}.`
		: "No watched hosts to check.";
}

// CheckNowButton asks one host (hostId) or every watched host (no hostId) to
// run the security checks now. Agents ignore a request made within 30 seconds
// of their last check.
export default function CheckNowButton({ hostId, refreshKeys = [] }) {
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
				: securityAPI.checkNow()
			).then((res) => res.data),
		onSuccess: (r) => {
			if (!hostId) {
				const failed = (r.failed ?? 0) > 0;
				(failed ? toast.warning : toast.success)(checkNowSummary(r));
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
			disabled={mutation.isPending}
			title={
				hostId
					? "Run the security checks on this host now"
					: "Run the security checks on every watched host now"
			}
		>
			<ScanSearch
				className={`h-4 w-4 ${mutation.isPending ? "animate-pulse" : ""}`}
			/>
			{hostId ? "Check now" : "Check all now"}
		</button>
	);
}

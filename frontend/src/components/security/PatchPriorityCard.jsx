import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Loader2, Sparkles } from "lucide-react";
import { Link } from "react-router-dom";
import {
	adminHostsAPI,
	formatError,
	formatRelativeTime,
	securityAPI,
} from "../../utils/api";
import { AiWarning, RunItems, unavailable } from "./AiInsights";
import { TONE_CLASSES } from "./securityLabels";
import { Badge, Card } from "./ui";

// Pending updates ordered by how exposed the program is. The order always
// comes from PatchMon's ranking; the AI note only explains it.

export const patchPriorityKey = (hostId) => ["security-patch-priority", hostId];
export const fleetPatchPriorityKey = ["security-patch-priority-fleet"];

export const PATCH_TIERS = {
	exposed_security: {
		label: "Security update, reachable from the network",
		tone: "bad",
	},
	exposed: { label: "Update, reachable from the network", tone: "warn" },
	kernel_or_library: {
		label: "Security update to the kernel or a core library",
		tone: "warn",
	},
	local_only: { label: "Update, only reachable from this host", tone: "info" },
	no_listener_linked: {
		label: "No listening port linked to this package",
		tone: "muted",
	},
	unknown: { label: "Exposure unknown", tone: "muted" },
};

export const EXPOSURE_NOTES = {
	no_listeners:
		"Turn on the security watchdog's listening ports check to rank these by exposure.",
	owners_unknown:
		"PatchMon could not tell which package owns most listening ports on this host, so this order is a rough guide.",
	windows:
		"Windows updates cannot be matched to programs, so they are ordered security first.",
	watchdog_off: "The security watchdog is off for this host.",
};

const SCORE_NOTE =
	"Counted in the risk score because it has a security update and listens on a port; ranked lower here because only this host can reach it.";

const NOTE_BUDGET_TEXT = "Today's AI budget for patch notes is used up.";

const SUBTITLE =
	"Pending updates, ordered by how exposed the program is. Firewalls are not taken into account.";

// portLine reads "tcp network:443 (nginx)"; a library link says who uses it.
export function portLine(port, via) {
	if (via !== "library") return port;
	return port.replace(/ \(([^)]+)\)$/, " (used by $1)");
}

function TierBadge({ tier }) {
	const t = PATCH_TIERS[tier] ?? PATCH_TIERS.unknown;
	return <Badge tone={t.tone}>{t.label}</Badge>;
}

function PatchRow({ item, host }) {
	return (
		<li className="space-y-1 py-2">
			<div className="flex flex-wrap items-center gap-2">
				<span className="text-sm font-medium text-secondary-900 dark:text-white">
					{item.package}
				</span>
				<span className="text-xs text-secondary-500 dark:text-secondary-300">
					{item.current_version}
					{item.available_version ? ` → ${item.available_version}` : ""}
				</span>
				<TierBadge tier={item.tier} />
				{item.via === "kernel" && <Badge tone="muted">Kernel</Badge>}
			</div>
			{host}
			{item.ports?.length > 0 && (
				<p className="break-all text-xs text-secondary-600 dark:text-secondary-300">
					{item.ports.map((p) => portLine(p, item.via)).join(" · ")}
				</p>
			)}
			{item.tier === "local_only" &&
				item.security &&
				item.via !== "library" && (
					<p className="text-xs text-secondary-500 dark:text-secondary-400">
						{SCORE_NOTE}
					</p>
				)}
			{item.pending_since && (
				<p className="text-xs text-secondary-500 dark:text-secondary-400">
					Pending since {formatRelativeTime(item.pending_since)}
				</p>
			)}
		</li>
	);
}

function PatchNote({ data, hostId }) {
	const queryClient = useQueryClient();
	const explain = useMutation({
		mutationFn: () =>
			adminHostsAPI.explainPatchPriority(hostId).then((res) => res.data),
		onSuccess: (res) => {
			queryClient.setQueryData(patchPriorityKey(hostId), (old) =>
				old ? { ...old, ai_note: res.run, ai_note_stale: false } : old,
			);
			// Refetch so the list shown is the one the AI was given.
			queryClient.invalidateQueries({ queryKey: patchPriorityKey(hostId) });
		},
	});
	if (!data.ai_note_available) return null;
	const run = data.ai_note;
	const stale = !!data.ai_note_stale;
	// Explaining an unchanged list again returns the same cached note.
	const unchanged = run?.status === "ok" && !stale;
	return (
		<section
			aria-label="AI note"
			className="mt-3 border-t border-secondary-200 pt-3 dark:border-secondary-700"
		>
			<div className="mb-1 flex flex-wrap items-center justify-between gap-2">
				<h5 className="flex items-center gap-1 text-sm font-medium text-secondary-900 dark:text-white">
					<Sparkles className="h-4 w-4" aria-hidden="true" />
					Why these matter
				</h5>
				<button
					type="button"
					className="btn-outline inline-flex items-center gap-1 text-xs"
					disabled={explain.isPending || unchanged}
					title={
						unchanged ? "Nothing has changed since the last answer" : undefined
					}
					onClick={() => explain.mutate()}
				>
					{explain.isPending ? (
						<Loader2 className="h-3 w-3 animate-spin" />
					) : (
						<Sparkles className="h-3 w-3" />
					)}
					{run && stale ? "Explain again (updates changed)" : "Explain"}
				</button>
			</div>
			{explain.error && (
				<div
					className={`mb-2 rounded-md border p-2 text-xs ${TONE_CLASSES.warn}`}
				>
					{formatError(explain.error)}
				</div>
			)}
			{run && (
				<div className={`space-y-1 ${stale ? "opacity-60" : ""}`}>
					<p className="text-xs text-secondary-500 dark:text-secondary-300">
						{run.created_at && formatRelativeTime(run.created_at)}
						{stale && " · The updates have changed since this was written"}
					</p>
					<RunItems run={run} budgetText={NOTE_BUDGET_TEXT} />
					<AiWarning />
				</div>
			)}
		</section>
	);
}

// HostPatchPriorityCard sits on a host's Security tab. Hidden when the host
// has no pending updates or the server lacks the endpoint; any other failure
// is shown, so a broken load never looks like "nothing to patch".
export function HostPatchPriorityCard({ hostId }) {
	const q = useQuery({
		queryKey: patchPriorityKey(hostId),
		queryFn: () =>
			adminHostsAPI.getPatchPriority(hostId).then((res) => res.data),
		enabled: !!hostId,
	});
	if (q.isLoading || unavailable(q.error)) return null;
	if (q.error) {
		return (
			<Card title="Patch these first">
				<p className="text-sm text-red-600 dark:text-red-400">
					Could not load: {formatError(q.error)}
				</p>
			</Card>
		);
	}
	if (!q.data?.items?.length) return null;
	const data = q.data;
	return (
		<Card title="Patch these first">
			<p className="mb-2 text-xs text-secondary-500 dark:text-secondary-300">
				{SUBTITLE}
			</p>
			{data.exposure_note && EXPOSURE_NOTES[data.exposure_note] && (
				<div
					className={`mb-2 rounded-md border p-2 text-xs ${TONE_CLASSES.info}`}
				>
					{EXPOSURE_NOTES[data.exposure_note]}
				</div>
			)}
			<ol className="divide-y divide-secondary-100 dark:divide-secondary-700">
				{data.items.map((it) => (
					<PatchRow key={it.package} item={it} />
				))}
			</ol>
			<PatchNote data={data} hostId={hostId} />
		</Card>
	);
}

// FleetPatchPriorityCard is the most exposed pending updates across all
// hosts, on Reporting > Insights.
export function FleetPatchPriorityCard() {
	const q = useQuery({
		queryKey: fleetPatchPriorityKey,
		queryFn: () => securityAPI.getPatchPriority(50).then((res) => res.data),
	});
	if (q.isLoading) {
		return (
			<Card title="Patch these first">
				<Loader2 className="h-4 w-4 animate-spin text-secondary-400" />
			</Card>
		);
	}
	if (q.error) {
		return (
			<Card title="Patch these first">
				<p className="text-sm text-red-600 dark:text-red-400">
					Could not load: {formatError(q.error)}
				</p>
			</Card>
		);
	}
	const data = q.data ?? {};
	const items = data.items ?? [];
	return (
		<Card title="Patch these first">
			<p className="mb-2 text-xs text-secondary-500 dark:text-secondary-300">
				{SUBTITLE}
			</p>
			{data.hosts_without_listeners > 0 && (
				<p className="mb-2 text-xs text-secondary-500 dark:text-secondary-300">
					{data.hosts_without_listeners === 1
						? "1 host does not report its listening ports, so its updates are not ranked here."
						: `${data.hosts_without_listeners} hosts do not report their listening ports, so their updates are not ranked here.`}
				</p>
			)}
			{items.length ? (
				<ol className="divide-y divide-secondary-100 dark:divide-secondary-700">
					{items.map((it) => (
						<PatchRow
							key={`${it.host_id}:${it.package}`}
							item={it}
							host={
								<Link
									to={`/hosts/${it.host_id}?tab=security`}
									className="text-xs text-primary-600 hover:underline dark:text-primary-400"
								>
									{it.host_name || it.host_id}
								</Link>
							}
						/>
					))}
				</ol>
			) : (
				<p className="text-sm text-secondary-500 dark:text-secondary-300">
					No pending updates reachable from the network.
				</p>
			)}
		</Card>
	);
}

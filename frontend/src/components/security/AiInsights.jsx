import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Loader2, Sparkles, X } from "lucide-react";
import { useState } from "react";
import { Link } from "react-router-dom";
import {
	aiAPI,
	formatError,
	formatRelativeTime,
	securityAPI,
} from "../../utils/api";
import { TONE_CLASSES } from "./securityLabels";
import { Badge, Card } from "./ui";

// AI notes on the security watchdog: written by the model from the watchdog's
// own data, read-only, and always marked as possibly wrong.

export const aiReviewsKey = ["security-ai-reviews"];
export const aiRunsKey = (params) => ["ai-runs", params];

const BRIEF_HOURS = [
	{ hours: 24, label: "Last 24 hours" },
	{ hours: 72, label: "Last 3 days" },
	{ hours: 168, label: "Last 7 days" },
];

export const FEATURE_LABELS = {
	triage: "Alert check",
	brief: "Summary",
	correlation: "Incident name",
	review: "Daily look",
	accept_hint: "Accept hint",
	patch_priority: "Patch note",
	config_explain: "Change explanation",
	incident_story: "Incident story",
};

// A 403 or 404 means AI is not part of this install or not for this user:
// the AI parts then stay out of the way.
export const unavailable = (err) => [403, 404].includes(err?.response?.status);

export function AiWarning() {
	return (
		<p className="flex items-center gap-1 text-xs text-secondary-500 dark:text-secondary-300">
			<Sparkles className="h-3 w-3" aria-hidden="true" />
			Written by AI. It can be wrong, so check before you act on it.
		</p>
	);
}

// The statements of one AI reply. budgetText replaces the generic failure
// line when the day's budget for this feature is spent.
export function RunItems({ run, budgetText }) {
	const items = run.output?.items ?? [];
	if (run.status === "budget" && budgetText) {
		return (
			<p className="text-sm text-secondary-500 dark:text-secondary-300">
				{budgetText}
			</p>
		);
	}
	if (run.status !== "ok") {
		return (
			<p className="text-sm text-secondary-500 dark:text-secondary-300">
				The AI could not answer this time
				{run.error ? `: ${run.error}` : "."}
			</p>
		);
	}
	if (!items.length) {
		return (
			<p className="text-sm text-secondary-500 dark:text-secondary-300">
				The AI found nothing worth mentioning.
			</p>
		);
	}
	return (
		<ul className="list-disc space-y-1 pl-5 text-sm text-secondary-700 dark:text-secondary-200">
			{items.map((it, i) => (
				// Items have no id; the order of one saved reply never changes.
				// biome-ignore lint/suspicious/noArrayIndexKey: static list
				<li key={i}>{it.text}</li>
			))}
		</ul>
	);
}

function RunList({ runs, showFeature }) {
	return (
		<ul className="divide-y divide-secondary-100 dark:divide-secondary-700">
			{runs.map((r) => (
				<li key={r.id} className="space-y-1 py-3">
					<div className="flex flex-wrap items-center gap-2 text-xs text-secondary-500 dark:text-secondary-300">
						{showFeature && (
							<Badge tone="info">
								{FEATURE_LABELS[r.feature] ?? r.feature}
							</Badge>
						)}
						{r.status !== "ok" && <Badge tone="warn">Failed</Badge>}
						<span>{formatRelativeTime(r.created_at)}</span>
						{r.model && <span>· {r.model}</span>}
					</div>
					<RunItems run={r} />
				</li>
			))}
		</ul>
	);
}

function ReviewList({ reviews, canManage }) {
	const queryClient = useQueryClient();
	const dismiss = useMutation({
		mutationFn: (id) => securityAPI.dismissAiReview(id),
		onSettled: () => queryClient.invalidateQueries({ queryKey: aiReviewsKey }),
	});
	if (!reviews.length) {
		return (
			<p className="text-sm text-secondary-500 dark:text-secondary-300">
				No AI observations right now.
			</p>
		);
	}
	return (
		<>
			{dismiss.error && (
				<p className="mb-2 text-sm text-red-600 dark:text-red-400">
					Could not dismiss: {formatError(dismiss.error)}
				</p>
			)}
			<ul className="divide-y divide-secondary-100 dark:divide-secondary-700">
				{reviews.map((v) => (
					<li key={v.id} className="flex items-start gap-2 py-2">
						<div className="min-w-0 flex-1">
							<p className="text-sm text-secondary-900 dark:text-white">
								{v.observation}
							</p>
							<p className="text-xs text-secondary-500 dark:text-secondary-300">
								<Link
									to={`/hosts/${v.host_id}?tab=security`}
									className="text-primary-600 hover:underline dark:text-primary-400"
								>
									{v.host_name || v.host_id}
								</Link>
								{" · "}
								{formatRelativeTime(v.created_at)}
							</p>
						</div>
						{canManage && (
							<button
								type="button"
								onClick={() => dismiss.mutate(v.id)}
								disabled={dismiss.isPending}
								className="rounded p-1 text-secondary-400 hover:bg-secondary-100 hover:text-secondary-600 disabled:opacity-50 dark:hover:bg-secondary-700"
								aria-label={`Dismiss observation about ${v.host_name || v.host_id}`}
								title="Dismiss"
							>
								<X className="h-4 w-4" />
							</button>
						)}
					</li>
				))}
			</ul>
		</>
	);
}

// SecurityAiCard is the AI part of Reporting > Insights: the daily AI
// observations, past summaries, and a button to write a summary now.
export function SecurityAiCard({ canManage }) {
	const queryClient = useQueryClient();
	const [hours, setHours] = useState(24);
	const briefParams = { feature: "brief", limit: 5 };
	const reviews = useQuery({
		queryKey: aiReviewsKey,
		queryFn: () =>
			securityAPI.getAiReviews({ limit: 20 }).then((res) => res.data.reviews),
		retry: (n, err) => !unavailable(err) && n < 2,
	});
	const briefs = useQuery({
		queryKey: aiRunsKey(briefParams),
		queryFn: () => aiAPI.getRuns(briefParams).then((res) => res.data.runs),
		retry: (n, err) => !unavailable(err) && n < 2,
	});
	const briefNow = useMutation({
		mutationFn: () => securityAPI.briefNow(hours).then((res) => res.data),
		onSuccess: () =>
			queryClient.invalidateQueries({ queryKey: aiRunsKey(briefParams) }),
	});

	if (unavailable(reviews.error) || unavailable(briefs.error)) return null;

	const fresh = briefNow.data?.run;
	const past = (briefs.data ?? []).filter((r) => r.id !== fresh?.id);

	return (
		<Card
			title={
				<span className="flex items-center gap-2">
					<Sparkles className="h-4 w-4" />
					AI notes
				</span>
			}
		>
			<div className="space-y-6">
				<AiWarning />

				<section aria-labelledby="ai-observations">
					<h5
						id="ai-observations"
						className="mb-2 text-sm font-medium text-secondary-900 dark:text-white"
					>
						Things the AI noticed
					</h5>
					<p className="mb-2 text-xs text-secondary-500 dark:text-secondary-300">
						Once a day the AI looks over each watched host for patterns a single
						alert would miss, like logins at odd hours.
					</p>
					{reviews.isLoading ? (
						<Loader2 className="h-4 w-4 animate-spin text-secondary-400" />
					) : reviews.error ? (
						<p className="text-sm text-red-600 dark:text-red-400">
							Could not load: {formatError(reviews.error)}
						</p>
					) : (
						<ReviewList reviews={reviews.data ?? []} canManage={canManage} />
					)}
				</section>

				<section aria-labelledby="ai-briefs">
					<div className="mb-2 flex flex-wrap items-center justify-between gap-2">
						<h5
							id="ai-briefs"
							className="text-sm font-medium text-secondary-900 dark:text-white"
						>
							Security summary
						</h5>
						<div className="flex items-center gap-2">
							<label htmlFor="ai-brief-hours" className="sr-only">
								Period
							</label>
							<select
								id="ai-brief-hours"
								value={hours}
								onChange={(e) => setHours(Number(e.target.value))}
								className="rounded-md border border-secondary-300 bg-white px-2 py-1 text-sm text-secondary-900 dark:border-secondary-600 dark:bg-secondary-900 dark:text-white"
							>
								{BRIEF_HOURS.map((o) => (
									<option key={o.hours} value={o.hours}>
										{o.label}
									</option>
								))}
							</select>
							<button
								type="button"
								onClick={() => briefNow.mutate()}
								disabled={briefNow.isPending}
								className="btn-outline flex items-center gap-1 text-sm"
							>
								{briefNow.isPending ? (
									<Loader2 className="h-4 w-4 animate-spin" />
								) : (
									<Sparkles className="h-4 w-4" />
								)}
								Write summary now
							</button>
						</div>
					</div>
					<p className="mb-2 text-xs text-secondary-500 dark:text-secondary-300">
						A short write-up of what the watchdog saw. Scheduled reports with
						the Security watchdog section include one too.
					</p>
					{briefNow.error && (
						<div
							className={`mb-2 rounded-md border p-3 text-sm ${TONE_CLASSES.warn}`}
						>
							{formatError(briefNow.error)}
						</div>
					)}
					{fresh && (
						<div className="mb-2 rounded-md border border-primary-200 p-3 dark:border-primary-800">
							<RunList runs={[fresh]} />
						</div>
					)}
					{briefs.isLoading ? (
						<Loader2 className="h-4 w-4 animate-spin text-secondary-400" />
					) : past.length ? (
						<RunList runs={past} />
					) : (
						!fresh && (
							<p className="text-sm text-secondary-500 dark:text-secondary-300">
								No summaries yet. An admin turns AI Insights on in Settings &gt;
								AI.
							</p>
						)
					)}
				</section>
			</div>
		</Card>
	);
}

// HostAiHistory is the AI part of a host's Security tab: what the AI said
// about this host's alerts and its daily look. Hidden when there is none.
export function HostAiHistory({ hostId }) {
	const params = { subject_type: "host", subject_id: hostId, limit: 10 };
	const runs = useQuery({
		queryKey: aiRunsKey(params),
		queryFn: () => aiAPI.getRuns(params).then((res) => res.data.runs),
		retry: (n, err) => !unavailable(err) && n < 2,
	});
	if (!runs.data?.length) return null;
	return (
		<Card
			title={
				<span className="flex items-center gap-2">
					<Sparkles className="h-4 w-4" />
					AI notes for this host
				</span>
			}
		>
			<div className="space-y-2">
				<AiWarning />
				<p className="text-xs text-secondary-500 dark:text-secondary-300">
					Alert checks are added to the alert messages sent to your channels.
				</p>
				<RunList runs={runs.data} showFeature />
			</div>
		</Card>
	);
}

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Loader2, Sparkles } from "lucide-react";
import { useCallback, useState } from "react";
import { Link } from "react-router-dom";
import { formatDate, formatError, securityAPI } from "../../utils/api";
import { AiWarning } from "./AiInsights";
import { describeEvent, EVENT_TYPES, TONE_CLASSES } from "./securityLabels";
import { Badge } from "./ui";

// An incident's events in order. The order, stages and patterns come from
// PatchMon's own rules. The AI story at the bottom is advice only: nothing
// here resolves or changes anything.

export const incidentTimelineKey = (id) => [
	"security",
	"incident-timeline",
	id,
];

const STORY_BUDGET_TEXT = "Today's AI budget for incident stories is used up.";

const hostLink = (hostId) => `/hosts/${hostId}?tab=security`;
const rowId = (incidentId, eventId) => `tl-${incidentId}-${eventId}`;
const entryLabel = (e) =>
	`${EVENT_TYPES[e.type] ?? e.type} on ${e.host_name || e.host_id}`;

function EntryRow({ incidentId, entry, highlighted }) {
	const folded = entry.folded > 0;
	const resolved = !!entry.resolved_at;
	return (
		<li
			id={folded ? undefined : rowId(incidentId, entry.event_id)}
			tabIndex={folded ? undefined : -1}
			data-testid="timeline-entry"
			data-highlighted={highlighted ? "true" : undefined}
			className={`flex flex-wrap items-start gap-2 py-2 text-sm ${resolved ? "opacity-60" : ""} ${highlighted ? "rounded bg-primary-50 dark:bg-primary-900/30" : ""}`}
		>
			<span className="w-40 shrink-0 text-xs text-secondary-500 dark:text-secondary-300">
				{entry.ongoing
					? `ongoing since ${formatDate(entry.first_seen)}`
					: formatDate(entry.at)}
			</span>
			<Link
				to={hostLink(entry.host_id)}
				className="text-primary-600 hover:underline dark:text-primary-400"
			>
				{entry.host_name || entry.host_id}
			</Link>
			<Badge tone="info">{entry.stage_label || entry.stage}</Badge>
			<div className="min-w-0 flex-1">
				<span className="font-medium text-secondary-900 dark:text-white">
					{EVENT_TYPES[entry.type] ?? entry.type}
				</span>{" "}
				{folded ? (
					<span className="text-secondary-600 dark:text-secondary-300">
						{entry.folded} failed-login events, {entry.count} attempts
					</span>
				) : (
					<span className="break-all text-secondary-600 dark:text-secondary-300">
						{describeEvent(entry.type, entry.evidence)}
					</span>
				)}
			</div>
			{entry.member && (
				<span
					className="inline-flex items-center gap-1 text-xs text-secondary-500 dark:text-secondary-300"
					title="Part of this incident"
				>
					<span
						className="h-2 w-2 rounded-full bg-primary-500"
						aria-hidden="true"
					/>
					part of this incident
				</span>
			)}
		</li>
	);
}

function StoryItems({ run, patterns, entries, onCite }) {
	const items = run.output?.items ?? [];
	if (run.status === "budget") {
		return (
			<p className="text-sm text-secondary-500 dark:text-secondary-300">
				{STORY_BUDGET_TEXT}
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
	const patternById = Object.fromEntries(patterns.map((p) => [p.id, p]));
	const entryById = Object.fromEntries(
		entries.filter((e) => e.event_id).map((e) => [e.event_id, e]),
	);
	return (
		<ol className="list-decimal space-y-2 pl-5 text-sm text-secondary-700 dark:text-secondary-200">
			{items.map((it, i) => (
				// Items of one saved reply never reorder.
				// biome-ignore lint/suspicious/noArrayIndexKey: static list
				<li key={i}>
					<p>{it.text}</p>
					<div className="mt-1 flex flex-wrap gap-1">
						{(it.cited_ids ?? []).map((id) =>
							patternById[id] ? (
								<Badge key={id} tone="warn">
									{patternById[id].label}
								</Badge>
							) : entryById[id] ? (
								<button
									key={id}
									type="button"
									data-testid="story-cite"
									className="rounded border border-secondary-300 px-1 text-xs text-secondary-600 hover:bg-secondary-100 dark:border-secondary-600 dark:text-secondary-300"
									onClick={() => onCite(id)}
								>
									{entryLabel(entryById[id])}
								</button>
							) : (
								<span
									key={id}
									data-testid="story-cite-missing"
									className="text-xs text-secondary-500 dark:text-secondary-400"
								>
									an event not in this list
								</span>
							),
						)}
					</div>
				</li>
			))}
		</ol>
	);
}

function AiStory({ tl, asking, askError, onAsk, onCite }) {
	const run = tl.ai_story;
	const stale = !!tl.ai_story_stale;
	const unchanged = run?.status === "ok" && !stale;
	return (
		<section
			aria-label="AI story"
			data-testid="ai-story"
			className="mt-3 border-t border-secondary-200 pt-3 dark:border-secondary-700"
		>
			<button
				type="button"
				className="btn-outline mb-2 inline-flex items-center gap-1 text-xs"
				disabled={asking || unchanged}
				title={
					unchanged ? "Nothing has changed since the last answer" : undefined
				}
				onClick={onAsk}
			>
				{asking ? (
					<Loader2 className="h-3 w-3 animate-spin" />
				) : (
					<Sparkles className="h-3 w-3" />
				)}
				Ask AI to tell the story
			</button>
			{askError && (
				<div
					className={`mb-2 rounded-md border p-2 text-xs ${TONE_CLASSES.warn}`}
				>
					{formatError(askError)}
				</div>
			)}
			{run && (
				<div className={`space-y-1 ${stale ? "opacity-60" : ""}`}>
					<h6 className="text-xs font-medium text-secondary-900 dark:text-white">
						AI narrative, unverified
					</h6>
					{stale && (
						<p className="text-xs text-secondary-600 dark:text-secondary-300">
							New events arrived since this story was written. Ask again.
						</p>
					)}
					<StoryItems
						run={run}
						patterns={tl.patterns ?? []}
						entries={tl.entries ?? []}
						onCite={onCite}
					/>
					<AiWarning />
				</div>
			)}
			<p className="mt-1 text-xs text-secondary-500 dark:text-secondary-400">
				AI can be wrong. It never resolves or changes anything.
			</p>
		</section>
	);
}

export function IncidentTimeline({ incidentId, enabled = true }) {
	const queryClient = useQueryClient();
	const key = incidentTimelineKey(incidentId);
	// hover follows the pointer or keyboard focus; picked sticks on click
	// or tap. cited is the row a story chip last pointed at.
	const [hover, setHover] = useState(null);
	const [picked, setPicked] = useState(null);
	const [cited, setCited] = useState(null);
	const onCite = useCallback(
		(eventId) => {
			setCited(eventId);
			const row = document.getElementById(rowId(incidentId, eventId));
			row?.scrollIntoView?.({ behavior: "smooth", block: "center" });
			row?.focus?.({ preventScroll: true });
		},
		[incidentId],
	);
	const q = useQuery({
		queryKey: key,
		queryFn: () =>
			securityAPI.getIncidentTimeline(incidentId).then((res) => res.data),
		enabled,
	});
	const ask = useMutation({
		mutationFn: () =>
			securityAPI.askIncidentStory(incidentId).then((res) => res.data),
		onSuccess: (data) => {
			queryClient.setQueryData(key, (old) =>
				old ? { ...old, ai_story: data.run, ai_story_stale: false } : old,
			);
			queryClient.invalidateQueries({ queryKey: key });
		},
	});

	if (q.isLoading) {
		return <Loader2 className="h-4 w-4 animate-spin text-secondary-400" />;
	}
	if (q.error) {
		return (
			<p className="text-xs text-red-600 dark:text-red-400">
				Could not load the timeline: {formatError(q.error)}
			</p>
		);
	}
	const tl = q.data;
	if (!tl) return null;
	const entries = tl.entries ?? [];
	const patterns = tl.patterns ?? [];
	const shown = hover ?? picked;
	const lit = new Set(patterns.find((p) => p.id === shown)?.event_ids ?? []);
	return (
		<div
			className="mt-2 rounded-md border border-secondary-200 bg-secondary-50 p-3 dark:border-secondary-700 dark:bg-secondary-800/50"
			data-testid="incident-timeline"
		>
			<div className="mb-2 flex flex-wrap items-center gap-2 text-xs text-secondary-600 dark:text-secondary-300">
				<span>
					Window: {formatDate(tl.window_start)} – {formatDate(tl.window_end)}
				</span>
				{Object.entries(tl.stages ?? {}).map(([stage, n]) => {
					const label =
						entries.find((e) => e.stage === stage)?.stage_label || stage;
					return (
						<Badge key={stage} tone="muted">
							{label}: {n}
						</Badge>
					);
				})}
			</div>
			{entries.length === 0 ? (
				<p className="text-sm text-secondary-500 dark:text-secondary-300">
					No events in this window.
				</p>
			) : (
				<ol className="divide-y divide-secondary-100 dark:divide-secondary-700">
					{entries.map((e) => (
						<EntryRow
							key={e.event_id || `fold-${e.host_id}`}
							incidentId={incidentId}
							entry={e}
							highlighted={
								!!e.event_id && (lit.has(e.event_id) || e.event_id === cited)
							}
						/>
					))}
				</ol>
			)}
			{tl.truncated && (
				<p className="mt-2 text-xs text-secondary-500 dark:text-secondary-400">
					Showing the first 200 events in this window.
				</p>
			)}
			{patterns.length > 0 && (
				<section aria-label="Patterns PatchMon found" className="mt-3">
					<h6 className="text-xs font-medium text-secondary-900 dark:text-white">
						Patterns PatchMon found
					</h6>
					<ul className="mt-1 space-y-1 text-sm text-secondary-700 dark:text-secondary-200">
						{patterns.map((p) => (
							<li key={p.id}>
								<button
									type="button"
									data-testid="timeline-pattern"
									aria-pressed={picked === p.id}
									title="Highlight the events in this pattern"
									className={`rounded px-1 text-left hover:bg-primary-50 dark:hover:bg-primary-900/30 ${picked === p.id ? "bg-primary-50 dark:bg-primary-900/30" : ""}`}
									onMouseEnter={() => setHover(p.id)}
									onMouseLeave={() => setHover(null)}
									onFocus={() => setHover(p.id)}
									onBlur={() => setHover(null)}
									onClick={() =>
										setPicked((cur) => (cur === p.id ? null : p.id))
									}
								>
									{p.label} on {p.host_name || p.host_id}
								</button>
							</li>
						))}
					</ul>
				</section>
			)}
			{tl.ai_story_available && (
				<AiStory
					tl={tl}
					asking={ask.isPending}
					askError={ask.error}
					onAsk={() => ask.mutate()}
					onCite={onCite}
				/>
			)}
		</div>
	);
}

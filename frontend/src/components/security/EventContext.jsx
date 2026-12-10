import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Loader2, Sparkles } from "lucide-react";
import {
	adminHostsAPI,
	formatError,
	formatRelativeTime,
} from "../../utils/api";
import { AiWarning, RunItems } from "./AiInsights";
import { TONE_CLASSES } from "./securityLabels";
import { Badge } from "./ui";

// What PatchMon knows about one event, and, below it, the AI's opinion.
// The facts come from deterministic code and are shown with AI off. The AI
// opinion is advice only: nothing here accepts, resolves or hides an event.

export const eventContextKey = (hostId, eventId) => [
	"security-event-context",
	hostId,
	eventId,
];

const HINT_BUDGET_TEXT = "Today's AI budget for accept hints is used up.";

// The verdict badge never uses the green "good" tone: "probably expected"
// is still only an opinion. A stale hint is shown as "probably expected"
// only while the current facts still allow that verdict.
export function hintBadge(output, { stale = false, maxVerdict } = {}) {
	if (stale && maxVerdict !== "likely_expected") {
		return { tone: "warn", text: "AI: worth checking" };
	}
	if (output?.verdict === "likely_expected" && !output.downgraded) {
		return { tone: "info", text: "AI: probably expected" };
	}
	return { tone: "warn", text: "AI: worth checking" };
}

// accept_scope first, then the rest in server order.
export function orderFacts(facts) {
	const list = facts ?? [];
	return [
		...list.filter((f) => f.code === "accept_scope"),
		...list.filter((f) => f.code !== "accept_scope"),
	];
}

function AiHint({ ctx, canAsk, asking, askError, onAsk }) {
	const run = ctx.ai_hint;
	const stale = !!ctx.ai_hint_stale;
	const showRun = run && ctx.hint_eligible;
	if (!showRun && !canAsk) return null;
	const badge =
		run?.status === "ok"
			? hintBadge(run.output, { stale, maxVerdict: ctx.max_verdict })
			: null;
	// Asking again with unchanged facts returns the same cached answer.
	const unchanged = run?.status === "ok" && !stale;
	return (
		<section
			aria-label="AI opinion"
			className="mt-3 border-t border-secondary-200 pt-3 dark:border-secondary-700"
		>
			<div className="mb-1 flex flex-wrap items-center justify-between gap-2">
				<h6 className="flex items-center gap-1 text-xs font-medium text-secondary-900 dark:text-white">
					<Sparkles className="h-3 w-3" aria-hidden="true" />
					AI opinion
				</h6>
				{canAsk && (
					<button
						type="button"
						className="btn-outline inline-flex items-center gap-1 text-xs"
						disabled={asking || unchanged}
						title={
							unchanged
								? "Nothing has changed since the last answer"
								: undefined
						}
						onClick={onAsk}
					>
						{asking ? (
							<Loader2 className="h-3 w-3 animate-spin" />
						) : (
							<Sparkles className="h-3 w-3" />
						)}
						{!run
							? "Ask AI"
							: stale
								? "Ask again (facts changed)"
								: "Ask again"}
					</button>
				)}
			</div>
			{askError && (
				<div
					className={`mb-2 rounded-md border p-2 text-xs ${TONE_CLASSES.warn}`}
				>
					{formatError(askError)}
				</div>
			)}
			{showRun && (
				<div
					className={`space-y-1 ${stale ? "opacity-60" : ""}`}
					data-testid="ai-hint"
				>
					<div className="flex flex-wrap items-center gap-2 text-xs text-secondary-500 dark:text-secondary-300">
						{badge && <Badge tone={badge.tone}>{badge.text}</Badge>}
						{run.created_at && (
							<span>{formatRelativeTime(run.created_at)}</span>
						)}
						{stale && <span>Facts have changed since this was written</span>}
					</div>
					{run.status === "ok" && run.output?.downgraded && (
						<p className="text-xs text-secondary-600 dark:text-secondary-300">
							The AI suggested this was expected, but PatchMon's facts don't
							support that.
						</p>
					)}
					<RunItems run={run} budgetText={HINT_BUDGET_TEXT} />
					<AiWarning />
				</div>
			)}
		</section>
	);
}

// EventContext is the panel under an event row. canAsk already includes the
// row's "can manage, open and acceptable" gate.
export function EventContext({ hostId, eventId, canAsk }) {
	const queryClient = useQueryClient();
	const key = eventContextKey(hostId, eventId);
	const ctx = useQuery({
		queryKey: key,
		queryFn: () =>
			adminHostsAPI
				.getSecurityEventContext(hostId, eventId)
				.then((res) => res.data),
	});
	const ask = useMutation({
		mutationFn: () =>
			adminHostsAPI
				.askSecurityEventHint(hostId, eventId)
				.then((res) => res.data),
		onSuccess: (data) => {
			queryClient.setQueryData(key, (old) =>
				old ? { ...old, ai_hint: data.run, ai_hint_stale: false } : old,
			);
			// The server recomputed the facts before asking; refetch so the
			// facts shown are the ones the AI saw, with a fresh stale flag.
			queryClient.invalidateQueries({ queryKey: key });
		},
	});

	if (ctx.isLoading) {
		return <Loader2 className="h-4 w-4 animate-spin text-secondary-400" />;
	}
	if (ctx.error) {
		return (
			<p className="text-xs text-red-600 dark:text-red-400">
				Could not load: {formatError(ctx.error)}
			</p>
		);
	}
	const c = ctx.data;
	const facts = orderFacts(c?.facts);
	return (
		<div className="mt-2 rounded-md border border-secondary-200 bg-secondary-50 p-3 dark:border-secondary-700 dark:bg-secondary-800/50">
			<h6 className="mb-1 text-xs font-medium text-secondary-900 dark:text-white">
				What PatchMon knows
			</h6>
			{facts.length ? (
				<ul className="list-disc space-y-1 pl-5 text-xs text-secondary-700 dark:text-secondary-200">
					{facts.map((f) => (
						<li
							key={f.id}
							className={
								f.code === "accept_scope"
									? "font-medium text-secondary-900 dark:text-white"
									: ""
							}
						>
							{f.code === "accept_scope" && "Note: "}
							{f.text}
						</li>
					))}
				</ul>
			) : (
				<p className="text-xs text-secondary-500 dark:text-secondary-300">
					PatchMon has nothing more to add about this event.
				</p>
			)}
			<AiHint
				ctx={c}
				canAsk={canAsk && c.hint_eligible && !!c.ai_hint_available}
				asking={ask.isPending}
				askError={ask.error}
				onAsk={() => ask.mutate()}
			/>
		</div>
	);
}

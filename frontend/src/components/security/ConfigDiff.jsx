import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Loader2, Sparkles } from "lucide-react";
import {
	adminHostsAPI,
	formatError,
	formatRelativeTime,
} from "../../utils/api";
import { AiWarning, RunItems } from "./AiInsights";
import { eventContextKey } from "./EventContext";
import { TONE_CLASSES } from "./securityLabels";
import { Badge } from "./ui";

// What changed in a watched file, as the agent captured it after hiding
// secrets. Everything above the AI block is deterministic. The AI block is
// advice only: nothing here accepts, resolves or hides an event.

export const STATUS_TEXT = {
	too_large: "This file is too large to show what changed.",
	binary: "This file is not text, so PatchMon cannot show what changed.",
	withheld:
		"This file holds password data, so PatchMon never reads its content.",
	too_many: "Many files changed at once; PatchMon only captured some of them.",
	hidden_only:
		"Only hidden values changed (for example a rotated password or token).",
};

export const NOT_CAPTURED_TEXT =
	"PatchMon did not capture this change. Changes are captured for SSH, sudo, PAM, cron, preload and systemd unit files when change capture is on and the agent is updated.";

const EXPLAIN_BUDGET_TEXT =
	"Today's AI budget for change explanations is used up.";

// "neutral" is never shown as good news: the AI is not a check.
export function explainBadge(output) {
	switch (output?.verdict) {
		case "weakens":
			return { tone: "bad", text: "AI: weakens security" };
		case "neutral":
			return { tone: "muted", text: "AI saw no weakening (not a check)" };
		default:
			return { tone: "warn", text: "AI: unclear" };
	}
}

const REDACTED = "[REDACTED]";

// LineText renders a line as React text, with [REDACTED] as a muted pill.
function LineText({ text }) {
	const parts = String(text ?? "").split(REDACTED);
	return parts.map((p, i) => (
		// Parts of one line never reorder.
		// biome-ignore lint/suspicious/noArrayIndexKey: static split
		<span key={i}>
			{p}
			{i < parts.length - 1 && (
				<span
					className="mx-0.5 rounded bg-secondary-200 px-1 text-secondary-500 dark:bg-secondary-700 dark:text-secondary-300"
					data-testid="redacted-pill"
				>
					hidden
				</span>
			)}
		</span>
	));
}

const LINE_CLASSES = {
	"+": "bg-green-50 text-green-800 dark:bg-green-900/30 dark:text-green-200",
	"-": "bg-red-50 text-red-800 dark:bg-red-900/30 dark:text-red-200",
};

function DiffLines({ lines }) {
	return (
		<pre className="overflow-x-auto rounded border border-secondary-200 bg-white text-xs dark:border-secondary-700 dark:bg-secondary-900">
			<ol className="font-mono">
				{lines.map((l, i) => (
					<li
						// Lines of one saved diff never reorder.
						// biome-ignore lint/suspicious/noArrayIndexKey: static list
						key={i}
						data-op={l.op}
						className={`flex gap-2 px-2 ${LINE_CLASSES[l.op] ?? "text-secondary-500 dark:text-secondary-400"}`}
					>
						<span className="w-8 shrink-0 select-none text-right text-secondary-400">
							{l.n}
						</span>
						<span className="w-3 shrink-0 select-none">
							{l.op === "+" || l.op === "-" ? l.op : " "}
						</span>
						<span className="whitespace-pre-wrap break-all">
							<LineText text={l.text} />
						</span>
					</li>
				))}
			</ol>
		</pre>
	);
}

// Line counts are known only for a shown diff, or one left out of a full
// report; other statuses carry none, and "+0 −0" would read as no change.
const hasCounts = (diff) =>
	diff.status === "ok" ||
	(diff.status === "too_many" && (diff.added ?? 0) + (diff.removed ?? 0) > 0);

function DiffEntry({ diff }) {
	return (
		<div className="space-y-2" data-testid="config-diff-entry">
			<div className="flex flex-wrap items-center gap-2 text-xs text-secondary-600 dark:text-secondary-300">
				<span>Changed {formatRelativeTime(diff.created_at)}</span>
				{hasCounts(diff) && (
					<span className="font-mono">
						+{diff.added} −{diff.removed}
					</span>
				)}
				{diff.current && <Badge tone="info">current</Badge>}
			</div>
			{diff.status === "ok" ? (
				diff.lines?.length > 0 && <DiffLines lines={diff.lines} />
			) : (
				<p className="text-xs text-secondary-600 dark:text-secondary-300">
					{STATUS_TEXT[diff.status] ?? "PatchMon cannot show this change."}
				</p>
			)}
			{diff.redacted > 0 && (
				<p className="text-xs text-secondary-500 dark:text-secondary-400">
					{diff.redacted} {diff.redacted === 1 ? "value was" : "values were"}{" "}
					hidden before leaving the host.
				</p>
			)}
			{diff.truncated && (
				<p className="text-xs text-secondary-500 dark:text-secondary-400">
					Only part of this change is shown.
				</p>
			)}
			{diff.flags?.length > 0 && (
				<section aria-label="Worth a look">
					<h6 className="text-xs font-medium text-secondary-900 dark:text-white">
						Worth a look
					</h6>
					<ul
						className={`mt-1 list-disc space-y-1 rounded-md border p-2 pl-6 text-xs ${TONE_CLASSES.warn}`}
					>
						{diff.flags.map((f) => (
							<li key={`${f.code}:${f.line}`}>{f.text}</li>
						))}
					</ul>
				</section>
			)}
			{diff.pkg_note && (
				<p className="text-xs text-secondary-500 dark:text-secondary-400">
					{diff.pkg_note}
				</p>
			)}
		</div>
	);
}

function AiExplain({ ctx, canAsk, asking, askError, onAsk }) {
	const run = ctx.ai_explain;
	const stale = !!ctx.ai_explain_stale;
	const askable = canAsk && ctx.explain_eligible;
	if (!run && !askable) return null;
	const unchanged = run?.status === "ok" && !stale;
	const badge = run?.status === "ok" ? explainBadge(run.output) : null;
	return (
		<section
			aria-label="AI explanation"
			data-testid="ai-explain"
			className="mt-3 border-t border-secondary-200 pt-3 dark:border-secondary-700"
		>
			{askable && (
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
					Ask AI what this change means
				</button>
			)}
			{askError && (
				<div
					className={`mb-2 rounded-md border p-2 text-xs ${TONE_CLASSES.warn}`}
				>
					{formatError(askError)}
				</div>
			)}
			{run && (
				<div className={`space-y-1 ${stale ? "opacity-60" : ""}`}>
					<div className="flex flex-wrap items-center gap-2 text-xs text-secondary-500 dark:text-secondary-300">
						{badge && <Badge tone={badge.tone}>{badge.text}</Badge>}
						{run.created_at && (
							<span>{formatRelativeTime(run.created_at)}</span>
						)}
					</div>
					{run.status === "ok" && run.output?.downgraded && (
						<p className="text-xs text-secondary-600 dark:text-secondary-300">
							The AI saw no weakening, but PatchMon's rules found something to
							look at, so it is shown as unclear.
						</p>
					)}
					{stale && (
						<p className="text-xs text-secondary-600 dark:text-secondary-300">
							The change has moved on since this explanation. Ask again.
						</p>
					)}
					<RunItems run={run} budgetText={EXPLAIN_BUDGET_TEXT} />
					<AiWarning />
				</div>
			)}
			<p className="mt-1 text-xs text-secondary-500 dark:text-secondary-400">
				AI can be wrong. It never changes or accepts anything.
			</p>
		</section>
	);
}

// ConfigDiff is the "What changed?" panel for config_drift and unit_change
// events. It shares the event context query with EventContext.
export function ConfigDiff({ hostId, eventId, canAsk = true }) {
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
				.askSecurityEventExplain(hostId, eventId)
				.then((res) => res.data),
		onSuccess: (data) => {
			queryClient.setQueryData(key, (old) =>
				old ? { ...old, ai_explain: data.run, ai_explain_stale: false } : old,
			);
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
	const c = ctx.data ?? {};
	const diffs = c.config_diffs ?? [];
	return (
		<div
			className="mt-2 space-y-3 rounded-md border border-secondary-200 bg-secondary-50 p-3 dark:border-secondary-700 dark:bg-secondary-800/50"
			data-testid="config-diff"
		>
			{diffs.length === 0 ? (
				<p className="text-xs text-secondary-600 dark:text-secondary-300">
					{NOT_CAPTURED_TEXT}
				</p>
			) : (
				diffs.map((d) => <DiffEntry key={d.id} diff={d} />)
			)}
			{c.ai_explain_available && (
				<AiExplain
					ctx={c}
					canAsk={canAsk}
					asking={ask.isPending}
					askError={ask.error}
					onAsk={() => ask.mutate()}
				/>
			)}
		</div>
	);
}

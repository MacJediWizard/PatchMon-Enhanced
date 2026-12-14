import { RotateCcw } from "lucide-react";
import { useEffect, useId, useRef, useState } from "react";
import ModalPortal from "../ui/ModalPortal";
import {
	checkInterval,
	intervalText,
	MAX_INTERVAL_S,
	MIN_INTERVAL_S,
} from "./tuning";
import { Card } from "./ui";

const inputClass =
	"block w-32 rounded-md border border-secondary-300 bg-white px-3 py-1.5 text-sm text-secondary-900 focus:border-primary-500 focus:outline-none focus:ring-1 focus:ring-primary-500 dark:border-secondary-600 dark:bg-secondary-900 dark:text-white";

// CheckIntervalCard sets how often this host's agent sends a security
// report: the global default, or the host's own value. onSave gets the
// interval to send: a number, or null for the global default.
export function CheckIntervalCard({ settings, canManage, saving, onSave }) {
	const own = settings?.interval_s ?? null;
	const effective = settings?.effective_interval_s;
	// Unsaved edits. null means "show what is saved".
	const [mode, setMode] = useState(null);
	const [text, setText] = useState(null);

	// A saved change (or a refetch) shows what the server has again.
	// biome-ignore lint/correctness/useExhaustiveDependencies: reset on a new saved value only
	useEffect(() => {
		setMode(null);
		setText(null);
	}, [own]);

	const custom = (mode ?? (own === null ? "global" : "custom")) === "custom";
	const value = text ?? String(own ?? effective ?? 300);
	const check = custom ? checkInterval(value) : { value: null };
	const next = custom ? check.value : null;
	const dirty = !check.error && next !== own;
	const now = intervalText(effective);

	return (
		<Card title="Check interval">
			<p className="text-sm text-secondary-600 dark:text-secondary-300">
				How often the agent sends a security report.{" "}
				{now && (
					<>
						This host reports every <strong>{now}</strong>
						{own === null ? ", the global default." : "."}
					</>
				)}
			</p>
			{canManage && (
				<form
					className="mt-3 space-y-2"
					onSubmit={(e) => {
						e.preventDefault();
						if (dirty) onSave(next);
					}}
				>
					<label className="flex items-center gap-2 text-sm text-secondary-900 dark:text-white">
						<input
							type="radio"
							name="security-interval-mode"
							checked={!custom}
							onChange={() => setMode("global")}
						/>
						Use the global default (set in Settings &gt; Security)
					</label>
					<label className="flex flex-wrap items-center gap-2 text-sm text-secondary-900 dark:text-white">
						<input
							type="radio"
							name="security-interval-mode"
							checked={custom}
							onChange={() => setMode("custom")}
						/>
						Custom:
						<input
							type="number"
							aria-label="Seconds between reports"
							min={MIN_INTERVAL_S}
							max={MAX_INTERVAL_S}
							step={60}
							value={value}
							disabled={!custom}
							aria-invalid={!!check.error}
							onChange={(e) => setText(e.target.value)}
							className={inputClass}
						/>
						seconds
					</label>
					<p
						className={`text-xs ${check.error ? "text-red-600 dark:text-red-400" : "text-secondary-500 dark:text-secondary-400"}`}
					>
						{check.error ||
							`${MIN_INTERVAL_S} to ${MAX_INTERVAL_S} seconds. A running agent picks up the change after its next report.`}
					</p>
					<button
						type="submit"
						className="btn-primary text-sm"
						disabled={!dirty || saving}
					>
						{saving ? "Saving…" : "Save interval"}
					</button>
				</form>
			)}
		</Card>
	);
}

// ResetBaselineDialog asks before sending a host back to learning.
// onConfirm gets keepAccepted.
export function ResetBaselineDialog({ open, busy, onConfirm, onCancel }) {
	const [keepAccepted, setKeepAccepted] = useState(true);
	const titleId = useId();
	const cancelRef = useRef(null);

	useEffect(() => {
		if (open) {
			setKeepAccepted(true);
			cancelRef.current?.focus();
		}
	}, [open]);

	if (!open) return null;
	return (
		<ModalPortal>
			<div
				className="fixed inset-0 z-[125] flex items-center justify-center bg-black/50"
				role="presentation"
				onKeyDown={(e) => {
					if (e.key === "Escape") onCancel();
				}}
			>
				<div
					role="dialog"
					aria-modal="true"
					aria-labelledby={titleId}
					className="mx-4 w-full max-w-md rounded-lg bg-white shadow-xl dark:bg-secondary-800"
				>
					<div className="border-b border-secondary-200 px-6 py-4 dark:border-secondary-600">
						<h3
							id={titleId}
							className="text-lg font-medium text-secondary-900 dark:text-white"
						>
							Reset this host's baseline?
						</h3>
					</div>
					<div className="space-y-3 px-6 py-4 text-sm text-secondary-700 dark:text-white">
						<p>
							PatchMon forgets what is normal on this host and starts learning
							again. Until it has learned, the host shows as Learning and is not
							scored. Open events stay open.
						</p>
						<label className="flex items-start gap-2">
							<input
								type="checkbox"
								className="mt-0.5"
								checked={keepAccepted}
								onChange={(e) => setKeepAccepted(e.target.checked)}
							/>
							<span>
								Keep items you accepted or pinned
								<span className="block text-xs text-secondary-500 dark:text-secondary-300">
									Turn off to forget those too, so they raise events again.
								</span>
							</span>
						</label>
					</div>
					<div className="flex justify-end gap-3 border-t border-secondary-200 px-6 py-4 dark:border-secondary-600">
						<button
							type="button"
							ref={cancelRef}
							className="btn-outline"
							onClick={onCancel}
						>
							Cancel
						</button>
						<button
							type="button"
							className="btn-danger inline-flex items-center gap-1"
							disabled={busy}
							onClick={() => onConfirm(keepAccepted)}
						>
							<RotateCcw className="h-4 w-4" />
							Reset baseline
						</button>
					</div>
				</div>
			</div>
		</ModalPortal>
	);
}

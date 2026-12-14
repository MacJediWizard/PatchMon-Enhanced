import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { useToast } from "../../contexts/ToastContext";
import { formatError, securityAPI } from "../../utils/api";
import {
	checkTuning,
	DEFAULT_TUNING,
	sameTuning,
	TUNING_FIELDS,
	toTuningForm,
} from "./tuning";

export const tuningKey = ["security-tuning"];

const inputClass =
	"block w-full rounded-md border border-secondary-300 bg-white px-3 py-2 text-sm text-secondary-900 focus:border-primary-500 focus:outline-none focus:ring-1 focus:ring-primary-500 dark:border-secondary-600 dark:bg-secondary-900 dark:text-white";

// Settings > Security: how the watchdog scores hosts and learns what is
// normal. Changes apply to reports from now on, never to old ones.
export function ScoringTuningCard() {
	const toast = useToast();
	const queryClient = useQueryClient();
	// Unsaved edits. null means "show what is saved".
	const [edits, setEdits] = useState(null);
	const [saveError, setSaveError] = useState("");

	const { data, isLoading, error } = useQuery({
		queryKey: tuningKey,
		queryFn: () => securityAPI.getTuning().then((res) => res.data),
	});
	const save = useMutation({
		mutationFn: (values) => securityAPI.updateTuning(values),
		onMutate: () => setSaveError(""),
		onSuccess: (res) => {
			queryClient.setQueryData(tuningKey, res.data);
			setEdits(null);
			toast.success("Scoring settings saved. They apply to new reports.");
		},
		onError: (err) => setSaveError(formatError(err)),
	});

	const form = edits ?? toTuningForm(data);
	const { values, errors } = checkTuning(form);
	const valid = Object.keys(errors).length === 0;
	const dirty = valid && !sameTuning(values, data);
	const atDefaults = sameTuning(values, DEFAULT_TUNING);

	return (
		<div className="rounded-lg border border-secondary-200 bg-white p-4 dark:border-secondary-700 dark:bg-secondary-800">
			<h2 className="text-lg font-medium text-secondary-900 dark:text-white">
				Scoring and baselines
			</h2>
			<p className="mt-1 text-sm text-secondary-600 dark:text-secondary-300">
				How PatchMon learns what is normal on each host, how it turns what it
				finds into a risk score, and how much report history it keeps. Changes
				apply to new reports only. The defaults suit most hosts.
			</p>
			{isLoading ? (
				<p className="mt-3 text-sm text-secondary-500">Loading…</p>
			) : error ? (
				<p className="mt-3 text-sm text-red-700 dark:text-red-300">
					Could not load the scoring settings: {formatError(error)}
				</p>
			) : (
				<form
					className="mt-4"
					onSubmit={(e) => {
						e.preventDefault();
						if (dirty) save.mutate(values);
					}}
				>
					<div className="grid gap-4 sm:grid-cols-2">
						{TUNING_FIELDS.map((f) => {
							const id = `tuning-${f.key}`;
							const problem = errors[f.key];
							return (
								<div key={f.key}>
									<label
										htmlFor={id}
										className="block text-sm font-medium text-secondary-700 dark:text-white"
									>
										{f.label}
									</label>
									{f.options ? (
										<select
											id={id}
											value={form[f.key]}
											aria-invalid={!!problem}
											aria-describedby={`${id}-help`}
											onChange={(e) =>
												setEdits({ ...form, [f.key]: e.target.value })
											}
											className={`${inputClass} mt-1`}
										>
											{f.options.map((o) => (
												<option key={o.value} value={o.value}>
													{o.label}
												</option>
											))}
										</select>
									) : (
										<input
											id={id}
											type="number"
											inputMode={f.whole ? "numeric" : "decimal"}
											step={f.step}
											value={form[f.key]}
											aria-invalid={!!problem}
											aria-describedby={`${id}-help`}
											onChange={(e) =>
												setEdits({ ...form, [f.key]: e.target.value })
											}
											className={`${inputClass} mt-1`}
										/>
									)}
									<p
										id={`${id}-help`}
										className={`mt-1 text-xs ${problem ? "text-red-600 dark:text-red-400" : "text-secondary-500 dark:text-secondary-400"}`}
									>
										{problem || f.help}
									</p>
								</div>
							);
						})}
					</div>
					{saveError && (
						<p className="mt-3 text-sm text-red-700 dark:text-red-300">
							{saveError}
						</p>
					)}
					<div className="mt-4 flex flex-wrap gap-2">
						<button
							type="submit"
							className="btn-primary text-sm"
							disabled={!dirty || save.isPending}
						>
							{save.isPending ? "Saving…" : "Save"}
						</button>
						<button
							type="button"
							className="btn-outline text-sm"
							disabled={atDefaults || save.isPending}
							onClick={() => setEdits(toTuningForm(DEFAULT_TUNING))}
						>
							Reset to defaults
						</button>
						{edits !== null && (
							<button
								type="button"
								className="btn-outline text-sm"
								disabled={save.isPending}
								onClick={() => setEdits(null)}
							>
								Cancel
							</button>
						)}
					</div>
				</form>
			)}
		</div>
	);
}

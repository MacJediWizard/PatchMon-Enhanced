import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Plus, ShieldCheck, Trash2 } from "lucide-react";
import { useRef, useState } from "react";
import { aiAPI, formatError } from "../../utils/api";
import {
	ALLOW_MATCHES,
	checkAllowlist,
	MAX_ALLOWLIST_ENTRIES,
	MAX_ALLOWLIST_PATTERN_LEN,
	POLICY_LEVELS,
	samePolicy,
} from "../../utils/commandPolicy";

export const commandPolicyKey = ["aiCommandPolicy"];

const inputClass =
	"block w-full rounded-md border border-secondary-300 bg-white px-3 py-2 text-sm text-secondary-900 focus:border-primary-500 focus:outline-none focus:ring-1 focus:ring-primary-500 dark:border-secondary-600 dark:bg-secondary-900 dark:text-white";

// AI settings: what the terminal lets through of the commands the AI
// suggests. Blocked commands are never allowed, whatever is chosen here.
export function CommandPolicyCard() {
	const queryClient = useQueryClient();
	// Unsaved edits. null means "show what is saved".
	const [edits, setEdits] = useState(null);
	const [saveError, setSaveError] = useState("");
	const [saved, setSaved] = useState(false);
	// Rows need stable keys while patterns are being typed.
	const nextId = useRef(0);
	const withIds = (list) =>
		(list ?? []).map((e) => ({ ...e, id: nextId.current++ }));

	const { data, isLoading, error } = useQuery({
		queryKey: commandPolicyKey,
		queryFn: () => aiAPI.getCommandPolicy().then((res) => res.data),
	});
	const save = useMutation({
		mutationFn: (policy) => aiAPI.updateCommandPolicy(policy),
		onMutate: () => {
			setSaveError("");
			setSaved(false);
		},
		onSuccess: (res) => {
			queryClient.setQueryData(commandPolicyKey, res.data);
			setEdits(null);
			setSaved(true);
		},
		onError: (err) => setSaveError(formatError(err)),
	});

	const savedPolicy = {
		level: data?.level ?? "normal",
		allowlist: data?.allowlist ?? [],
	};
	const draft = edits ?? {
		level: savedPolicy.level,
		rows: withIds(savedPolicy.allowlist),
	};
	const { allowlist, errors, listError } = checkAllowlist(draft.rows);
	const valid = Object.keys(errors).length === 0 && !listError;
	const next = { level: draft.level, allowlist };
	const dirty = valid && !samePolicy(next, savedPolicy);

	const edit = (change) => {
		setSaved(false);
		setEdits({ ...draft, ...change });
	};
	const setRow = (id, change) =>
		edit({
			rows: draft.rows.map((r) => (r.id === id ? { ...r, ...change } : r)),
		});

	return (
		<div className="bg-white dark:bg-secondary-800 rounded-lg p-4 border border-secondary-200 dark:border-secondary-700">
			<h3 className="flex items-center gap-2 font-medium text-secondary-900 dark:text-white">
				<ShieldCheck className="h-4 w-4" />
				Command policy
			</h3>
			<p className="text-sm text-secondary-500 dark:text-white">
				Decides what the terminal does with commands the AI suggests. Blocked
				commands are never allowed, at any level or from the allow list.
			</p>
			{isLoading ? (
				<p className="mt-3 text-sm text-secondary-500">Loading…</p>
			) : error ? (
				<p className="mt-3 text-sm text-red-600 dark:text-red-400">
					Could not load the command policy: {formatError(error)}
				</p>
			) : (
				<form
					className="mt-4 space-y-4"
					onSubmit={(e) => {
						e.preventDefault();
						if (dirty) save.mutate(next);
					}}
				>
					<fieldset>
						<legend className="text-sm font-medium text-secondary-700 dark:text-white">
							Level
						</legend>
						<div className="mt-2 space-y-2">
							{POLICY_LEVELS.map((l) => (
								<label key={l.value} className="flex items-start gap-2">
									<input
										type="radio"
										name="ai-policy-level"
										value={l.value}
										checked={draft.level === l.value}
										onChange={() => edit({ level: l.value })}
										className="mt-1"
									/>
									<span>
										<span className="block text-sm font-medium text-secondary-900 dark:text-white">
											{l.label}
										</span>
										<span className="block text-xs text-secondary-500 dark:text-secondary-300">
											{l.text}
										</span>
									</span>
								</label>
							))}
						</div>
					</fieldset>

					<div>
						<p className="text-sm font-medium text-secondary-700 dark:text-white">
							Allow list
						</p>
						<p className="text-xs text-secondary-500 dark:text-secondary-300">
							Commands you trust are shown as safe instead of Caution. A command
							with ;, &&, ||, |, `, $(, &gt; or &lt; never matches. Up to{" "}
							{MAX_ALLOWLIST_ENTRIES} commands of up to{" "}
							{MAX_ALLOWLIST_PATTERN_LEN} characters.
						</p>
						{draft.rows.length === 0 ? (
							<p className="mt-2 text-sm text-secondary-500 dark:text-secondary-300">
								No commands yet.
							</p>
						) : (
							<ul className="mt-2 space-y-2">
								{draft.rows.map((r, i) => (
									<li key={r.id}>
										<div className="flex gap-2">
											<input
												type="text"
												aria-label={`Command ${i + 1}`}
												placeholder="systemctl restart nginx"
												value={r.pattern}
												aria-invalid={!!errors[i]}
												onChange={(e) =>
													setRow(r.id, { pattern: e.target.value })
												}
												className={`${inputClass} font-mono`}
											/>
											<select
												aria-label={`Match for command ${i + 1}`}
												value={r.match || "exact"}
												onChange={(e) =>
													setRow(r.id, { match: e.target.value })
												}
												className={`${inputClass} w-40 flex-shrink-0`}
											>
												{ALLOW_MATCHES.map((m) => (
													<option key={m.value} value={m.value}>
														{m.label}
													</option>
												))}
											</select>
											<button
												type="button"
												aria-label={`Remove command ${i + 1}`}
												title="Remove"
												className="btn-outline flex-shrink-0 px-2"
												onClick={() =>
													edit({
														rows: draft.rows.filter((x) => x.id !== r.id),
													})
												}
											>
												<Trash2 className="h-4 w-4" />
											</button>
										</div>
										{errors[i] && (
											<p className="mt-1 text-xs text-red-600 dark:text-red-400">
												{errors[i]}
											</p>
										)}
									</li>
								))}
							</ul>
						)}
						{listError && (
							<p className="mt-2 text-xs text-red-600 dark:text-red-400">
								{listError}
							</p>
						)}
						<button
							type="button"
							className="btn-outline mt-2 inline-flex items-center gap-1 text-sm"
							disabled={draft.rows.length >= MAX_ALLOWLIST_ENTRIES}
							onClick={() =>
								edit({
									rows: [
										...draft.rows,
										{ pattern: "", match: "exact", id: nextId.current++ },
									],
								})
							}
						>
							<Plus className="h-4 w-4" />
							Add command
						</button>
					</div>

					{saveError && (
						<p className="text-sm text-red-600 dark:text-red-400">
							{saveError}
						</p>
					)}
					<div className="flex flex-wrap items-center gap-2">
						<button
							type="submit"
							className="btn-primary text-sm"
							disabled={!dirty || save.isPending}
						>
							{save.isPending ? "Saving…" : "Save policy"}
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
						{saved && (
							<span className="text-sm text-green-700 dark:text-green-400">
								Saved
							</span>
						)}
					</div>
				</form>
			)}
		</div>
	);
}

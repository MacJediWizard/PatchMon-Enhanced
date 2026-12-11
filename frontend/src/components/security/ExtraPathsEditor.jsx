import { useEffect, useId, useState } from "react";
import { MAX_EXTRA_PATHS, parseExtraPaths, samePaths } from "./extraPaths";

// ExtraPathsEditor edits a list of extra config paths, one per line. It
// checks them as the server does before saving, and shows the server's own
// refusal when there is one. Without canEdit it only lists the paths.
export function ExtraPathsEditor({
	paths,
	canEdit,
	saving,
	serverError,
	onSave,
	label = "Extra files to watch",
}) {
	const id = useId();
	const saved = paths ?? [];
	const [text, setText] = useState(saved.join("\n"));
	const savedKey = saved.join("\n");
	// A save (or refetch) replaces what is shown with what the server kept.
	useEffect(() => {
		setText(savedKey);
	}, [savedKey]);

	const { paths: parsed, problems } = parseExtraPaths(text);
	const changed = !samePaths(parsed, saved);

	if (!canEdit) {
		return (
			<div>
				<h5 className="text-sm font-medium text-secondary-900 dark:text-white">
					{label}
				</h5>
				{saved.length === 0 ? (
					<p className="mt-1 text-sm text-secondary-500 dark:text-secondary-400">
						None.
					</p>
				) : (
					<ul className="mt-1 space-y-1 font-mono text-xs text-secondary-800 dark:text-secondary-100">
						{saved.map((p) => (
							<li key={p} className="break-all">
								{p}
							</li>
						))}
					</ul>
				)}
			</div>
		);
	}

	return (
		<form
			onSubmit={(e) => {
				e.preventDefault();
				if (problems.length === 0 && changed) onSave(parsed);
			}}
		>
			<label
				htmlFor={id}
				className="block text-sm font-medium text-secondary-900 dark:text-white"
			>
				{label}
			</label>
			<p className="mt-1 text-xs text-secondary-500 dark:text-secondary-400">
				One full path per line, under /etc, /opt, /srv, /usr/local/etc or
				/var/www. A wildcard (*, ? or [ ]) is allowed in the file name only, for
				example /etc/myapp/*.conf. Up to {MAX_EXTRA_PATHS} paths. Only regular
				files are read; they are hashed, never sent.
			</p>
			<textarea
				id={id}
				rows={Math.min(12, Math.max(4, parsed.length + 2))}
				className="mt-2 block w-full rounded-md border border-secondary-300 bg-white p-2 font-mono text-xs text-secondary-900 dark:border-secondary-600 dark:bg-secondary-800 dark:text-white"
				placeholder={"/etc/myapp/app.conf\n/opt/myapp/config/*.yml"}
				value={text}
				spellCheck={false}
				disabled={saving}
				aria-invalid={problems.length > 0}
				onChange={(e) => setText(e.target.value)}
			/>
			{problems.length > 0 && (
				<ul
					className="mt-2 space-y-1 text-xs text-red-700 dark:text-red-300"
					aria-label="Path problems"
				>
					{problems.map((p) => (
						<li key={`${p.path}:${p.message}`} className="break-all">
							{p.path ? `${p.path}: ${p.message}` : p.message}
						</li>
					))}
				</ul>
			)}
			{serverError && (
				<p
					role="alert"
					className="mt-2 break-all text-xs text-red-700 dark:text-red-300"
				>
					Not saved: {serverError}
				</p>
			)}
			<div className="mt-3 flex gap-2">
				<button
					type="submit"
					className="btn-primary text-sm"
					disabled={saving || !changed || problems.length > 0}
				>
					{saving ? "Saving…" : "Save paths"}
				</button>
				{changed && !saving && (
					<button
						type="button"
						className="btn-outline text-sm"
						onClick={() => setText(savedKey)}
					>
						Undo changes
					</button>
				)}
			</div>
		</form>
	);
}

import { processChain, TONE_CLASSES } from "./securityLabels";

// Small building blocks shared by the host Security tab and Insights.

export function Badge({ tone, children, title }) {
	return (
		<span
			title={title}
			className={`inline-flex items-center rounded border px-2 py-0.5 text-xs font-medium ${TONE_CLASSES[tone] ?? TONE_CLASSES.muted}`}
		>
			{children}
		</span>
	);
}

export function Card({ title, actions, children }) {
	return (
		<div className="card p-4 sm:p-6">
			{(title || actions) && (
				<div className="mb-4 flex flex-wrap items-center justify-between gap-2">
					{title && (
						<h4 className="text-base font-medium text-secondary-900 dark:text-white">
							{title}
						</h4>
					)}
					{actions}
				</div>
			)}
			{children}
		</div>
	);
}

// ProcessChain draws which program started which for a suspicious_process
// event: the flagged program first, then its parents. Names only; the agent
// never sends command lines. The user is the agent's hashed code.
export function ProcessChain({ evidence }) {
	const e = evidence && typeof evidence === "object" ? evidence : {};
	if (e.pattern === "shell_surge") return null;
	const chain = processChain(e);
	if (chain.length === 0) return null;
	const details = [
		e.exe ? `program ${e.exe}` : null,
		e.user ? `user ${e.user}` : null,
		Number.isInteger(e.pid) ? `pid ${e.pid}` : null,
		e.sha256 ? `sha256 ${String(e.sha256).slice(0, 12)}…` : null,
	].filter(Boolean);
	return (
		<div className="mt-1">
			<ol
				className="flex flex-wrap items-center gap-1 font-mono text-xs"
				aria-label="Started by"
			>
				{chain.map((name, i) => (
					// Names can repeat (sh started by sh), so the position is the key.
					// biome-ignore lint/suspicious/noArrayIndexKey: order is the meaning
					<li key={i} className="flex items-center gap-1">
						{i > 0 && (
							<span
								className="text-secondary-400 dark:text-secondary-500"
								aria-hidden="true"
							>
								←
							</span>
						)}
						<span
							className={`rounded px-1.5 py-0.5 ${
								i === 0
									? "bg-red-50 text-red-800 dark:bg-red-900/30 dark:text-red-200"
									: "bg-secondary-100 text-secondary-800 dark:bg-secondary-700 dark:text-secondary-100"
							}`}
						>
							{name}
						</span>
					</li>
				))}
			</ol>
			{details.length > 0 && (
				<p className="mt-1 break-all text-xs text-secondary-500 dark:text-secondary-400">
					{details.join(" · ")}
				</p>
			)}
		</div>
	);
}

// Switch is an on/off toggle.
export function Switch({ checked, onChange, disabled, label }) {
	return (
		<button
			type="button"
			role="switch"
			aria-checked={checked}
			aria-label={label}
			disabled={disabled}
			onClick={() => onChange(!checked)}
			className={`relative inline-flex h-5 w-9 flex-shrink-0 items-center rounded-full transition-colors focus:outline-none focus:ring-2 focus:ring-primary-500 focus:ring-offset-2 disabled:cursor-not-allowed disabled:opacity-50 ${
				checked ? "bg-primary-600" : "bg-secondary-300 dark:bg-secondary-600"
			}`}
		>
			<span
				className={`inline-block h-4 w-4 transform rounded-full bg-white transition-transform ${
					checked ? "translate-x-4" : "translate-x-0.5"
				}`}
			/>
		</button>
	);
}

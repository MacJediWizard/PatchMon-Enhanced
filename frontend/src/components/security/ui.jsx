import { TONE_CLASSES } from "./securityLabels";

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

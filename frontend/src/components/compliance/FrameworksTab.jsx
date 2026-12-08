import { useQuery } from "@tanstack/react-query";
import {
	AlertTriangle,
	ChevronRight,
	Info,
	RefreshCw,
	ShieldCheck,
} from "lucide-react";
import { Link } from "react-router-dom";
import { complianceAPI } from "../../utils/complianceApi";

// Wording rule for everything framework related: automated checks are evidence,
// never certification, so no label here may claim a host or control "complies".
export const CONTROL_STATUSES = [
	{
		id: "failing",
		label: "Failing",
		bar: "bg-red-500",
		badge: "bg-red-100 text-red-800 dark:bg-red-900/30 dark:text-red-300",
	},
	{
		id: "review",
		label: "Needs review",
		bar: "bg-yellow-400",
		badge:
			"bg-yellow-100 text-yellow-800 dark:bg-yellow-900/30 dark:text-yellow-300",
	},
	{
		id: "passing",
		label: "Automated checks pass",
		bar: "bg-green-500",
		badge:
			"bg-green-100 text-green-800 dark:bg-green-900/30 dark:text-green-300",
	},
	{
		id: "not_assessed",
		label: "Not assessed",
		bar: "bg-secondary-400 dark:bg-secondary-500",
		badge:
			"bg-secondary-100 text-secondary-700 dark:bg-secondary-700 dark:text-white",
	},
	{
		id: "no_automated_check",
		label: "Manual / no automated check",
		bar: "bg-secondary-200 dark:bg-secondary-600",
		badge:
			"bg-secondary-50 text-secondary-600 border border-secondary-200 dark:bg-secondary-800 dark:text-secondary-200 dark:border-secondary-600",
	},
];

export const CONTROL_STATUS_IDS = CONTROL_STATUSES.map((s) => s.id);

const UNKNOWN_STATUS = {
	id: "unknown",
	label: "Unknown",
	bar: "bg-secondary-300",
	badge:
		"bg-secondary-100 text-secondary-700 dark:bg-secondary-700 dark:text-white",
};

export const controlStatusConfig = (status) =>
	CONTROL_STATUSES.find((s) => s.id === status) || {
		...UNKNOWN_STATUS,
		label: status || UNKNOWN_STATUS.label,
	};

export const DEFAULT_DISCLAIMER =
	"Automated checks cover only part of each control. Passing checks are evidence, not certification.";

// Controls with at least one automated result (failing, review or passing).
export const assessedControls = (summary = {}) =>
	(summary.failing || 0) + (summary.review || 0) + (summary.passing || 0);

export const frameworkHeadline = (fw) => {
	const summary = fw?.summary || {};
	return `${assessedControls(summary)} of ${fw?.controls_total ?? 0} controls have automated evidence · ${summary.failing || 0} failing`;
};

export function ControlStatusBadge({ status, partial = false }) {
	const config = controlStatusConfig(status);
	return (
		<span className="inline-flex flex-wrap items-center gap-1">
			<span
				className={`inline-flex items-center px-2 py-0.5 rounded text-xs font-medium whitespace-nowrap ${config.badge}`}
			>
				{config.label}
			</span>
			{partial && status === "passing" && (
				<span
					className="inline-flex items-center px-1.5 py-0.5 rounded text-[11px] font-medium whitespace-nowrap bg-amber-50 text-amber-800 border border-amber-200 dark:bg-amber-900/20 dark:text-amber-300 dark:border-amber-800"
					title="Not every in-scope host has results for this control"
				>
					partial host coverage
				</span>
			)}
		</span>
	);
}

// Stacked bar of the five control statuses. Segment widths are proportional
// to the counts; the accessible label carries the numbers.
export function StatusBar({ summary = {}, total, className = "h-2.5" }) {
	const sum = CONTROL_STATUSES.reduce((n, s) => n + (summary[s.id] || 0), 0);
	const denom = total && total > 0 ? Math.max(total, sum) : sum;
	const label = CONTROL_STATUSES.map(
		(s) => `${s.label}: ${summary[s.id] || 0}`,
	).join(", ");
	return (
		<div
			role="img"
			aria-label={label}
			title={label}
			className={`flex w-full overflow-hidden rounded-full bg-secondary-100 dark:bg-secondary-700 ${className}`}
		>
			{denom > 0 &&
				CONTROL_STATUSES.map((s) => {
					const count = summary[s.id] || 0;
					if (!count) return null;
					return (
						<div
							key={s.id}
							data-status={s.id}
							className={`h-full ${s.bar}`}
							style={{ width: `${(count / denom) * 100}%` }}
						/>
					);
				})}
		</div>
	);
}

// Legend with counts. When onSelect is given each entry becomes a filter button.
export function StatusLegend({ summary = {}, onSelect, selected }) {
	return (
		<ul className="flex flex-wrap gap-x-4 gap-y-1 text-xs text-secondary-600 dark:text-secondary-200">
			{CONTROL_STATUSES.map((s) => {
				const content = (
					<>
						<span className={`h-2.5 w-2.5 rounded-sm ${s.bar}`} />
						<span>{s.label}</span>
						<span className="font-semibold text-secondary-900 dark:text-white">
							{summary[s.id] || 0}
						</span>
					</>
				);
				return (
					<li key={s.id}>
						{onSelect ? (
							<button
								type="button"
								onClick={() => onSelect(selected === s.id ? "" : s.id)}
								aria-pressed={selected === s.id}
								className={`inline-flex items-center gap-1.5 rounded px-1 py-0.5 hover:bg-secondary-100 dark:hover:bg-secondary-700 ${selected === s.id ? "ring-1 ring-primary-500" : ""}`}
							>
								{content}
							</button>
						) : (
							<span className="inline-flex items-center gap-1.5">
								{content}
							</span>
						)}
					</li>
				);
			})}
		</ul>
	);
}

// Shown while the server's rule-to-control index is not ready. Results still
// render, but every control is then not_assessed or no_automated_check.
export function IndexBanner({ index }) {
	if (!index?.status || index.status === "ready") return null;
	let text;
	if (index.status === "building") {
		text =
			"Building framework index… OpenSCAP results are mapped to controls once it finishes, which usually takes under a minute after the server starts.";
	} else if (index.status === "unavailable") {
		text =
			"The server has no SCAP Security Guide content, so OpenSCAP rules cannot be mapped to framework controls.";
	} else {
		text =
			"The framework index failed to build, so OpenSCAP rules cannot be mapped to framework controls. Check the server log.";
	}
	const building = index.status === "building";
	return (
		<div
			role="status"
			className={`flex items-start gap-2 rounded-lg border p-3 text-sm ${
				building
					? "border-blue-200 bg-blue-50 text-blue-800 dark:border-blue-800 dark:bg-blue-900/20 dark:text-blue-200"
					: "border-amber-200 bg-amber-50 text-amber-800 dark:border-amber-800 dark:bg-amber-900/20 dark:text-amber-200"
			}`}
		>
			{building ? (
				<RefreshCw className="h-4 w-4 mt-0.5 flex-shrink-0 animate-spin" />
			) : (
				<AlertTriangle className="h-4 w-4 mt-0.5 flex-shrink-0" />
			)}
			<span>{text}</span>
		</div>
	);
}

export function Disclaimer({ text }) {
	return (
		<p className="flex items-start gap-2 text-xs text-secondary-600 dark:text-secondary-300">
			<Info className="h-3.5 w-3.5 mt-0.5 flex-shrink-0" />
			<span>{text || DEFAULT_DISCLAIMER}</span>
		</p>
	);
}

export const isDockerFramework = (fw) => fw?.id === "cis_docker" || !fw?.basis;

export const frameworksKey = (hostId) =>
	hostId ? ["compliance-frameworks", hostId] : ["compliance-frameworks"];

function FrameworkCard({ fw }) {
	return (
		<Link
			to={`/compliance/frameworks/${encodeURIComponent(fw.id)}`}
			className="card p-4 flex flex-col gap-3 hover:border-primary-400 dark:hover:border-primary-500 hover:shadow-md transition-all"
		>
			<div className="flex items-start justify-between gap-2">
				<div className="min-w-0">
					<h3 className="text-base font-semibold text-secondary-900 dark:text-white">
						{fw.name}
					</h3>
					{fw.source && (
						<p className="text-xs text-secondary-500 dark:text-secondary-300">
							{fw.source}
						</p>
					)}
				</div>
				<ChevronRight className="h-5 w-5 flex-shrink-0 text-secondary-400" />
			</div>
			<p className="text-sm font-medium text-secondary-800 dark:text-secondary-100">
				{frameworkHeadline(fw)}
			</p>
			<StatusBar summary={fw.summary} total={fw.controls_total} />
			<StatusLegend summary={fw.summary} />
			<div className="mt-auto flex flex-wrap gap-x-4 gap-y-1 pt-1 text-xs text-secondary-500 dark:text-secondary-300">
				<span>
					Automated coverage{" "}
					<span className="font-semibold text-secondary-800 dark:text-white">
						{Number(fw.automated_coverage_pct || 0).toFixed(1)}%
					</span>
				</span>
				<span>
					Hosts assessed{" "}
					<span className="font-semibold text-secondary-800 dark:text-white">
						{fw.hosts_assessed ?? 0} of {fw.hosts_in_scope ?? 0}
					</span>
				</span>
				{fw.unmapped_rules > 0 && (
					<span title="Rules in your results that the server's SCAP Security Guide content does not know, usually because a host runs a different SSG version">
						{fw.unmapped_rules} unmapped rule
						{fw.unmapped_rules === 1 ? "" : "s"}
					</span>
				)}
			</div>
			{isDockerFramework(fw) && (
				<p className="text-xs text-secondary-500 dark:text-secondary-300">
					Coverage is limited to the checks Docker Bench ran.
				</p>
			)}
		</Link>
	);
}

const FrameworksTab = () => {
	const { data, isLoading, isError, error, refetch, isFetching } = useQuery({
		queryKey: frameworksKey(),
		queryFn: () => complianceAPI.getFrameworks(),
		staleTime: 60 * 1000,
		// Poll while the server is still building its index.
		refetchInterval: (query) =>
			query.state.data?.index?.status === "building" ? 10000 : false,
	});

	if (isLoading) {
		return (
			<div className="flex items-center justify-center py-16">
				<RefreshCw className="h-8 w-8 animate-spin text-secondary-400" />
			</div>
		);
	}

	if (isError) {
		return (
			<div className="card p-6 text-center">
				<AlertTriangle className="h-8 w-8 mx-auto text-red-500 mb-2" />
				<p className="text-sm text-secondary-700 dark:text-white">
					Failed to load frameworks
					{error?.response?.data?.error ? `: ${error.response.data.error}` : ""}
				</p>
				<button
					type="button"
					onClick={() => refetch()}
					className="btn-outline mt-3 text-sm"
				>
					Retry
				</button>
			</div>
		);
	}

	const frameworks = data?.frameworks || [];

	return (
		<div className="space-y-4">
			<div className="flex flex-wrap items-start justify-between gap-3">
				<div className="flex items-start gap-3">
					<ShieldCheck className="h-6 w-6 text-primary-500 mt-0.5" />
					<div>
						<h2 className="text-lg font-semibold text-secondary-900 dark:text-white">
							Frameworks
						</h2>
						<p className="text-sm text-secondary-600 dark:text-secondary-300">
							Latest scan results mapped to framework controls.
							{data?.index?.ssg_version
								? ` SCAP Security Guide ${data.index.ssg_version}.`
								: ""}
						</p>
					</div>
				</div>
				<button
					type="button"
					onClick={() => refetch()}
					className="p-2 rounded-lg border border-secondary-200 dark:border-secondary-600 text-secondary-600 dark:text-white hover:bg-secondary-50 dark:hover:bg-secondary-700"
					title="Refresh"
					aria-label="Refresh frameworks"
				>
					<RefreshCw
						className={`h-4 w-4 ${isFetching ? "animate-spin" : ""}`}
					/>
				</button>
			</div>

			<IndexBanner index={data?.index} />
			<Disclaimer text={data?.disclaimer} />

			{frameworks.length === 0 ? (
				<div className="card p-8 text-center text-sm text-secondary-500 dark:text-white">
					No frameworks are available.
				</div>
			) : (
				<div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-4">
					{frameworks.map((fw) => (
						<FrameworkCard key={fw.id} fw={fw} />
					))}
				</div>
			)}
		</div>
	);
};

export default FrameworksTab;

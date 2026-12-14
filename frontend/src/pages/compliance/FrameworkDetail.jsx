import { keepPreviousData, useQuery } from "@tanstack/react-query";
import {
	AlertTriangle,
	ArrowLeft,
	ChevronDown,
	ChevronRight,
	RefreshCw,
	ShieldCheck,
	X,
} from "lucide-react";
import { useMemo, useState } from "react";
import { Link, useParams, useSearchParams } from "react-router-dom";
import {
	CONTROL_STATUS_IDS,
	CONTROL_STATUSES,
	ControlStatusBadge,
	Disclaimer,
	frameworkHeadline,
	IndexBanner,
	isDockerFramework,
	StatusBar,
	StatusLegend,
} from "../../components/compliance/FrameworksTab";
import { WatchdogBadge } from "../../components/compliance/WatchdogEvidence";
import { complianceAPI } from "../../utils/complianceApi";

const OTHER_FAMILY = "__other__";

export const controlPath = (frameworkId, controlId, hostId) =>
	`/compliance/frameworks/${encodeURIComponent(frameworkId)}/controls/${encodeURIComponent(controlId)}${
		hostId ? `?host_id=${encodeURIComponent(hostId)}` : ""
	}`;

// Groups controls under the families the server listed, in its order. Controls
// whose family is missing from that list land in a trailing "Other" group.
export function groupControls(families = [], controls = []) {
	const groups = families.map((f) => ({ ...f, controls: [] }));
	const byId = new Map(groups.map((g) => [g.id, g]));
	let other = null;
	for (const c of controls) {
		const g = byId.get(c.family);
		if (g) {
			g.controls.push(c);
		} else {
			if (!other) {
				other = {
					id: OTHER_FAMILY,
					name: c.family || "Other",
					controls: [],
				};
			}
			other.controls.push(c);
		}
	}
	const out = groups.filter((g) => g.controls.length > 0);
	if (other) out.push(other);
	return out;
}

function ControlTable({ controls, frameworkId, hostId }) {
	return (
		<div className="overflow-x-auto">
			<table className="min-w-full divide-y divide-secondary-200 dark:divide-secondary-600">
				<thead className="bg-secondary-50 dark:bg-secondary-700">
					<tr>
						<th className="px-4 py-2 text-left text-xs font-medium text-secondary-500 dark:text-white uppercase tracking-wider whitespace-nowrap">
							Control
						</th>
						<th className="px-4 py-2 text-left text-xs font-medium text-secondary-500 dark:text-white uppercase tracking-wider">
							Title
						</th>
						<th className="px-4 py-2 text-left text-xs font-medium text-secondary-500 dark:text-white uppercase tracking-wider whitespace-nowrap">
							Status
						</th>
						<th
							className="px-4 py-2 text-left text-xs font-medium text-secondary-500 dark:text-white uppercase tracking-wider whitespace-nowrap"
							title="Hosts failing / passing, and hosts with results of hosts in scope"
						>
							Hosts
						</th>
						<th
							className="px-4 py-2 text-left text-xs font-medium text-secondary-500 dark:text-white uppercase tracking-wider whitespace-nowrap"
							title="Mapped rules with results, of rules mapped to this control"
						>
							Rules
						</th>
					</tr>
				</thead>
				<tbody className="bg-white dark:bg-secondary-800 divide-y divide-secondary-200 dark:divide-secondary-600 text-sm">
					{controls.map((c) => (
						<tr
							key={c.id}
							className="hover:bg-secondary-50 dark:hover:bg-secondary-700/50 transition-colors"
						>
							<td className="px-4 py-2 whitespace-nowrap">
								<Link
									to={controlPath(frameworkId, c.id, hostId)}
									className="font-mono text-xs font-medium text-primary-600 dark:text-primary-400 hover:underline"
								>
									{c.id}
								</Link>
							</td>
							<td className="px-4 py-2 text-secondary-800 dark:text-white max-w-xl">
								<Link
									to={controlPath(frameworkId, c.id, hostId)}
									className="line-clamp-2 hover:text-primary-600 dark:hover:text-primary-400"
								>
									{c.title || c.id}
								</Link>
							</td>
							<td className="px-4 py-2">
								<div className="flex flex-col items-start gap-1">
									<ControlStatusBadge
										status={c.status}
										partial={c.host_coverage === "partial"}
									/>
									<WatchdogBadge watchdog={c.watchdog} />
								</div>
							</td>
							<td className="px-4 py-2 whitespace-nowrap text-xs text-secondary-600 dark:text-secondary-200">
								<span className="text-red-600 dark:text-red-400 font-medium">
									{c.hosts_failing ?? 0} failing
								</span>
								{" · "}
								<span className="text-green-600 dark:text-green-400 font-medium">
									{c.hosts_passing ?? 0} passing
								</span>
								<span className="block">
									{c.hosts_assessed ?? 0} of {c.hosts_in_scope ?? 0} assessed
								</span>
							</td>
							<td className="px-4 py-2 whitespace-nowrap text-xs text-secondary-600 dark:text-secondary-200">
								{c.rules_mapped > 0
									? `${c.rules_with_results ?? 0} of ${c.rules_mapped}`
									: "None mapped"}
							</td>
						</tr>
					))}
				</tbody>
			</table>
		</div>
	);
}

export default function FrameworkDetail() {
	const { frameworkId } = useParams();
	const [searchParams, setSearchParams] = useSearchParams();

	const rawStatus = searchParams.get("status") || "";
	const status = CONTROL_STATUS_IDS.includes(rawStatus) ? rawStatus : "";
	const family = searchParams.get("family") || "";
	const hostId = searchParams.get("host_id") || "";

	const params = useMemo(() => {
		const p = {};
		if (hostId) p.host_id = hostId;
		if (status) p.status = status;
		if (family) p.family = family;
		return p;
	}, [hostId, status, family]);

	const { data, isLoading, isError, error, refetch, isFetching } = useQuery({
		queryKey: ["compliance-framework", frameworkId, params],
		queryFn: () => complianceAPI.getFramework(frameworkId, params),
		enabled: !!frameworkId,
		placeholderData: keepPreviousData,
		staleTime: 60 * 1000,
		refetchInterval: (query) =>
			query.state.data?.index?.status === "building" ? 10000 : false,
	});

	// Per-family open state; families without an entry follow the default.
	const [openFamilies, setOpenFamilies] = useState({});

	const setFilter = (key, value) => {
		const next = new URLSearchParams(searchParams);
		if (value) next.set(key, value);
		else next.delete(key);
		setSearchParams(next, { replace: true });
	};

	const clearFilters = () => {
		const next = new URLSearchParams(searchParams);
		next.delete("status");
		next.delete("family");
		setSearchParams(next, { replace: true });
	};

	const groups = useMemo(
		() => groupControls(data?.families, data?.controls),
		[data?.families, data?.controls],
	);

	const backLink = (
		<Link
			to="/compliance?tab=frameworks"
			className="inline-flex items-center gap-2 text-sm text-secondary-600 dark:text-white hover:text-primary-600 dark:hover:text-primary-400"
		>
			<ArrowLeft className="h-4 w-4" />
			Back to Frameworks
		</Link>
	);

	if (isLoading) {
		return (
			<div className="flex items-center justify-center min-h-[calc(100vh-var(--app-main-inset))]">
				<RefreshCw className="h-8 w-8 animate-spin text-secondary-400" />
			</div>
		);
	}

	if (isError || !data?.framework) {
		const notFound = error?.response?.status === 404;
		return (
			<div className="space-y-4">
				{backLink}
				<div className="bg-red-50 dark:bg-red-900/20 border border-red-200 dark:border-red-800 rounded-lg p-4 flex items-start gap-3">
					<AlertTriangle className="h-5 w-5 text-red-400 flex-shrink-0" />
					<div className="text-sm text-red-800 dark:text-red-200">
						{notFound
							? "Framework not found"
							: `Failed to load framework${
									error?.response?.data?.error
										? `: ${error.response.data.error}`
										: ""
								}`}
					</div>
				</div>
			</div>
		);
	}

	const fw = data.framework;
	const families = data.families || [];
	const filtersActive = !!(status || family);
	const defaultOpen = filtersActive || groups.length <= 1;
	const isOpen = (id) => openFamilies[id] ?? defaultOpen;
	const setAll = (open) =>
		setOpenFamilies(Object.fromEntries(groups.map((g) => [g.id, open])));

	return (
		<div className="space-y-6">
			{backLink}

			<div className="flex flex-wrap items-start justify-between gap-4">
				<div className="flex items-start gap-3">
					<ShieldCheck className="h-7 w-7 text-primary-500 mt-0.5" />
					<div>
						<h1 className="text-xl font-semibold text-secondary-900 dark:text-white">
							{fw.name}
						</h1>
						{fw.source && (
							<p className="text-sm text-secondary-500 dark:text-secondary-300">
								{fw.source}
							</p>
						)}
					</div>
				</div>
				<button
					type="button"
					onClick={() => refetch()}
					className="p-2 rounded-lg border border-secondary-200 dark:border-secondary-600 text-secondary-600 dark:text-white hover:bg-secondary-50 dark:hover:bg-secondary-700"
					title="Refresh"
					aria-label="Refresh framework"
				>
					<RefreshCw
						className={`h-4 w-4 ${isFetching ? "animate-spin" : ""}`}
					/>
				</button>
			</div>

			{hostId && (
				<div className="flex flex-wrap items-center gap-2 text-sm text-secondary-700 dark:text-secondary-200">
					<span className="inline-flex items-center gap-1 rounded bg-primary-50 dark:bg-primary-900/30 px-2 py-0.5 text-primary-700 dark:text-primary-300">
						Showing one host
					</span>
					<Link
						to={`/compliance/hosts/${encodeURIComponent(hostId)}`}
						className="text-primary-600 dark:text-primary-400 hover:underline"
					>
						Host compliance
					</Link>
					<button
						type="button"
						onClick={() => setFilter("host_id", "")}
						className="text-primary-600 dark:text-primary-400 hover:underline"
					>
						Show all hosts
					</button>
				</div>
			)}

			<IndexBanner index={data.index} />

			<div className="card p-4 space-y-3">
				<p className="text-sm font-medium text-secondary-800 dark:text-secondary-100">
					{frameworkHeadline(fw)}
				</p>
				<StatusBar
					summary={fw.summary}
					total={fw.controls_total}
					className="h-3"
				/>
				<StatusLegend
					summary={fw.summary}
					selected={status}
					onSelect={(s) => setFilter("status", s)}
				/>
				<div className="flex flex-wrap gap-x-4 gap-y-1 text-xs text-secondary-500 dark:text-secondary-300">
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
						<span>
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
				<Disclaimer text={data.disclaimer} />
			</div>

			<div className="flex flex-wrap items-end gap-3">
				<label className="flex flex-col gap-1 text-xs font-medium text-secondary-600 dark:text-secondary-200">
					Status
					<select
						aria-label="Status filter"
						value={status}
						onChange={(e) => setFilter("status", e.target.value)}
						className="rounded-md border border-secondary-300 dark:border-secondary-600 bg-white dark:bg-secondary-800 px-2 py-1.5 text-sm text-secondary-900 dark:text-white"
					>
						<option value="">All statuses</option>
						{CONTROL_STATUSES.map((s) => (
							<option key={s.id} value={s.id}>
								{s.label}
							</option>
						))}
					</select>
				</label>
				{families.length > 0 && (
					<label className="flex flex-col gap-1 text-xs font-medium text-secondary-600 dark:text-secondary-200">
						Family
						<select
							aria-label="Family filter"
							value={family}
							onChange={(e) => setFilter("family", e.target.value)}
							className="rounded-md border border-secondary-300 dark:border-secondary-600 bg-white dark:bg-secondary-800 px-2 py-1.5 text-sm text-secondary-900 dark:text-white"
						>
							<option value="">All families</option>
							{families.map((f) => (
								<option key={f.id} value={f.id}>
									{f.id}
									{f.name && f.name !== f.id ? ` · ${f.name}` : ""}
								</option>
							))}
						</select>
					</label>
				)}
				{filtersActive && (
					<button
						type="button"
						onClick={clearFilters}
						className="inline-flex items-center gap-1 px-2 py-1.5 text-sm text-primary-600 dark:text-primary-400 hover:underline"
					>
						<X className="h-4 w-4" />
						Clear filters
					</button>
				)}
				{groups.length > 1 && (
					<div className="ml-auto flex gap-2 text-sm">
						<button
							type="button"
							onClick={() => setAll(true)}
							className="text-primary-600 dark:text-primary-400 hover:underline"
						>
							Expand all
						</button>
						<button
							type="button"
							onClick={() => setAll(false)}
							className="text-primary-600 dark:text-primary-400 hover:underline"
						>
							Collapse all
						</button>
					</div>
				)}
			</div>

			{groups.length === 0 ? (
				<div className="card p-8 text-center text-sm text-secondary-500 dark:text-white">
					{filtersActive
						? "No controls match these filters."
						: "This framework has no controls to show yet."}
				</div>
			) : (
				<div className="space-y-3">
					{groups.map((g) => {
						const open = isOpen(g.id);
						const panelId = `family-${g.id}`;
						return (
							<section key={g.id} className="card overflow-hidden">
								<button
									type="button"
									onClick={() =>
										setOpenFamilies((prev) => ({ ...prev, [g.id]: !open }))
									}
									aria-expanded={open}
									aria-controls={panelId}
									className="w-full flex flex-wrap items-center gap-3 px-4 py-3 text-left hover:bg-secondary-50 dark:hover:bg-secondary-700/50"
								>
									{open ? (
										<ChevronDown className="h-4 w-4 text-secondary-500" />
									) : (
										<ChevronRight className="h-4 w-4 text-secondary-500" />
									)}
									<span className="font-medium text-secondary-900 dark:text-white">
										{g.id !== OTHER_FAMILY && g.name && g.name !== g.id
											? `${g.id} · ${g.name}`
											: g.name || g.id}
									</span>
									<span className="text-xs text-secondary-500 dark:text-secondary-300">
										{g.controls.length} control
										{g.controls.length === 1 ? "" : "s"}
									</span>
									{g.summary && (
										<span className="ml-auto w-32 sm:w-48">
											<StatusBar summary={g.summary} className="h-2" />
										</span>
									)}
								</button>
								{open && (
									<div
										id={panelId}
										className="border-t border-secondary-200 dark:border-secondary-600"
									>
										<ControlTable
											controls={g.controls}
											frameworkId={frameworkId}
											hostId={hostId}
										/>
									</div>
								)}
							</section>
						);
					})}
				</div>
			)}
		</div>
	);
}

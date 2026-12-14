import { useQuery } from "@tanstack/react-query";
import { formatDistanceToNow } from "date-fns";
import {
	AlertTriangle,
	ArrowLeft,
	ClipboardList,
	RefreshCw,
	Server,
	ShieldCheck,
} from "lucide-react";
import { Link, useParams, useSearchParams } from "react-router-dom";
import {
	ControlStatusBadge,
	Disclaimer,
} from "../../components/compliance/FrameworksTab";
import WatchdogEvidence from "../../components/compliance/WatchdogEvidence";
import { complianceAPI } from "../../utils/complianceApi";

const SEVERITY_COLORS = {
	critical: "bg-red-100 text-red-800 dark:bg-red-900/30 dark:text-red-300",
	high: "bg-orange-100 text-orange-800 dark:bg-orange-900/30 dark:text-orange-300",
	medium:
		"bg-yellow-100 text-yellow-800 dark:bg-yellow-900/30 dark:text-yellow-300",
	low: "bg-blue-100 text-blue-800 dark:bg-blue-900/30 dark:text-blue-300",
	unknown:
		"bg-secondary-100 text-secondary-600 dark:bg-secondary-700 dark:text-white",
};

const TH =
	"px-4 py-2 text-left text-xs font-medium text-secondary-500 dark:text-white uppercase tracking-wider whitespace-nowrap";

const formatScanAge = (ts) => {
	if (!ts) return "Never";
	const d = new Date(ts);
	if (Number.isNaN(d.getTime())) return "Unknown";
	return formatDistanceToNow(d, { addSuffix: true });
};

function SummaryCard({ icon: Icon, iconClass, label, value, sub }) {
	return (
		<div className="card p-4">
			<div className="flex items-center">
				<Icon className={`h-5 w-5 mr-2 ${iconClass}`} />
				<div>
					<p className="text-sm text-secondary-500 dark:text-white">{label}</p>
					<p className="text-xl font-semibold text-secondary-900 dark:text-white">
						{value}
					</p>
					{sub && (
						<p className="text-xs text-secondary-500 dark:text-secondary-300">
							{sub}
						</p>
					)}
				</div>
			</div>
		</div>
	);
}

function RulesTable({ rules }) {
	return (
		<div className="overflow-x-auto">
			<table className="min-w-full divide-y divide-secondary-200 dark:divide-secondary-600">
				<thead className="bg-secondary-50 dark:bg-secondary-700">
					<tr>
						<th className={TH}>Rule</th>
						<th className={TH}>Severity</th>
						<th className={TH}>Status</th>
						<th className={TH}>Matched refs</th>
						<th className={TH}>Hosts</th>
					</tr>
				</thead>
				<tbody className="bg-white dark:bg-secondary-800 divide-y divide-secondary-200 dark:divide-secondary-600 text-sm">
					{rules.map((r) => {
						const severity = (r.severity || "unknown").toLowerCase();
						return (
							<tr
								key={r.rule_ref}
								className="hover:bg-secondary-50 dark:hover:bg-secondary-700/50 transition-colors"
							>
								<td className="px-4 py-2 max-w-xl">
									{r.rule_id ? (
										<Link
											to={`/compliance/rules/${encodeURIComponent(r.rule_id)}`}
											className="font-medium text-secondary-900 dark:text-white hover:text-primary-600 dark:hover:text-primary-400 hover:underline"
										>
											{r.title || r.rule_ref}
										</Link>
									) : (
										<span className="font-medium text-secondary-900 dark:text-white">
											{r.title || r.rule_ref}
										</span>
									)}
									<p className="text-xs font-mono text-secondary-500 dark:text-secondary-300 break-all">
										{r.rule_ref}
									</p>
								</td>
								<td className="px-4 py-2 whitespace-nowrap">
									<span
										className={`inline-flex items-center px-2 py-0.5 rounded text-xs font-medium ${
											SEVERITY_COLORS[severity] || SEVERITY_COLORS.unknown
										}`}
									>
										{severity.charAt(0).toUpperCase() + severity.slice(1)}
									</span>
								</td>
								<td className="px-4 py-2">
									<ControlStatusBadge status={r.status} />
								</td>
								<td className="px-4 py-2 text-xs font-mono text-secondary-600 dark:text-secondary-200">
									{(r.matched_refs || []).join(", ") || "-"}
								</td>
								<td className="px-4 py-2 whitespace-nowrap text-xs text-secondary-600 dark:text-secondary-200">
									<span className="text-red-600 dark:text-red-400 font-medium">
										{r.hosts_failing ?? 0} failing
									</span>
									{" · "}
									<span className="text-yellow-600 dark:text-yellow-400 font-medium">
										{r.hosts_review ?? 0} review
									</span>
									{" · "}
									<span className="text-green-600 dark:text-green-400 font-medium">
										{r.hosts_passing ?? 0} passing
									</span>
								</td>
							</tr>
						);
					})}
				</tbody>
			</table>
		</div>
	);
}

function HostsTable({ hosts }) {
	return (
		<div className="overflow-x-auto">
			<table className="min-w-full divide-y divide-secondary-200 dark:divide-secondary-600">
				<thead className="bg-secondary-50 dark:bg-secondary-700">
					<tr>
						<th className={TH}>Host</th>
						<th className={TH}>Status</th>
						<th className={TH}>Rules failing</th>
						<th className={TH}>Rules passing</th>
						<th className={TH}>Last scan</th>
					</tr>
				</thead>
				<tbody className="bg-white dark:bg-secondary-800 divide-y divide-secondary-200 dark:divide-secondary-600 text-sm">
					{hosts.map((h) => (
						<tr
							key={h.host_id}
							className="hover:bg-secondary-50 dark:hover:bg-secondary-700/50 transition-colors"
						>
							<td className="px-4 py-2 whitespace-nowrap">
								<Link
									to={`/compliance/hosts/${encodeURIComponent(h.host_id)}`}
									className="font-medium text-secondary-900 dark:text-white hover:text-primary-600 dark:hover:text-primary-400 hover:underline"
								>
									{h.friendly_name || h.hostname || "Host"}
								</Link>
								{h.hostname &&
									h.friendly_name &&
									h.hostname !== h.friendly_name && (
										<p className="text-xs text-secondary-500 dark:text-secondary-300">
											{h.hostname}
										</p>
									)}
							</td>
							<td className="px-4 py-2">
								<ControlStatusBadge status={h.status} />
							</td>
							<td className="px-4 py-2 text-secondary-700 dark:text-secondary-200">
								{h.rules_failing ?? 0}
							</td>
							<td className="px-4 py-2 text-secondary-700 dark:text-secondary-200">
								{h.rules_passing ?? 0}
							</td>
							<td className="px-4 py-2 whitespace-nowrap text-xs text-secondary-600 dark:text-secondary-300">
								{formatScanAge(h.last_scan_at)}
							</td>
						</tr>
					))}
				</tbody>
			</table>
		</div>
	);
}

export default function ControlDetail() {
	const { frameworkId, controlId } = useParams();
	const [searchParams] = useSearchParams();
	const hostId = searchParams.get("host_id") || "";
	const params = hostId ? { host_id: hostId } : {};

	const { data, isLoading, isError, error, refetch, isFetching } = useQuery({
		queryKey: ["compliance-framework-control", frameworkId, controlId, params],
		queryFn: () =>
			complianceAPI.getFrameworkControl(frameworkId, controlId, params),
		enabled: !!frameworkId && !!controlId,
		staleTime: 60 * 1000,
	});

	const frameworkLink = `/compliance/frameworks/${encodeURIComponent(frameworkId || "")}${
		hostId ? `?host_id=${encodeURIComponent(hostId)}` : ""
	}`;
	const backLink = (
		<Link
			to={frameworkLink}
			className="inline-flex items-center gap-2 text-sm text-secondary-600 dark:text-white hover:text-primary-600 dark:hover:text-primary-400"
		>
			<ArrowLeft className="h-4 w-4" />
			Back to framework
		</Link>
	);

	if (isLoading) {
		return (
			<div className="flex items-center justify-center min-h-[calc(100vh-var(--app-main-inset))]">
				<RefreshCw className="h-8 w-8 animate-spin text-secondary-400" />
			</div>
		);
	}

	if (isError || !data?.control) {
		const notFound = error?.response?.status === 404;
		return (
			<div className="space-y-4">
				{backLink}
				<div className="bg-red-50 dark:bg-red-900/20 border border-red-200 dark:border-red-800 rounded-lg p-4 flex items-start gap-3">
					<AlertTriangle className="h-5 w-5 text-red-400 flex-shrink-0" />
					<div className="text-sm text-red-800 dark:text-red-200">
						{notFound
							? "Control not found"
							: `Failed to load control${
									error?.response?.data?.error
										? `: ${error.response.data.error}`
										: ""
								}`}
					</div>
				</div>
			</div>
		);
	}

	const { control } = data;
	const rules = data.rules || [];
	const hosts = data.hosts || [];
	const refIds = (control.ref_ids || []).filter((r) => r !== control.id);

	return (
		<div className="space-y-6">
			{backLink}

			<div className="flex flex-wrap items-start justify-between gap-4">
				<div>
					<div className="flex flex-wrap items-center gap-2">
						<span className="font-mono text-sm font-semibold text-primary-700 dark:text-primary-300">
							{control.id}
						</span>
						<ControlStatusBadge
							status={control.status}
							partial={control.host_coverage === "partial"}
						/>
					</div>
					<h1 className="mt-1 text-xl font-semibold text-secondary-900 dark:text-white">
						{control.title || control.id}
					</h1>
					<div className="mt-1 flex flex-wrap gap-x-3 text-xs text-secondary-500 dark:text-secondary-300">
						{control.family && <span>Family {control.family}</span>}
						{refIds.length > 0 && <span>Maps to {refIds.join(", ")}</span>}
						{hostId && <span>Showing one host</span>}
					</div>
				</div>
				<button
					type="button"
					onClick={() => refetch()}
					className="p-2 rounded-lg border border-secondary-200 dark:border-secondary-600 text-secondary-600 dark:text-white hover:bg-secondary-50 dark:hover:bg-secondary-700"
					title="Refresh"
					aria-label="Refresh control"
				>
					<RefreshCw
						className={`h-4 w-4 ${isFetching ? "animate-spin" : ""}`}
					/>
				</button>
			</div>

			<div className="grid grid-cols-2 sm:grid-cols-4 gap-3 sm:gap-4">
				<SummaryCard
					icon={Server}
					iconClass="text-red-600"
					label="Hosts failing"
					value={control.hosts_failing ?? 0}
				/>
				<SummaryCard
					icon={Server}
					iconClass="text-yellow-500"
					label="Hosts needing review"
					value={control.hosts_review ?? 0}
				/>
				<SummaryCard
					icon={ShieldCheck}
					iconClass="text-green-600"
					label="Hosts passing checks"
					value={control.hosts_passing ?? 0}
					sub={`${control.hosts_assessed ?? 0} of ${control.hosts_in_scope ?? 0} hosts assessed`}
				/>
				<SummaryCard
					icon={ClipboardList}
					iconClass="text-primary-600"
					label="Rules with results"
					value={`${control.rules_with_results ?? 0} / ${control.rules_mapped ?? 0}`}
					sub="of rules mapped"
				/>
			</div>

			<Disclaimer text={data.disclaimer} />

			<div className="card">
				<h2 className="px-4 py-3 text-base font-semibold text-secondary-900 dark:text-white border-b border-secondary-200 dark:border-secondary-600">
					Mapped rules ({rules.length})
				</h2>
				{rules.length === 0 ? (
					<div className="py-8 px-4 text-center text-secondary-500 dark:text-white text-sm">
						{control.status === "no_automated_check"
							? "No automated check maps to this control. Evidence for it has to be gathered by hand, for example from policy, physical or personnel records."
							: "No scanned rule maps to this control yet."}
					</div>
				) : (
					<RulesTable rules={rules} />
				)}
			</div>

			<div className="card">
				<h2 className="px-4 py-3 text-base font-semibold text-secondary-900 dark:text-white border-b border-secondary-200 dark:border-secondary-600">
					Hosts ({hosts.length})
				</h2>
				{hosts.length === 0 ? (
					<div className="py-8 px-4 text-center text-secondary-500 dark:text-white text-sm">
						No hosts are in scope for this framework.
					</div>
				) : (
					<HostsTable hosts={hosts} />
				)}
			</div>

			<WatchdogEvidence watchdog={data.watchdog} />
		</div>
	);
}

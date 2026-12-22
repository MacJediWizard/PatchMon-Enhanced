import { keepPreviousData, useQuery } from "@tanstack/react-query";
import {
	ChevronDown,
	LayoutDashboard,
	MessageSquareText,
	RefreshCw,
	Search,
	Server,
	Settings,
	X,
} from "lucide-react";
import { useMemo, useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import { SecurityAiCard } from "../components/security/AiInsights";
import BulkHostSettings from "../components/security/BulkHostSettings";
import CheckNowButton, {
	CHECK_NOW_OUTCOMES,
} from "../components/security/CheckNowButton";
import { GlobalSecuritySettings } from "../components/security/GlobalSecuritySettings";
import { HostHealthCard } from "../components/security/HostHealthCard";
import { FleetPatchPriorityCard } from "../components/security/PatchPriorityCard";
import SecurityAsk from "../components/security/SecurityAsk";
import {
	HostsByStatusChart,
	OpenEventsBySeverityChart,
	OpenEventsByTypeChart,
	RiskByHostChart,
} from "../components/security/SecurityCharts";
import SecurityHostTable from "../components/security/SecurityHostTable";
import {
	AttackerList,
	EventList,
	IncidentList,
	securitySummaryKey,
	TrendCard,
} from "../components/security/SecurityInsights";
import SummaryTiles from "../components/security/SummaryTiles";
import {
	ATTENTION_FILTER,
	filterHosts,
	postureFilterOptions,
	SORT_COLUMNS,
	sortHosts,
} from "../components/security/securityHostFilters";
import { TONE_CLASSES } from "../components/security/securityLabels";
import { Badge, Card } from "../components/security/ui";
import { useAuth } from "../contexts/AuthContext";
import { formatError, securityAPI } from "../utils/api";

// The same range Insights opens with, so both share one cached summary.
const SUMMARY_DAYS = 30;

export const SECURITY_TABS = [
	{ id: "overview", label: "Overview", icon: LayoutDashboard },
	{ id: "hosts", label: "Hosts", icon: Server },
	{ id: "investigate", label: "Investigate", icon: MessageSquareText },
	{ id: "settings", label: "Settings", icon: Settings },
];
const DEFAULT_TAB = "overview";

const OUTCOME_ORDER = [
	"queued",
	"already_queued",
	"offline",
	"unsupported",
	"failed",
];

const hostLink = (hostId) => `/hosts/${hostId}?tab=security`;

// CheckNowResults lists what happened to each host after a check now.
function CheckNowResults({ result, names, onClose }) {
	const groups = OUTCOME_ORDER.map((status) => ({
		status,
		hosts: (result.results ?? []).filter((r) => r.status === status),
	})).filter((g) => g.hosts.length > 0);
	// A status this version does not know yet is listed as it is.
	for (const r of result.results ?? []) {
		if (!OUTCOME_ORDER.includes(r.status)) {
			const g = groups.find((x) => x.status === r.status);
			if (g) g.hosts.push(r);
			else groups.push({ status: r.status, hosts: [r] });
		}
	}
	const skipped = result.skipped ?? [];

	return (
		<Card
			title="Check now results"
			actions={
				<button
					type="button"
					onClick={onClose}
					className="inline-flex items-center gap-1 text-sm text-secondary-500 hover:text-secondary-700 dark:text-secondary-300 dark:hover:text-white"
				>
					<X className="h-4 w-4" />
					Hide
				</button>
			}
		>
			<ul className="space-y-3" aria-label="Check now results">
				{groups.map((g) => {
					const o = CHECK_NOW_OUTCOMES[g.status] ?? {
						label: g.status,
						tone: "muted",
					};
					return (
						<li key={g.status}>
							<Badge tone={o.tone}>
								{o.label} ({g.hosts.length})
							</Badge>
							<p className="mt-1 text-sm text-secondary-700 dark:text-secondary-200">
								{g.hosts.map((r, i) => (
									<span key={r.host_id}>
										{i > 0 && ", "}
										<Link
											to={hostLink(r.host_id)}
											className="text-primary-600 hover:underline dark:text-primary-400"
										>
											{r.host_name || names.get(r.host_id) || r.host_id}
										</Link>
									</span>
								))}
							</p>
						</li>
					);
				})}
				{skipped.length > 0 && (
					<li>
						<Badge tone="muted">
							Skipped, watchdog off or host gone ({skipped.length})
						</Badge>
						<p className="mt-1 text-sm text-secondary-700 dark:text-secondary-200">
							{skipped.map((id) => names.get(id) || id).join(", ")}
						</p>
					</li>
				)}
			</ul>
		</Card>
	);
}

// NotWatching says no host has the watchdog on yet, and where to turn it on.
function NotWatching({ onSettings }) {
	return (
		<div className={`rounded-md border p-4 ${TONE_CLASSES.info}`}>
			<p className="text-sm font-medium">
				The security watchdog is not on for any host yet
			</p>
			<p className="mt-1 text-sm">
				Turn it on for one host on its Security tab, or for many hosts at once
				on the{" "}
				<button
					type="button"
					onClick={onSettings}
					className="font-medium underline hover:no-underline"
				>
					Settings tab
				</button>
				. Each watched host then shows here with its status and risk score.
			</p>
		</div>
	);
}

function Overview({ data, days, onDays, isFetching, onPosture }) {
	return (
		<div className="space-y-6">
			<SummaryTiles data={data} />
			<div className="grid gap-6 lg:grid-cols-2">
				<HostsByStatusChart postures={data.postures} onPick={onPosture} />
				<OpenEventsBySeverityChart breakdown={data.open_breakdown ?? []} />
				<OpenEventsByTypeChart breakdown={data.open_breakdown ?? []} />
				<RiskByHostChart hosts={data.hosts} />
			</div>
			<TrendCard
				data={data}
				days={days}
				onDays={onDays}
				isFetching={isFetching}
			/>
			<Card title="Same problem on several hosts">
				<p className="mb-2 text-xs text-secondary-500 dark:text-secondary-300">
					When two or more hosts show the same thing within 30 minutes. Closes
					after a day with nothing new.
				</p>
				<IncidentList incidents={data.incidents ?? []} />
			</Card>
			<Card title="Addresses attacking several hosts">
				<p className="mb-2 text-xs text-secondary-500 dark:text-secondary-300">
					Addresses with failed logins on 3 or more hosts in the last 24 hours.
					Usually someone scanning your network.
				</p>
				<AttackerList attackers={data.attackers ?? []} />
			</Card>
			<Card title={`Open events (${data.open_events})`}>
				<EventList events={data.events ?? []} openTotal={data.open_events} />
			</Card>
			<HostHealthCard />
		</div>
	);
}

function HostsTab({
	data,
	canManage,
	isFetching,
	postureFilter,
	onPostureFilter,
}) {
	const [sort, setSort] = useState({ key: "posture", dir: "desc" });
	const [text, setText] = useState("");
	const [selected, setSelected] = useState(() => new Set());
	const [result, setResult] = useState(null);

	const hosts = data.hosts ?? [];
	const shown = useMemo(
		() => sortHosts(filterHosts(hosts, { posture: postureFilter, text }), sort),
		[hosts, postureFilter, text, sort],
	);
	const names = useMemo(
		() => new Map(hosts.map((h) => [h.host_id, h.name || h.host_id])),
		[hosts],
	);
	// Only hosts still in the summary are sent; one that went away is dropped.
	const chosen = useMemo(
		() => hosts.filter((h) => selected.has(h.host_id)).map((h) => h.host_id),
		[hosts, selected],
	);

	const onSort = (key) =>
		setSort((s) =>
			s.key === key
				? { key, dir: s.dir === "asc" ? "desc" : "asc" }
				: { key, dir: SORT_COLUMNS[key] },
		);
	const onToggle = (id) =>
		setSelected((s) => {
			const next = new Set(s);
			if (next.has(id)) next.delete(id);
			else next.add(id);
			return next;
		});
	const onSelectAll = (ids, on) =>
		setSelected((s) => {
			const next = new Set(s);
			for (const id of ids) {
				if (on) next.add(id);
				else next.delete(id);
			}
			return next;
		});

	const options = postureFilterOptions(data.postures);
	const filtered = postureFilter !== "" || text.trim() !== "";

	return (
		<div className="space-y-6">
			{result && (
				<CheckNowResults
					result={result}
					names={names}
					onClose={() => setResult(null)}
				/>
			)}

			<Card
				title={`Watched hosts (${hosts.length})`}
				actions={
					<div className="flex items-center gap-2">
						{isFetching && (
							<RefreshCw
								className="h-4 w-4 animate-spin text-secondary-400"
								aria-label="Updating"
							/>
						)}
						{canManage && (
							<>
								<CheckNowButton
									hostIds={chosen}
									refreshKeys={[["security-summary"]]}
									onResults={setResult}
								/>
								<CheckNowButton
									refreshKeys={[["security-summary"]]}
									onResults={setResult}
								/>
							</>
						)}
					</div>
				}
			>
				<div className="mb-4 flex flex-col gap-3 sm:flex-row sm:items-end">
					<div className="min-w-0 flex-1">
						<label
							htmlFor="security-filter-text"
							className="mb-1 block text-xs font-medium uppercase tracking-wider text-secondary-500 dark:text-white/80"
						>
							Search
						</label>
						<div className="relative">
							<Search className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-secondary-400" />
							<input
								id="security-filter-text"
								type="search"
								value={text}
								onChange={(e) => setText(e.target.value)}
								placeholder="Host name or status"
								className="w-full rounded-lg border border-secondary-300 bg-white py-2 pl-9 pr-3 text-sm text-secondary-900 focus:border-primary-500 focus:ring-2 focus:ring-primary-500 dark:border-secondary-600 dark:bg-secondary-800 dark:text-white"
							/>
						</div>
					</div>
					<div className="sm:w-64">
						<label
							htmlFor="security-filter-status"
							className="mb-1 block text-xs font-medium uppercase tracking-wider text-secondary-500 dark:text-white/80"
						>
							Status
						</label>
						<div className="relative">
							<select
								id="security-filter-status"
								value={postureFilter}
								onChange={(e) => onPostureFilter(e.target.value)}
								className="w-full appearance-none rounded-lg border border-secondary-300 bg-white py-2 pl-3 pr-8 text-sm text-secondary-900 focus:border-primary-500 focus:ring-2 focus:ring-primary-500 dark:border-secondary-600 dark:bg-secondary-800 dark:text-white"
							>
								<option value="">All statuses</option>
								<option value={ATTENTION_FILTER}>
									Need a look (elevated, high or critical)
								</option>
								{options.map((o) => (
									<option key={o.value} value={o.value}>
										{o.label} ({o.count})
									</option>
								))}
							</select>
							<ChevronDown className="pointer-events-none absolute right-2 top-1/2 h-4 w-4 -translate-y-1/2 text-secondary-400" />
						</div>
					</div>
				</div>

				{(filtered || (canManage && chosen.length > 0)) && (
					<p className="mb-2 text-xs text-secondary-500 dark:text-secondary-300">
						{filtered && `Showing ${shown.length} of ${hosts.length} hosts.`}
						{filtered && canManage && chosen.length > 0 && " "}
						{canManage && chosen.length > 0 && `${chosen.length} selected.`}
					</p>
				)}

				{shown.length === 0 ? (
					<p className="text-sm text-secondary-500 dark:text-secondary-300">
						No hosts match these filters.
					</p>
				) : (
					<SecurityHostTable
						hosts={shown}
						sort={sort}
						onSort={onSort}
						showAgent
						{...(canManage ? { selected, onToggle, onSelectAll } : {})}
					/>
				)}
			</Card>
		</div>
	);
}

function Investigate({ canManage }) {
	return (
		<div className="space-y-6">
			<SecurityAsk />
			<FleetPatchPriorityCard />
			<SecurityAiCard canManage={canManage} />
		</div>
	);
}

function SettingsTab({ canManage, canManageSettings }) {
	return (
		<div className="space-y-6">
			<BulkHostSettings canManage={canManage} />
			{canManageSettings && (
				<>
					<div>
						<h2 className="text-lg font-semibold text-secondary-900 dark:text-white">
							Settings for every host
						</h2>
						<p className="mt-1 text-sm text-secondary-600 dark:text-secondary-300">
							Extra config files to watch, and how risk scores and baselines are
							worked out. Also in Settings &gt; Security watchdog.
						</p>
					</div>
					<GlobalSecuritySettings />
				</>
			)}
		</div>
	);
}

// Security is the sidebar Security page: an overview with charts, every
// watched host in one sortable table with check now, the ask and AI tools,
// and the watchdog settings for many hosts at once.
export default function Security() {
	const { canManageHosts, canManageSettings } = useAuth();
	const canManage = canManageHosts();
	const [searchParams, setSearchParams] = useSearchParams();
	const urlTab = searchParams.get("tab");
	const tab = SECURITY_TABS.some((t) => t.id === urlTab) ? urlTab : DEFAULT_TAB;
	const [days, setDays] = useState(SUMMARY_DAYS);
	const [postureFilter, setPostureFilter] = useState("");

	const setTab = (id) =>
		setSearchParams(
			(prev) => {
				const next = new URLSearchParams(prev);
				next.set("tab", id);
				return next;
			},
			{ replace: true },
		);

	const { data, isLoading, error, refetch, isFetching } = useQuery({
		queryKey: securitySummaryKey(days),
		queryFn: () => securityAPI.getSummary(days).then((res) => res.data),
		placeholderData: keepPreviousData,
		refetchInterval: 60_000,
	});

	const header = (
		<div>
			<h1 className="text-2xl font-semibold text-secondary-900 dark:text-white">
				Security
			</h1>
			<p className="mt-1 text-sm text-secondary-600 dark:text-white">
				The security watchdog on every host where it is turned on
			</p>
		</div>
	);

	const tabs = (
		<div className="overflow-x-auto border-b border-secondary-200 scrollbar-hide dark:border-secondary-600">
			<nav
				className="-mb-px flex space-x-4 px-4 sm:space-x-8"
				aria-label="Tabs"
			>
				{SECURITY_TABS.map((t) => {
					const Icon = t.icon;
					const active = tab === t.id;
					return (
						<button
							key={t.id}
							type="button"
							aria-current={active ? "page" : undefined}
							onClick={() => setTab(t.id)}
							className={`${
								active
									? "border-primary-500 text-primary-600 dark:text-primary-400"
									: "border-transparent text-secondary-500 hover:border-secondary-300 hover:text-secondary-700 dark:text-white dark:hover:text-primary-400"
							} flex items-center whitespace-nowrap border-b-2 px-1 py-4 text-sm font-medium`}
						>
							<Icon className="mr-2 h-4 w-4" />
							{t.label}
						</button>
					);
				})}
			</nav>
		</div>
	);

	// Settings and Investigate do not need the summary, so they work even
	// when it is loading, failed, or no host is watched yet.
	let content;
	if (tab === "settings") {
		content = (
			<SettingsTab
				canManage={canManage}
				canManageSettings={canManageSettings()}
			/>
		);
	} else if (tab === "investigate") {
		content = <Investigate canManage={canManage} />;
	} else if (isLoading) {
		content = (
			<div className="flex items-center gap-2 p-6 text-sm text-secondary-500 dark:text-secondary-300">
				<RefreshCw className="h-4 w-4 animate-spin" />
				Loading security status…
			</div>
		);
	} else if (error || !data) {
		content = (
			<div className={`rounded-md border p-4 ${TONE_CLASSES.bad}`}>
				<p className="text-sm">
					Could not load security status:{" "}
					{error ? formatError(error) : "empty response"}
				</p>
				<button
					type="button"
					className="btn-outline mt-2 text-sm"
					onClick={() => refetch()}
				>
					Try again
				</button>
			</div>
		);
	} else if (data.enabled_hosts === 0) {
		content = <NotWatching onSettings={() => setTab("settings")} />;
	} else if (tab === "hosts") {
		content = (
			<HostsTab
				data={data}
				canManage={canManage}
				isFetching={isFetching}
				postureFilter={postureFilter}
				onPostureFilter={setPostureFilter}
			/>
		);
	} else {
		content = (
			<Overview
				data={data}
				days={days}
				onDays={setDays}
				isFetching={isFetching}
				onPosture={(p) => {
					setPostureFilter(p);
					setTab("hosts");
				}}
			/>
		);
	}

	return (
		<div className="space-y-6">
			{header}
			{tabs}
			{content}
		</div>
	);
}

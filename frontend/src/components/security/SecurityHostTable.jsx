import { ArrowDown, ArrowUp, ArrowUpDown } from "lucide-react";
import { useEffect, useRef } from "react";
import { Link } from "react-router-dom";
import { formatRelativeTime } from "../../utils/api";
import PostureBadge from "./PostureBadge";
import { AGENT_UPDATE_REASON, riskScoreText } from "./securityLabels";
import { Badge } from "./ui";

const hostLink = (hostId) => `/hosts/${hostId}?tab=security`;

const COLUMNS = [
	{ key: "name", label: "Host" },
	{ key: "posture", label: "Status" },
	{ key: "risk", label: "Risk score" },
	{ key: "coverage", label: "Checks working" },
	{ key: "events", label: "Open events" },
	{ key: "last_report", label: "Last report" },
];

function SortHeader({ column, sort, onSort, last }) {
	const active = sort?.key === column.key;
	const Icon = !active ? ArrowUpDown : sort.dir === "asc" ? ArrowUp : ArrowDown;
	return (
		<th
			className={last ? "py-2" : "py-2 pr-4"}
			aria-sort={
				active ? (sort.dir === "asc" ? "ascending" : "descending") : "none"
			}
		>
			<button
				type="button"
				onClick={() => onSort(column.key)}
				className="inline-flex items-center gap-1 uppercase hover:text-secondary-700 dark:hover:text-secondary-100"
			>
				{column.label}
				<Icon className="h-3 w-3" aria-hidden="true" />
			</button>
		</th>
	);
}

function SelectAll({ hosts, selected, onSelectAll }) {
	const ref = useRef(null);
	const picked = hosts.filter((h) => selected.has(h.host_id)).length;
	const all = hosts.length > 0 && picked === hosts.length;
	useEffect(() => {
		if (ref.current) ref.current.indeterminate = picked > 0 && !all;
	}, [picked, all]);
	return (
		<input
			ref={ref}
			type="checkbox"
			className="h-4 w-4 rounded border-secondary-300"
			aria-label="Select all hosts shown"
			checked={all}
			disabled={hosts.length === 0}
			onChange={() =>
				onSelectAll(
					hosts.map((h) => h.host_id),
					!all,
				)
			}
		/>
	);
}

// AgentStatus says whether check-now can reach the host's agent.
function AgentStatus({ host }) {
	if (!host.check_now_supported) {
		return (
			<Badge tone="warn" title={`To use check now, ${AGENT_UPDATE_REASON}.`}>
				Agent update needed
			</Badge>
		);
	}
	return host.agent_online ? (
		<Badge tone="good" title="The agent is connected and can check now">
			Online
		</Badge>
	) : (
		<Badge
			tone="muted"
			title="The agent is not connected. It checks when it reconnects."
		>
			Offline
		</Badge>
	);
}

// SecurityHostTable lists watched hosts from /security/summary. With no
// options it is the plain Insights table. The Security page adds sorting
// (sort, onSort), row selection (selected, onToggle, onSelectAll) and an
// agent column (showAgent).
export default function SecurityHostTable({
	hosts,
	sort,
	onSort,
	selected,
	onToggle,
	onSelectAll,
	showAgent = false,
}) {
	const selectable = Boolean(selected && onToggle && onSelectAll);
	const sortable = Boolean(onSort);
	return (
		<div className="overflow-x-auto">
			<table className="min-w-full divide-y divide-secondary-200 text-sm dark:divide-secondary-600">
				<thead>
					<tr className="text-left text-xs font-medium uppercase text-secondary-500 dark:text-secondary-300">
						{selectable && (
							<th className="py-2 pr-3">
								<SelectAll
									hosts={hosts}
									selected={selected}
									onSelectAll={onSelectAll}
								/>
							</th>
						)}
						{COLUMNS.map((c, i) => {
							const last = i === COLUMNS.length - 1 && !showAgent;
							return sortable ? (
								<SortHeader
									key={c.key}
									column={c}
									sort={sort}
									onSort={onSort}
									last={last}
								/>
							) : (
								<th key={c.key} className={last ? "py-2" : "py-2 pr-4"}>
									{c.label}
								</th>
							);
						})}
						{showAgent && <th className="py-2">Agent</th>}
					</tr>
				</thead>
				<tbody className="divide-y divide-secondary-100 dark:divide-secondary-700">
					{hosts.map((h) => (
						<tr key={h.host_id}>
							{selectable && (
								<td className="py-2 pr-3">
									<input
										type="checkbox"
										className="h-4 w-4 rounded border-secondary-300"
										aria-label={`Select ${h.name || h.host_id}`}
										checked={selected.has(h.host_id)}
										onChange={() => onToggle(h.host_id)}
									/>
								</td>
							)}
							<td className="py-2 pr-4">
								<Link
									to={hostLink(h.host_id)}
									className="font-medium text-primary-600 hover:underline dark:text-primary-400"
								>
									{h.name || h.host_id}
								</Link>
							</td>
							<td className="py-2 pr-4">
								<PostureBadge posture={h.posture} showScore={false} />
							</td>
							<td className="py-2 pr-4 text-secondary-700 dark:text-secondary-200">
								{riskScoreText(h.posture, h.risk_score) ?? "—"}
							</td>
							<td className="py-2 pr-4 text-secondary-700 dark:text-secondary-200">
								{h.coverage_ok} of {h.coverage_total}
							</td>
							<td className="py-2 pr-4 text-secondary-700 dark:text-secondary-200">
								{h.open_events}
								{h.critical_events > 0 && (
									<span className="ml-1 text-red-600 dark:text-red-400">
										({h.critical_events} critical)
									</span>
								)}
							</td>
							<td
								className={`py-2 ${showAgent ? "pr-4 " : ""}text-secondary-500 dark:text-secondary-300`}
							>
								{h.last_report_at
									? formatRelativeTime(h.last_report_at)
									: "Never"}
							</td>
							{showAgent && (
								<td className="py-2">
									<AgentStatus host={h} />
								</td>
							)}
						</tr>
					))}
				</tbody>
			</table>
		</div>
	);
}

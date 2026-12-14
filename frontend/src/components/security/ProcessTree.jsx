import { useQuery } from "@tanstack/react-query";
import {
	ArrowDown,
	ArrowUp,
	ChevronDown,
	ChevronRight,
	RefreshCw,
} from "lucide-react";
import { useMemo, useState } from "react";
import {
	adminHostsAPI,
	formatError,
	formatRelativeTime,
} from "../../utils/api";
import { Badge, Card } from "./ui";

// The process explorer: the programs the latest report listed, each under
// the program that started it. The agent sends at most 300 (the flagged and
// largest first, with their parents), with names, paths with home folders
// hidden, coded user names and counts; never command lines.

export const processesKey = (hostId) => ["host-security-processes", hostId];

// The agent's floors for flagging a program (agent util.go and
// host_unix.go / os_windows.go). Windows sends no run state, which is how
// its handle counts are told apart from open-file counts.
const HIGH_MEM_MB = 1024;
const HIGH_THREADS = 1000;
const HIGH_FILES = 100;
const HIGH_HANDLES_WINDOWS = 10000;

export const SORTS = {
	rss_mb: { label: "Memory", desc: true },
	threads: { label: "Threads", desc: true },
	age_s: { label: "Running time", desc: true },
	fds: { label: "Open files", desc: true },
	comm: { label: "Name", desc: false },
	pid: { label: "Process ID", desc: false },
};

// procFlags are the reasons a program stands out, as badges.
export function procFlags(p) {
	const out = [];
	if (p.state === "Z")
		out.push({
			label: "Zombie",
			tone: "warn",
			help: "Finished but not cleaned up by the program that started it",
		});
	if (p.state === "D")
		out.push({
			label: "Waiting on disk",
			tone: "warn",
			help: "Waiting on the disk or network and cannot be interrupted",
		});
	if (p.rss_mb >= HIGH_MEM_MB)
		out.push({
			label: "Over 1 GB",
			tone: "info",
			help: "Using a lot of memory",
		});
	if (p.threads > HIGH_THREADS)
		out.push({
			label: "Over 1000 threads",
			tone: "info",
			help: "Running very many threads",
		});
	const filesFloor = p.state ? HIGH_FILES : HIGH_HANDLES_WINDOWS;
	if (p.fds >= filesFloor)
		out.push({
			label: "Many open files",
			tone: "info",
			help: p.state
				? `${HIGH_FILES} or more files or connections open`
				: `${HIGH_HANDLES_WINDOWS.toLocaleString()} or more handles open`,
		});
	return out;
}

const validPid = (v) => Number.isInteger(v) && v > 0;

// buildTree turns the flat list into a forest: each program under the one
// that started it. A program whose parent is not listed, is itself, or
// would close a loop becomes a top-level entry. Children are sorted by
// process ID until sortTree is applied.
export function buildTree(processes) {
	const nodes = new Map();
	for (const p of Array.isArray(processes) ? processes : []) {
		if (p && validPid(p.pid) && !nodes.has(p.pid))
			nodes.set(p.pid, { proc: p, children: [] });
	}
	const parentOf = new Map();
	for (const [pid, n] of nodes) {
		const pp = n.proc.ppid;
		if (validPid(pp) && pp !== pid && nodes.has(pp)) parentOf.set(pid, pp);
	}
	// Break loops at their lowest process ID, so the result does not
	// depend on the order of the list.
	const pids = [...nodes.keys()].sort((a, b) => a - b);
	for (const pid of pids) {
		const seen = new Set([pid]);
		for (let cur = parentOf.get(pid); cur !== undefined; ) {
			if (cur === pid) {
				parentOf.delete(pid);
				break;
			}
			if (seen.has(cur)) break;
			seen.add(cur);
			cur = parentOf.get(cur);
		}
	}
	const roots = [];
	for (const pid of pids) {
		const n = nodes.get(pid);
		const pp = parentOf.get(pid);
		if (pp === undefined) roots.push(n);
		else nodes.get(pp).children.push(n);
	}
	return roots;
}

const procMatches = (p, q) =>
	String(p.pid) === q ||
	[p.comm, p.exe, p.user].some(
		(v) => typeof v === "string" && v.toLowerCase().includes(q),
	);

// filterTree keeps the programs matching query (name, path, user code or
// exact process ID, any case) and the programs that started them, so each
// match is shown in place. An empty query keeps everything.
export function filterTree(roots, query) {
	const q = String(query ?? "")
		.trim()
		.toLowerCase();
	if (!q) return roots;
	const walk = (n) => {
		const children = n.children.map(walk).filter(Boolean);
		if (children.length > 0 || procMatches(n.proc, q))
			return { ...n, children };
		return null;
	};
	return roots.map(walk).filter(Boolean);
}

// sortTree orders every level by key, largest first when desc, with the
// process ID breaking ties. It returns new arrays.
export function sortTree(roots, key, desc) {
	const val = (n) => n.proc[key];
	const cmp = (a, b) => {
		const x = val(a);
		const y = val(b);
		let c;
		if (key === "comm") c = String(x ?? "").localeCompare(String(y ?? ""));
		else c = (Number(x) || 0) - (Number(y) || 0);
		if (desc) c = -c;
		return c || a.proc.pid - b.proc.pid;
	};
	const walk = (list) =>
		[...list].sort(cmp).map((n) => ({ ...n, children: walk(n.children) }));
	return walk(roots);
}

// visibleRows flattens the forest into table rows, skipping the children of
// collapsed programs.
export function visibleRows(roots, collapsed) {
	const rows = [];
	const walk = (list, depth) => {
		for (const n of list) {
			rows.push({ node: n, depth });
			if (!collapsed.has(n.proc.pid)) walk(n.children, depth + 1);
		}
	};
	walk(roots, 0);
	return rows;
}

const parentPids = (roots) => {
	const out = new Set();
	const walk = (list) => {
		for (const n of list) {
			if (n.children.length > 0) {
				out.add(n.proc.pid);
				walk(n.children);
			}
		}
	};
	walk(roots);
	return out;
};

export function formatMemory(mb) {
	if (!Number.isFinite(mb)) return "?";
	if (mb >= 1024) return `${(mb / 1024).toFixed(1)} GB`;
	return `${mb} MB`;
}

export function formatAge(s) {
	if (!Number.isFinite(s) || s <= 0) return "";
	if (s < 60) return "under a minute";
	const plural = (n, unit) => `${n} ${unit}${n === 1 ? "" : "s"}`;
	if (s < 3600) return plural(Math.floor(s / 60), "minute");
	if (s < 86400) return plural(Math.floor(s / 3600), "hour");
	return plural(Math.floor(s / 86400), "day");
}

function ProcessRow({ node, depth, collapsed, onToggle }) {
	const p = node.proc;
	const hasChildren = node.children.length > 0;
	const isOpen = !collapsed.has(p.pid);
	const Chevron = isOpen ? ChevronDown : ChevronRight;
	const name = p.comm || "unnamed";
	return (
		<tr className="text-secondary-700 dark:text-secondary-200">
			<td className="py-1 pr-4">
				<div
					className="flex items-start gap-1"
					style={{ paddingLeft: `${depth * 1.25}rem` }}
				>
					{hasChildren ? (
						<button
							type="button"
							onClick={() => onToggle(p.pid)}
							aria-expanded={isOpen}
							aria-label={`${isOpen ? "Hide" : "Show"} the programs ${name} started`}
							className="mt-0.5 text-secondary-400 hover:text-secondary-600 dark:hover:text-secondary-200"
						>
							<Chevron className="h-4 w-4" />
						</button>
					) : (
						<span className="inline-block h-4 w-4 shrink-0" />
					)}
					<span className="min-w-0">
						<span className="flex flex-wrap items-center gap-1">
							<span className="font-mono text-xs">{name}</span>
							{procFlags(p).map((f) => (
								<Badge key={f.label} tone={f.tone} title={f.help}>
									{f.label}
								</Badge>
							))}
						</span>
						{p.exe && (
							<span className="block break-all font-mono text-xs text-secondary-500 dark:text-secondary-400">
								{p.exe}
							</span>
						)}
					</span>
				</div>
			</td>
			<td className="py-1 pr-4 font-mono text-xs">{p.pid}</td>
			<td className="py-1 pr-4 whitespace-nowrap text-xs">
				{formatMemory(p.rss_mb)}
			</td>
			<td className="py-1 pr-4 text-xs">{p.threads || ""}</td>
			<td className="py-1 pr-4 text-xs">{p.fds || ""}</td>
			<td className="py-1 pr-4 whitespace-nowrap text-xs">
				{formatAge(p.age_s)}
			</td>
			<td className="py-1 font-mono text-xs">{p.user || ""}</td>
		</tr>
	);
}

const NONE = new Set();

const inputClass =
	"rounded-md border border-secondary-300 bg-white px-2 py-1 text-sm text-secondary-900 dark:border-secondary-600 dark:bg-secondary-900 dark:text-white";

function ProcessExplorer({ data, onRefresh, refreshing }) {
	const [query, setQuery] = useState("");
	const [sortKey, setSortKey] = useState("rss_mb");
	const [desc, setDesc] = useState(true);
	const [collapsed, setCollapsed] = useState(() => new Set());
	const processes = Array.isArray(data.processes) ? data.processes : [];
	const tree = useMemo(() => buildTree(processes), [processes]);
	const searching = query.trim() !== "";
	const shown = useMemo(
		() => sortTree(filterTree(tree, query), sortKey, desc),
		[tree, query, sortKey, desc],
	);
	// A search shows every match, whatever was collapsed.
	const hidden = searching ? NONE : collapsed;
	const rows = visibleRows(shown, hidden);
	const toggle = (pid) =>
		setCollapsed((prev) => {
			const next = new Set(prev);
			if (next.has(pid)) next.delete(pid);
			else next.add(pid);
			return next;
		});

	return (
		<>
			<div className="mb-3 flex flex-wrap items-center gap-2">
				<label htmlFor="process-search" className="sr-only">
					Search programs
				</label>
				<input
					id="process-search"
					type="search"
					value={query}
					onChange={(e) => setQuery(e.target.value)}
					placeholder="Search by name, path, user or process ID"
					className={`${inputClass} min-w-0 flex-1 sm:max-w-xs`}
				/>
				<label htmlFor="process-sort" className="sr-only">
					Sort by
				</label>
				<select
					id="process-sort"
					value={sortKey}
					onChange={(e) => {
						setSortKey(e.target.value);
						setDesc(SORTS[e.target.value].desc);
					}}
					className={inputClass}
				>
					{Object.entries(SORTS).map(([k, s]) => (
						<option key={k} value={k}>
							Sort by {s.label.toLowerCase()}
						</option>
					))}
				</select>
				<button
					type="button"
					className="btn-outline inline-flex items-center gap-1 text-xs"
					onClick={() => setDesc((d) => !d)}
					title={desc ? "Largest first" : "Smallest first"}
				>
					{desc ? (
						<ArrowDown className="h-3 w-3" />
					) : (
						<ArrowUp className="h-3 w-3" />
					)}
					{desc ? "Largest first" : "Smallest first"}
				</button>
				<button
					type="button"
					className="btn-outline text-xs"
					disabled={searching}
					onClick={() => setCollapsed(new Set())}
				>
					Expand all
				</button>
				<button
					type="button"
					className="btn-outline text-xs"
					disabled={searching}
					onClick={() => setCollapsed(parentPids(tree))}
				>
					Collapse all
				</button>
				<button
					type="button"
					className="btn-outline inline-flex items-center gap-1 text-xs"
					disabled={refreshing}
					onClick={onRefresh}
				>
					<RefreshCw
						className={`h-3 w-3 ${refreshing ? "animate-spin" : ""}`}
					/>
					Refresh
				</button>
			</div>
			{rows.length === 0 ? (
				<p className="text-sm text-secondary-500 dark:text-secondary-400">
					{searching
						? `No programs match "${query.trim()}".`
						: "The latest report listed no programs."}
				</p>
			) : (
				<div className="overflow-x-auto">
					<table className="min-w-full text-sm">
						<thead>
							<tr className="text-left text-xs text-secondary-500 dark:text-secondary-400">
								<th className="py-1 pr-4 font-medium">Program</th>
								<th className="py-1 pr-4 font-medium">Process ID</th>
								<th className="py-1 pr-4 font-medium">Memory</th>
								<th className="py-1 pr-4 font-medium">Threads</th>
								<th
									className="py-1 pr-4 font-medium"
									title="Files and connections open; on Windows, handles"
								>
									Open files
								</th>
								<th className="py-1 pr-4 font-medium">Running for</th>
								<th
									className="py-1 font-medium"
									title="A code for the user name; PatchMon never sends the name itself"
								>
									User
								</th>
							</tr>
						</thead>
						<tbody className="divide-y divide-secondary-100 dark:divide-secondary-700">
							{rows.map(({ node, depth }) => (
								<ProcessRow
									key={node.proc.pid}
									node={node}
									depth={depth}
									collapsed={hidden}
									onToggle={toggle}
								/>
							))}
						</tbody>
					</table>
				</div>
			)}
			{data.truncated && (
				<p className="mt-3 text-xs text-secondary-500 dark:text-secondary-400">
					Showing {processes.length.toLocaleString()} of{" "}
					{Number(data.total || 0).toLocaleString()} programs: the ones that
					stand out and the largest, with the programs that started them.
				</p>
			)}
			{data.dropped > 0 && (
				<p className="mt-1 text-xs text-secondary-500 dark:text-secondary-400">
					{data.dropped} {data.dropped === 1 ? "entry" : "entries"} from the
					agent could not be read and {data.dropped === 1 ? "is" : "are"} not
					shown.
				</p>
			)}
		</>
	);
}

// ProcessTreeCard is the Security tab's process explorer. It starts closed
// and asks the server for the list only once it is opened.
export default function ProcessTreeCard({ hostId }) {
	const [open, setOpen] = useState(false);
	const q = useQuery({
		queryKey: processesKey(hostId),
		queryFn: () =>
			adminHostsAPI.getSecurityProcesses(hostId).then((res) => res.data),
		enabled: open && !!hostId,
	});
	const Chevron = open ? ChevronDown : ChevronRight;
	let body = null;
	if (open) {
		if (q.isLoading) {
			body = <p className="text-sm text-secondary-500">Loading…</p>;
		} else if (q.error) {
			body = (
				<p className="text-sm text-red-700 dark:text-red-300">
					Could not load the running programs: {formatError(q.error)}
				</p>
			);
		} else if (q.data && !q.data.available) {
			body = (
				<p className="text-sm text-secondary-500 dark:text-secondary-400">
					The list of running programs is not available:{" "}
					{q.data.reason || "the latest report did not include one"}.
				</p>
			);
		} else if (q.data) {
			body = (
				<ProcessExplorer
					data={q.data}
					onRefresh={() => q.refetch()}
					refreshing={q.isFetching}
				/>
			);
		}
	}
	return (
		<Card
			title="Running programs"
			actions={
				<button
					type="button"
					className="btn-outline inline-flex items-center gap-1 text-xs"
					aria-expanded={open}
					onClick={() => setOpen((o) => !o)}
				>
					<Chevron className="h-3 w-3" />
					{open ? "Hide" : "Show running programs"}
				</button>
			}
		>
			<p className="mb-2 text-sm text-secondary-600 dark:text-secondary-300">
				The programs from the latest report, each under the program that started
				it.
				{open &&
					q.data?.collected_at &&
					` Reported ${formatRelativeTime(q.data.collected_at)}.`}
			</p>
			{body}
		</Card>
	);
}

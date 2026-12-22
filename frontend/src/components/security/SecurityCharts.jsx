import {
	ArcElement,
	BarElement,
	CategoryScale,
	Chart as ChartJS,
	Legend,
	LinearScale,
	Tooltip,
} from "chart.js";
import { Bar, Doughnut } from "react-chartjs-2";
import { useNavigate } from "react-router-dom";
import { useTheme } from "../../contexts/ThemeContext";
import {
	getBarOptions,
	getDoughnutOptions,
} from "../compliance/widgets/chartOptions";
import {
	EVENT_TYPES,
	POSTURE_ORDER,
	postureInfo,
	SCORED_POSTURES,
} from "./securityLabels";
import { Card } from "./ui";

ChartJS.register(
	ArcElement,
	BarElement,
	CategoryScale,
	LinearScale,
	Tooltip,
	Legend,
);

// One colour per status, worst in red down to healthy in green.
export const POSTURE_COLORS = {
	CRITICAL: "#B91C1C",
	HIGH: "#EF4444",
	ELEVATED: "#F59E0B",
	STALE: "#FBBF24",
	WAITING: "#60A5FA",
	LEARNING: "#3B82F6",
	CALIBRATING: "#6366F1",
	LOW: "#34D399",
	HEALTHY: "#10B981",
	UNSUPPORTED: "#9CA3AF",
};

export const SEVERITY_ORDER = ["critical", "warning", "info"];
export const SEVERITY_LABELS = {
	critical: "Critical",
	warning: "Warning",
	info: "Info",
};
const SEVERITY_COLORS = {
	critical: "#EF4444",
	warning: "#F59E0B",
	info: "#3B82F6",
};
const OTHER_COLOR = "#6B7280";

// How many hosts the risk chart shows.
export const RISK_CHART_HOSTS = 10;

const setPointer = (has) => (event, elements) => {
	if (event.native?.target) {
		event.native.target.style.cursor =
			has && elements.length > 0 ? "pointer" : "default";
	}
};

// postureSlices is the statuses with hosts in them, worst first, with any
// status this version does not know yet at the end.
export function postureSlices(postures = {}) {
	const keys = POSTURE_ORDER.filter((k) => postures[k] > 0);
	for (const k of Object.keys(postures)) {
		if (!keys.includes(k) && postures[k] > 0) keys.push(k);
	}
	return keys.map((k) => ({
		key: k,
		label: postureInfo(k).label,
		count: postures[k],
		color: POSTURE_COLORS[k] ?? OTHER_COLOR,
	}));
}

// severityTotals sums the open events per severity, in severity order.
export function severityTotals(breakdown = []) {
	const sums = {};
	for (const row of breakdown) {
		sums[row.severity] = (sums[row.severity] ?? 0) + row.events;
	}
	const keys = SEVERITY_ORDER.filter((s) => sums[s] > 0);
	for (const s of Object.keys(sums)) {
		if (!keys.includes(s) && sums[s] > 0) keys.push(s);
	}
	return keys.map((s) => ({
		key: s,
		label: SEVERITY_LABELS[s] ?? s,
		count: sums[s],
		color: SEVERITY_COLORS[s] ?? OTHER_COLOR,
	}));
}

// typeRows is the open events per event type, most first, split by severity.
export function typeRows(breakdown = []) {
	const byType = new Map();
	for (const row of breakdown) {
		const t = byType.get(row.type) ?? { type: row.type, total: 0, bySev: {} };
		t.total += row.events;
		t.bySev[row.severity] = (t.bySev[row.severity] ?? 0) + row.events;
		byType.set(row.type, t);
	}
	return [...byType.values()]
		.sort((a, b) => b.total - a.total || a.type.localeCompare(b.type))
		.map((t) => ({ ...t, label: EVENT_TYPES[t.type] ?? t.type }));
}

// riskRows is the hosts with a real score above zero, highest first.
export function riskRows(hosts = [], limit = RISK_CHART_HOSTS) {
	return hosts
		.filter(
			(h) =>
				SCORED_POSTURES.includes(h.posture) &&
				typeof h.risk_score === "number" &&
				h.risk_score > 0,
		)
		.sort(
			(a, b) =>
				b.risk_score - a.risk_score ||
				(a.name || a.host_id).localeCompare(b.name || b.host_id),
		)
		.slice(0, limit);
}

function Empty({ children }) {
	return (
		<div className="flex h-full items-center justify-center text-sm text-secondary-500 dark:text-secondary-300">
			{children}
		</div>
	);
}

// SliceLegend is the chart's key as buttons (or plain rows), so every slice
// can be read and picked without the chart.
function SliceLegend({ slices, label, onPick, unit }) {
	return (
		<ul className="mt-3 flex flex-wrap gap-2" aria-label={label}>
			{slices.map((s) => {
				const body = (
					<>
						<span
							className="h-2.5 w-2.5 rounded-full"
							style={{ backgroundColor: s.color }}
						/>
						{s.label}
						<span className="font-semibold">{s.count}</span>
					</>
				);
				const cls =
					"inline-flex items-center gap-1.5 rounded-full border border-secondary-200 px-2.5 py-1 text-xs text-secondary-700 dark:border-secondary-600 dark:text-secondary-200";
				return (
					<li key={s.key}>
						{onPick ? (
							<button
								type="button"
								onClick={() => onPick(s.key)}
								title={`Show the ${s.count} ${unit(s.count)} that are ${s.label}`}
								className={`${cls} hover:border-primary-400 hover:text-primary-700 dark:hover:text-primary-300`}
							>
								{body}
							</button>
						) : (
							<span className={cls}>{body}</span>
						)}
					</li>
				);
			})}
		</ul>
	);
}

function SliceDoughnut({ slices, onPick }) {
	const { isDark } = useTheme();
	const base = getDoughnutOptions(isDark, false);
	const options = {
		...base,
		plugins: { ...base.plugins, legend: { display: false } },
		layout: { padding: 0 },
		onClick: (_e, elements) => {
			if (onPick && elements.length > 0) {
				const s = slices[elements[0].index];
				if (s) onPick(s.key);
			}
		},
		onHover: setPointer(!!onPick),
	};
	const data = {
		labels: slices.map((s) => s.label),
		datasets: [
			{
				data: slices.map((s) => s.count),
				backgroundColor: slices.map((s) => s.color),
				borderWidth: 0,
			},
		],
	};
	return <Doughnut data={data} options={options} />;
}

// HostsByStatusChart: watched hosts per status. Picking a status opens the
// host list filtered to it.
export function HostsByStatusChart({ postures, onPick }) {
	const slices = postureSlices(postures);
	return (
		<Card title="Hosts by status">
			<div className="h-48">
				{slices.length === 0 ? (
					<Empty>No watched hosts yet</Empty>
				) : (
					<SliceDoughnut slices={slices} onPick={onPick} />
				)}
			</div>
			{slices.length > 0 && (
				<SliceLegend
					slices={slices}
					label="Hosts by status"
					onPick={onPick}
					unit={(n) => (n === 1 ? "host" : "hosts")}
				/>
			)}
		</Card>
	);
}

// OpenEventsBySeverityChart: open events on watched hosts per severity.
export function OpenEventsBySeverityChart({ breakdown }) {
	const slices = severityTotals(breakdown);
	return (
		<Card title="Open events by severity">
			<div className="h-48">
				{slices.length === 0 ? (
					<Empty>No open events</Empty>
				) : (
					<SliceDoughnut slices={slices} />
				)}
			</div>
			{slices.length > 0 && (
				<SliceLegend
					slices={slices}
					label="Open events by severity"
					unit={(n) => (n === 1 ? "event" : "events")}
				/>
			)}
		</Card>
	);
}

// OpenEventsByTypeChart: what the open events are, stacked by severity.
export function OpenEventsByTypeChart({ breakdown }) {
	const { isDark } = useTheme();
	const rows = typeRows(breakdown);
	const sevs = SEVERITY_ORDER.filter((s) => rows.some((r) => r.bySev[s] > 0));
	for (const r of rows) {
		for (const s of Object.keys(r.bySev)) {
			if (!sevs.includes(s)) sevs.push(s);
		}
	}
	const base = getBarOptions(isDark, "y");
	const options = {
		...base,
		scales: {
			...base.scales,
			x: {
				...base.scales.x,
				beginAtZero: true,
				ticks: { ...base.scales.x.ticks, precision: 0 },
			},
		},
	};
	const data = {
		labels: rows.map((r) => r.label),
		datasets: sevs.map((s) => ({
			label: SEVERITY_LABELS[s] ?? s,
			data: rows.map((r) => r.bySev[s] ?? 0),
			backgroundColor: SEVERITY_COLORS[s] ?? OTHER_COLOR,
			borderRadius: 4,
		})),
	};
	return (
		<Card title="Open events by type">
			<div style={{ height: `${Math.max(192, rows.length * 32 + 56)}px` }}>
				{rows.length === 0 ? (
					<Empty>No open events</Empty>
				) : (
					<Bar data={data} options={options} />
				)}
			</div>
			{rows.length > 0 && (
				<ul className="sr-only" aria-label="Open events by type">
					{rows.map((r) => (
						<li key={r.type}>
							{r.label}: {r.total}
						</li>
					))}
				</ul>
			)}
		</Card>
	);
}

// RiskByHostChart: the highest risk scores now. Picking a bar opens the
// host's Security tab.
export function RiskByHostChart({ hosts }) {
	const { isDark } = useTheme();
	const navigate = useNavigate();
	const rows = riskRows(hosts);
	const open = (h) => navigate(`/hosts/${h.host_id}?tab=security`);
	const base = getBarOptions(isDark, "y");
	const options = {
		...base,
		plugins: { ...base.plugins, legend: { display: false } },
		scales: {
			x: { ...base.scales.x, stacked: false, min: 0, max: 100 },
			y: { ...base.scales.y, stacked: false },
		},
		onClick: (_e, elements) => {
			if (elements.length > 0) {
				const h = rows[elements[0].index];
				if (h) open(h);
			}
		},
		onHover: setPointer(true),
	};
	const data = {
		labels: rows.map((h) => h.name || h.host_id),
		datasets: [
			{
				label: "Risk score",
				data: rows.map((h) => h.risk_score),
				backgroundColor: rows.map(
					(h) => POSTURE_COLORS[h.posture] ?? OTHER_COLOR,
				),
				borderRadius: 4,
				barThickness: 18,
			},
		],
	};
	return (
		<Card title="Highest risk scores">
			<div style={{ height: `${Math.max(192, rows.length * 28 + 48)}px` }}>
				{rows.length === 0 ? (
					<Empty>No host has a risk score above 0</Empty>
				) : (
					<Bar data={data} options={options} />
				)}
			</div>
			{rows.length > 0 && (
				<ul className="sr-only" aria-label="Highest risk scores">
					{rows.map((h) => (
						<li key={h.host_id}>
							<button type="button" onClick={() => open(h)}>
								{h.name || h.host_id}: {h.risk_score} / 100
							</button>
						</li>
					))}
				</ul>
			)}
		</Card>
	);
}

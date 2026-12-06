import {
	Legend,
	Line,
	LineChart,
	ResponsiveContainer,
	Tooltip,
	XAxis,
	YAxis,
} from "recharts";

const dayLabel = (iso) =>
	new Date(iso).toLocaleDateString(undefined, {
		month: "short",
		day: "numeric",
	});

const timeLabel = (iso) =>
	new Date(iso).toLocaleString(undefined, {
		month: "short",
		day: "numeric",
		hour: "2-digit",
		minute: "2-digit",
	});

// SecurityTrendChart plots risk, failed logins and new events over time. A
// host's trend has one point per hour (hour); the all-hosts trend has one per
// hour or day (start) and adds the average risk score.
export default function SecurityTrendChart({ trend }) {
	if (!trend?.length) {
		return (
			<p className="text-sm text-secondary-500 dark:text-secondary-300">
				No history yet. The chart fills in as reports arrive.
			</p>
		);
	}
	const showAvg = trend.some((p) => typeof p.avg_risk === "number");
	const data = trend.map((p) => ({
		time: p.hour ?? p.start,
		risk: p.max_risk,
		avg: typeof p.avg_risk === "number" ? Math.round(p.avg_risk) : null,
		failures: p.auth_failures,
		events: p.events,
	}));
	return (
		<div className="h-64" data-testid="security-trend">
			<ResponsiveContainer width="100%" height="100%">
				<LineChart data={data}>
					<XAxis
						dataKey="time"
						tickFormatter={dayLabel}
						minTickGap={40}
						fontSize={12}
					/>
					<YAxis yAxisId="risk" domain={[0, 100]} fontSize={12} />
					<YAxis
						yAxisId="count"
						orientation="right"
						allowDecimals={false}
						fontSize={12}
					/>
					<Tooltip labelFormatter={timeLabel} />
					<Legend />
					<Line
						yAxisId="risk"
						type="monotone"
						dataKey="risk"
						name="Highest risk score"
						stroke="#dc2626"
						dot={false}
					/>
					{showAvg && (
						<Line
							yAxisId="risk"
							type="monotone"
							dataKey="avg"
							name="Average risk score"
							stroke="#7c3aed"
							strokeDasharray="4 3"
							dot={false}
						/>
					)}
					<Line
						yAxisId="count"
						type="monotone"
						dataKey="failures"
						name="Failed logins"
						stroke="#2563eb"
						dot={false}
					/>
					<Line
						yAxisId="count"
						type="monotone"
						dataKey="events"
						name="New events"
						stroke="#d97706"
						dot={false}
					/>
				</LineChart>
			</ResponsiveContainer>
		</div>
	);
}

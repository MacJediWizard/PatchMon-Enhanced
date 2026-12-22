/**
 * Security page charts: what each one counts, and where a click goes.
 */

import { act, fireEvent, render, screen, within } from "@testing-library/react";
import { MemoryRouter, useLocation } from "react-router-dom";
import { describe, expect, it, vi } from "vitest";
import {
	HostsByStatusChart,
	OpenEventsBySeverityChart,
	OpenEventsByTypeChart,
	postureSlices,
	RiskByHostChart,
	riskRows,
	severityTotals,
	typeRows,
} from "../../components/security/SecurityCharts";

vi.mock("../../contexts/ThemeContext", () => ({
	useTheme: () => ({ isDark: false }),
}));
// Chart.js needs a canvas; the stub keeps the props so a test can call the
// chart's own click handler.
const charts = vi.hoisted(() => ({ last: {} }));
vi.mock("react-chartjs-2", () => {
	const stub = (kind) => (props) => {
		charts.last[kind] = props;
		return (
			<div data-testid={`chart-${kind}`}>{props.data.labels.join("|")}</div>
		);
	};
	return { Bar: stub("bar"), Doughnut: stub("doughnut") };
});

const BREAKDOWN = [
	{ type: "new_listener", severity: "warning", events: 2 },
	{ type: "brute_force", severity: "critical", events: 2 },
	{ type: "brute_force", severity: "warning", events: 1 },
	{ type: "zz_future", severity: "notice", events: 1 },
];

const HOSTS = [
	{ host_id: "a", name: "alpha", posture: "LOW", risk_score: 20 },
	{ host_id: "b", name: "bravo", posture: "CRITICAL", risk_score: 90 },
	{ host_id: "c", name: "charlie", posture: "HEALTHY", risk_score: 0 },
	{ host_id: "d", name: "delta", posture: "STALE", risk_score: 70 },
	{ host_id: "e", name: "echo", posture: "LOW", risk_score: 20 },
];

let location;
function LocationSpy() {
	location = useLocation();
	return null;
}
const inRouter = (ui) =>
	render(
		<MemoryRouter initialEntries={["/security"]}>
			{ui}
			<LocationSpy />
		</MemoryRouter>,
	);

describe("chart helpers", () => {
	it("orders statuses worst first and keeps unknown ones last", () => {
		const s = postureSlices({ HEALTHY: 2, CRITICAL: 1, LOW: 0, NEW_ONE: 3 });
		expect(s.map((x) => [x.key, x.count])).toEqual([
			["CRITICAL", 1],
			["HEALTHY", 2],
			["NEW_ONE", 3],
		]);
		expect(s.every((x) => typeof x.color === "string")).toBe(true);
		expect(postureSlices()).toEqual([]);
	});

	it("sums open events per severity", () => {
		expect(
			severityTotals(BREAKDOWN).map((x) => [x.key, x.label, x.count]),
		).toEqual([
			["critical", "Critical", 2],
			["warning", "Warning", 3],
			["notice", "notice", 1],
		]);
	});

	it("groups open events per type, most first", () => {
		const rows = typeRows(BREAKDOWN);
		expect(rows.map((r) => [r.type, r.label, r.total])).toEqual([
			["brute_force", "Password guessing", 3],
			["new_listener", "New open port", 2],
			["zz_future", "zz_future", 1],
		]);
		expect(rows[0].bySev).toEqual({ critical: 2, warning: 1 });
	});

	it("ranks only real scores above zero, ties by name", () => {
		expect(riskRows(HOSTS).map((h) => h.name)).toEqual([
			"bravo",
			"alpha",
			"echo",
		]);
		expect(riskRows(HOSTS, 1).map((h) => h.name)).toEqual(["bravo"]);
	});
});

describe("chart cards", () => {
	it("hands the picked status back from the legend and the chart", () => {
		const onPick = vi.fn();
		render(
			<HostsByStatusChart
				postures={{ CRITICAL: 1, HEALTHY: 2 }}
				onPick={onPick}
			/>,
		);
		expect(screen.getByTestId("chart-doughnut")).toHaveTextContent(
			"Critical|Healthy",
		);
		const legend = screen.getByRole("list", { name: "Hosts by status" });
		fireEvent.click(within(legend).getByRole("button", { name: /Healthy/ }));
		expect(onPick).toHaveBeenLastCalledWith("HEALTHY");
		charts.last.doughnut.options.onClick({}, [{ index: 0 }]);
		expect(onPick).toHaveBeenLastCalledWith("CRITICAL");
	});

	it("says so when there is nothing to chart", () => {
		inRouter(
			<>
				<HostsByStatusChart postures={{}} onPick={() => {}} />
				<OpenEventsBySeverityChart breakdown={[]} />
				<OpenEventsByTypeChart breakdown={[]} />
				<RiskByHostChart hosts={[HOSTS[2]]} />
			</>,
		);
		expect(screen.getByText("No watched hosts yet")).toBeInTheDocument();
		expect(screen.getAllByText("No open events")).toHaveLength(2);
		expect(
			screen.getByText("No host has a risk score above 0"),
		).toBeInTheDocument();
		expect(screen.queryByTestId("chart-bar")).toBeNull();
	});

	it("stacks event types by severity", () => {
		render(<OpenEventsByTypeChart breakdown={BREAKDOWN} />);
		const { data } = charts.last.bar;
		expect(data.labels).toEqual([
			"Password guessing",
			"New open port",
			"zz_future",
		]);
		const crit = data.datasets.find((d) => d.label === "Critical");
		expect(crit.data).toEqual([2, 0, 0]);
	});

	it("opens a host's Security tab from the risk chart", () => {
		inRouter(<RiskByHostChart hosts={HOSTS} />);
		expect(screen.getByTestId("chart-bar")).toHaveTextContent(
			"bravo|alpha|echo",
		);
		act(() => charts.last.bar.options.onClick({}, [{ index: 1 }]));
		expect(`${location.pathname}${location.search}`).toBe(
			"/hosts/a?tab=security",
		);
		const list = screen.getByRole("list", { name: "Highest risk scores" });
		fireEvent.click(within(list).getByRole("button", { name: /bravo/ }));
		expect(location.pathname).toBe("/hosts/b");
	});
});

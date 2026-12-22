import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { fireEvent, render, screen, within } from "@testing-library/react";
import { MemoryRouter, useLocation } from "react-router-dom";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { securitySummaryKey } from "../../components/security/SecurityInsights";
import Security from "../../pages/Security";
import { securityAPI } from "../../utils/api";

const auth = vi.hoisted(() => ({ manage: true, settings: true }));
vi.mock("../../contexts/AuthContext", () => ({
	useAuth: () => ({
		canManageHosts: () => auth.manage,
		canManageSettings: () => auth.settings,
	}),
}));
vi.mock("../../contexts/ThemeContext", () => ({
	useTheme: () => ({ isDark: false }),
}));
// Chart.js needs a canvas; the stub shows what each chart was given.
vi.mock("react-chartjs-2", () => {
	const stub = (kind) => (props) => (
		<div data-testid={`chart-${kind}`}>{props.data.labels.join("|")}</div>
	);
	return { Bar: stub("bar"), Doughnut: stub("doughnut") };
});
vi.mock("../../components/security/HostHealthCard", () => ({
	HostHealthCard: () => <div>host health stub</div>,
}));
vi.mock("../../components/security/SecurityAsk", () => ({
	default: () => <div>ask stub</div>,
}));
vi.mock("../../components/security/PatchPriorityCard", () => ({
	FleetPatchPriorityCard: () => <div>patch priority stub</div>,
}));
vi.mock("../../components/security/AiInsights", () => ({
	SecurityAiCard: ({ canManage }) => (
		<div>ai stub {canManage ? "manage" : "view"}</div>
	),
}));
vi.mock("../../components/security/GlobalSecuritySettings", () => ({
	GlobalSecuritySettings: () => <div>global settings stub</div>,
}));
vi.mock("../../components/security/BulkHostSettings", () => ({
	default: ({ canManage }) => (
		<div>bulk settings stub {canManage ? "manage" : "view"}</div>
	),
}));
vi.mock("../../contexts/ToastContext", () => ({
	useToast: () => ({ success: vi.fn(), error: vi.fn(), warning: vi.fn() }),
}));
vi.mock("../../utils/api", async (importOriginal) => {
	const actual = await importOriginal();
	return {
		...actual,
		securityAPI: { getSummary: vi.fn(), checkNow: vi.fn() },
	};
});

const host = (over) => ({
	posture: "HEALTHY",
	risk_score: 0,
	coverage_ok: 4,
	coverage_total: 4,
	open_events: 0,
	critical_events: 0,
	last_report_at: new Date().toISOString(),
	check_now_supported: true,
	agent_online: true,
	...over,
});

const SUMMARY = {
	total_hosts: 6,
	enabled_hosts: 4,
	postures: { CRITICAL: 1, LOW: 1, STALE: 1, HEALTHY: 1 },
	coverage_ok: 12,
	coverage_total: 16,
	open_events: 5,
	critical_events: 2,
	open_breakdown: [
		{ type: "brute_force", severity: "critical", events: 2 },
		{ type: "new_listener", severity: "warning", events: 2 },
		{ type: "brute_force", severity: "warning", events: 1 },
	],
	incidents: [],
	attackers: [],
	events: [],
	trend: [],
	hosts: [
		host({ host_id: "h-low", name: "web-low", posture: "LOW", risk_score: 9 }),
		host({
			host_id: "h-crit",
			name: "db-crit",
			posture: "CRITICAL",
			risk_score: 88,
			open_events: 5,
			critical_events: 2,
		}),
		host({
			host_id: "h-stale",
			name: "app-stale",
			posture: "STALE",
			risk_score: null,
			coverage_ok: 0,
			last_report_at: null,
			agent_online: false,
		}),
		host({
			host_id: "h-old",
			name: "edge-old",
			check_now_supported: false,
			agent_online: true,
		}),
	],
};

let queryClient;
let location;
function LocationSpy() {
	location = useLocation();
	return null;
}
// The host table tests open the Hosts tab; the tab tests pass their own.
const renderPage = (path = "/security?tab=hosts") => {
	queryClient = new QueryClient({
		defaultOptions: { queries: { retry: false } },
	});
	return render(
		<QueryClientProvider client={queryClient}>
			<MemoryRouter initialEntries={[path]}>
				<Security />
				<LocationSpy />
			</MemoryRouter>
		</QueryClientProvider>,
	);
};
const tabParam = () => new URLSearchParams(location.search).get("tab");

const table = async () => (await screen.findAllByRole("table"))[0];
// Host names in the order the table shows them.
const order = (t) =>
	within(t)
		.getAllByRole("row")
		.slice(1)
		.map((r) => within(r).getAllByRole("link")[0].textContent);

beforeEach(() => {
	vi.clearAllMocks();
	auth.manage = true;
	auth.settings = true;
	securityAPI.getSummary.mockResolvedValue({ data: SUMMARY });
});

describe("Security page", () => {
	// Not reporting ranks above low risk: a silent host needs a look first.
	it("shows the totals and every watched host, worst first", async () => {
		renderPage();
		const t = await table();
		expect(screen.getByText("Watched hosts (4)")).toBeInTheDocument();
		expect(order(t)).toEqual(["db-crit", "app-stale", "web-low", "edge-old"]);
		expect(securityAPI.getSummary).toHaveBeenCalledWith(30);
	});

	it("uses the same cached summary as Insights", async () => {
		renderPage();
		await table();
		expect(queryClient.getQueryData(securitySummaryKey(30))).toEqual(SUMMARY);
	});

	it("says whether check now can reach each agent", async () => {
		renderPage();
		const t = await table();
		const row = (name) => within(t).getByText(name).closest("tr");
		expect(
			within(row("edge-old")).getByText("Agent update needed"),
		).toHaveAttribute("title", "To use check now, update the PatchMon agent.");
		expect(within(row("db-crit")).getByText("Online")).toBeInTheDocument();
		expect(within(row("app-stale")).getByText("Offline")).toBeInTheDocument();
	});

	it("sorts from the column headers", async () => {
		renderPage();
		const t = await table();
		const risk = within(t).getByRole("button", { name: /risk score/i });
		fireEvent.click(risk);
		expect(risk.closest("th")).toHaveAttribute("aria-sort", "descending");
		expect(order(t).slice(0, 2)).toEqual(["db-crit", "web-low"]);
		fireEvent.click(risk);
		expect(risk.closest("th")).toHaveAttribute("aria-sort", "ascending");
		expect(order(t).slice(0, 2)).toEqual(["edge-old", "web-low"]);
		expect(order(t).at(-1)).toBe("app-stale");

		fireEvent.click(within(t).getByRole("button", { name: /^host/i }));
		expect(order(t)).toEqual(["app-stale", "db-crit", "edge-old", "web-low"]);
	});

	it("filters by status and by text", async () => {
		renderPage();
		await table();
		const status = screen.getByLabelText("Status");
		fireEvent.change(status, { target: { value: "attention" } });
		expect(order(await table())).toEqual(["db-crit"]);
		expect(screen.getByText("Showing 1 of 4 hosts.")).toBeInTheDocument();

		fireEvent.change(status, { target: { value: "" } });
		fireEvent.change(screen.getByLabelText("Search"), {
			target: { value: "EDGE" },
		});
		expect(order(await table())).toEqual(["edge-old"]);

		fireEvent.change(screen.getByLabelText("Search"), {
			target: { value: "nothing-like-this" },
		});
		expect(
			screen.getByText("No hosts match these filters."),
		).toBeInTheDocument();
	});

	it("checks only the selected hosts and lists what happened to each", async () => {
		securityAPI.checkNow.mockResolvedValue({
			data: {
				queued: 1,
				already_queued: 0,
				offline: 0,
				failed: 0,
				unsupported: 1,
				skipped: [],
				results: [
					{ host_id: "h-crit", host_name: "db-crit", status: "queued" },
					{ host_id: "h-old", host_name: "edge-old", status: "unsupported" },
				],
			},
		});
		renderPage();
		await table();
		expect(
			screen.getByRole("button", { name: "Check selected now" }),
		).toBeDisabled();
		fireEvent.click(screen.getByLabelText("Select db-crit"));
		fireEvent.click(screen.getByLabelText("Select edge-old"));
		expect(screen.getByText("2 selected.")).toBeInTheDocument();
		fireEvent.click(
			screen.getByRole("button", { name: "Check 2 selected now" }),
		);

		const results = await screen.findByRole("list", {
			name: "Check now results",
		});
		expect(securityAPI.checkNow).toHaveBeenCalledWith(["h-crit", "h-old"]);
		expect(
			within(results).getByText("Asked to check now (1)"),
		).toBeInTheDocument();
		expect(
			within(results).getByText(
				"Agent too old to check now: update the PatchMon agent (1)",
			),
		).toBeInTheDocument();
		expect(
			within(results).getByRole("link", { name: "edge-old" }),
		).toHaveAttribute("href", "/hosts/h-old?tab=security");

		fireEvent.click(screen.getByRole("button", { name: "Hide" }));
		expect(
			screen.queryByRole("list", { name: "Check now results" }),
		).toBeNull();
	});

	it("selects every host shown, and only those", async () => {
		renderPage();
		await table();
		fireEvent.change(screen.getByLabelText("Status"), {
			target: { value: "attention" },
		});
		fireEvent.click(screen.getByLabelText("Select all hosts shown"));
		expect(screen.getByText(/1 selected\./)).toBeInTheDocument();
		fireEvent.change(screen.getByLabelText("Status"), {
			target: { value: "" },
		});
		const all = screen.getByLabelText("Select all hosts shown");
		expect(all).not.toBeChecked();
		expect(all.indeterminate).toBe(true);
		fireEvent.click(all);
		expect(screen.getByText("4 selected.")).toBeInTheDocument();
		fireEvent.click(all);
		expect(screen.queryByText(/selected\./)).toBeNull();
	});

	it("shows no selection or check now to someone who cannot manage hosts", async () => {
		auth.manage = false;
		renderPage();
		await table();
		expect(screen.queryAllByRole("checkbox")).toHaveLength(0);
		for (const name of [/selected now/i, "Check all now"]) {
			expect(screen.queryByRole("button", { name })).toBeNull();
		}
	});

	it("explains how to start when no host is watched", async () => {
		securityAPI.getSummary.mockResolvedValue({
			data: { ...SUMMARY, enabled_hosts: 0, postures: {}, hosts: [] },
		});
		renderPage();
		expect(
			await screen.findByText(
				"The security watchdog is not on for any host yet",
			),
		).toBeInTheDocument();
		expect(screen.queryByRole("table")).toBeNull();
	});

	it("offers to try again when the summary fails", async () => {
		securityAPI.getSummary.mockRejectedValueOnce(new Error("boom"));
		renderPage();
		expect(
			await screen.findByText(/Could not load security status/),
		).toBeInTheDocument();
		fireEvent.click(screen.getByRole("button", { name: "Try again" }));
		await table();
	});
});

describe("Security page tabs", () => {
	it("opens on the overview with a chart for each breakdown", async () => {
		renderPage("/security");
		const status = await screen.findByRole("list", { name: "Hosts by status" });
		expect(tabParam()).toBe(null);
		expect(screen.getByText("4 of 6")).toBeInTheDocument();
		expect(screen.getByText("12 of 16")).toBeInTheDocument();
		expect(
			within(status)
				.getAllByRole("button")
				.map((b) => b.textContent),
		).toEqual(["Critical1", "No recent report1", "Low risk1", "Healthy1"]);
		const sev = screen.getByRole("list", { name: "Open events by severity" });
		expect(within(sev).getByText("Critical").parentElement).toHaveTextContent(
			"Critical2",
		);
		expect(within(sev).getByText("Warning").parentElement).toHaveTextContent(
			"Warning3",
		);
		const types = screen.getByRole("list", { name: "Open events by type" });
		expect(
			within(types)
				.getAllByRole("listitem")
				.map((l) => l.textContent),
		).toEqual(["Password guessing: 3", "New open port: 2"]);
		const risk = screen.getByRole("list", { name: "Highest risk scores" });
		expect(
			within(risk)
				.getAllByRole("button")
				.map((b) => b.textContent),
		).toEqual(["db-crit: 88 / 100", "web-low: 9 / 100"]);
		expect(
			screen.getByText("Trend across all watched hosts"),
		).toBeInTheDocument();
		expect(screen.getByText("host health stub")).toBeInTheDocument();
		expect(screen.queryByText("Watched hosts (4)")).toBeNull();
	});

	it("opens the host list filtered to a status picked on the chart", async () => {
		renderPage("/security");
		const status = await screen.findByRole("list", { name: "Hosts by status" });
		fireEvent.click(within(status).getByRole("button", { name: /Critical/ }));
		expect(tabParam()).toBe("hosts");
		expect(order(await table())).toEqual(["db-crit"]);
		expect(screen.getByLabelText("Status")).toHaveValue("CRITICAL");
		expect(screen.getByText("Showing 1 of 4 hosts.")).toBeInTheDocument();
	});

	it("changes the trend range and asks for that range", async () => {
		renderPage("/security?tab=overview");
		await screen.findByText("Trend across all watched hosts");
		fireEvent.click(screen.getByRole("button", { name: "7 days" }));
		await vi.waitFor(() =>
			expect(securityAPI.getSummary).toHaveBeenCalledWith(7),
		);
		expect(screen.getByRole("button", { name: "7 days" })).toHaveAttribute(
			"aria-pressed",
			"true",
		);
	});

	it("switches tabs and keeps the tab in the address", async () => {
		renderPage("/security");
		await screen.findByRole("list", { name: "Hosts by status" });
		fireEvent.click(screen.getByRole("button", { name: "Investigate" }));
		expect(tabParam()).toBe("investigate");
		expect(screen.getByText("ask stub")).toBeInTheDocument();
		expect(screen.getByText("patch priority stub")).toBeInTheDocument();
		expect(screen.getByText("ai stub manage")).toBeInTheDocument();
		expect(screen.getByRole("button", { name: "Investigate" })).toHaveAttribute(
			"aria-current",
			"page",
		);

		fireEvent.click(screen.getByRole("button", { name: "Settings" }));
		expect(tabParam()).toBe("settings");
		expect(screen.getByText("bulk settings stub manage")).toBeInTheDocument();
		expect(screen.getByText("global settings stub")).toBeInTheDocument();
	});

	it("opens the overview for a tab it does not know", async () => {
		renderPage("/security?tab=nope");
		expect(
			await screen.findByRole("list", { name: "Hosts by status" }),
		).toBeInTheDocument();
	});

	it("shows the settings for every host only with settings access", async () => {
		auth.manage = false;
		auth.settings = false;
		renderPage("/security?tab=settings");
		expect(
			await screen.findByText("bulk settings stub view"),
		).toBeInTheDocument();
		expect(screen.queryByText("global settings stub")).toBeNull();
		expect(screen.queryByText("Settings for every host")).toBeNull();
	});

	it("keeps settings and investigate working when the summary fails", async () => {
		securityAPI.getSummary.mockRejectedValue(new Error("boom"));
		renderPage("/security?tab=settings");
		expect(
			await screen.findByText("bulk settings stub manage"),
		).toBeInTheDocument();
		fireEvent.click(screen.getByRole("button", { name: "Investigate" }));
		expect(screen.getByText("ask stub")).toBeInTheDocument();
	});

	it("points to the settings tab when no host is watched", async () => {
		securityAPI.getSummary.mockResolvedValue({
			data: { ...SUMMARY, enabled_hosts: 0, postures: {}, hosts: [] },
		});
		renderPage("/security");
		await screen.findByText("The security watchdog is not on for any host yet");
		fireEvent.click(screen.getByRole("button", { name: "Settings tab" }));
		expect(tabParam()).toBe("settings");
		expect(screen.getByText("bulk settings stub manage")).toBeInTheDocument();
	});
});

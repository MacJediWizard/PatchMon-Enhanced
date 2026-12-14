import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { fireEvent, render, screen, within } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { securitySummaryKey } from "../../components/security/SecurityInsights";
import Security from "../../pages/Security";
import { securityAPI } from "../../utils/api";

const auth = vi.hoisted(() => ({ manage: true }));
vi.mock("../../contexts/AuthContext", () => ({
	useAuth: () => ({ canManageHosts: () => auth.manage }),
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
const renderPage = () => {
	queryClient = new QueryClient({
		defaultOptions: { queries: { retry: false } },
	});
	return render(
		<QueryClientProvider client={queryClient}>
			<MemoryRouter initialEntries={["/security"]}>
				<Security />
			</MemoryRouter>
		</QueryClientProvider>,
	);
};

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
	securityAPI.getSummary.mockResolvedValue({ data: SUMMARY });
});

describe("Security page", () => {
	// Not reporting ranks above low risk: a silent host needs a look first.
	it("shows the totals and every watched host, worst first", async () => {
		renderPage();
		const t = await table();
		expect(screen.getByText("4 of 6")).toBeInTheDocument();
		expect(screen.getByText("12 of 16")).toBeInTheDocument();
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

/**
 * Reporting > Insights and the Security Watchdog dashboard card: the security
 * watchdog across every host.
 */

import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { beforeEach, describe, expect, it, vi } from "vitest";
import SecurityInsights from "../../components/security/SecurityInsights";
import SecurityPostureCard from "../../components/security/SecurityPostureCard";

global.ResizeObserver = vi.fn().mockImplementation(() => ({
	observe: vi.fn(),
	unobserve: vi.fn(),
	disconnect: vi.fn(),
}));

vi.mock("../../utils/api", async (importOriginal) => ({
	...(await importOriginal()),
	securityAPI: { getSummary: vi.fn() },
}));

import { securityAPI } from "../../utils/api";

const now = new Date().toISOString();

function host(over) {
	return {
		risk_score: null,
		sample_count: 0,
		coverage_ok: 0,
		coverage_total: 4,
		open_events: 0,
		critical_events: 0,
		last_report_at: now,
		...over,
	};
}

function summary(over = {}) {
	return {
		total_hosts: 5,
		enabled_hosts: 3,
		postures: { HIGH: 1, STALE: 1, WAITING: 1 },
		coverage_ok: 4,
		coverage_total: 12,
		open_events: 4,
		critical_events: 1,
		hosts: [
			host({
				host_id: "h-high",
				name: "web-1",
				posture: "HIGH",
				risk_score: 70,
				coverage_ok: 4,
				open_events: 4,
				critical_events: 1,
			}),
			host({
				host_id: "h-stale",
				name: "db-1",
				posture: "STALE",
				risk_score: 0,
			}),
			host({
				host_id: "h-wait",
				name: "",
				posture: "WAITING",
				last_report_at: null,
			}),
		],
		events: [
			{
				id: "ev-1",
				host_id: "h-high",
				host_name: "web-1",
				type: "tmp_exec",
				severity: "critical",
				evidence: { path: "/tmp/x.sh" },
				first_seen: now,
				last_seen: now,
				count: 3,
				acceptable: false,
			},
		],
		trend: [],
		incidents: [],
		attackers: [],
		days: 30,
		bucket: "day",
		...over,
	};
}

function renderWith(node) {
	const queryClient = new QueryClient({
		defaultOptions: { queries: { retry: false } },
	});
	return render(
		<QueryClientProvider client={queryClient}>
			<MemoryRouter>{node}</MemoryRouter>
		</QueryClientProvider>,
	);
}

describe("SecurityInsights", () => {
	beforeEach(() => {
		vi.clearAllMocks();
		securityAPI.getSummary.mockResolvedValue({ data: summary() });
	});

	it("shows totals, statuses and hosts without rounding anything up", async () => {
		renderWith(<SecurityInsights />);
		expect(await screen.findByText("3 of 5")).toBeInTheDocument();
		expect(screen.getByText("4 of 12")).toBeInTheDocument();
		expect(
			screen.getByText(
				"33%. Hosts without a recent report count as not working.",
			),
		).toBeInTheDocument();
		// One host needs a look; the stale and waiting ones are called out, not hidden.
		expect(screen.getByText("2 more not reporting")).toBeInTheDocument();

		const breakdown = screen.getByRole("list", { name: "Hosts by status" });
		expect(breakdown).toHaveTextContent("High risk");
		expect(breakdown).toHaveTextContent("No recent report");
		expect(breakdown).toHaveTextContent("Waiting for first report");
		expect(breakdown).not.toHaveTextContent("Healthy");

		// Host table first, then the same host in the events list.
		expect(screen.getAllByRole("link", { name: "web-1" })[0]).toHaveAttribute(
			"href",
			"/hosts/h-high?tab=security",
		);
		// A host with no name falls back to its id.
		expect(screen.getByRole("link", { name: "h-wait" })).toBeInTheDocument();
		expect(screen.getByText("70 / 100")).toBeInTheDocument();
		// A stale host's old score of 0 is not shown as a score.
		expect(screen.queryByText("0 / 100")).not.toBeInTheDocument();
		expect(screen.getByText("Never")).toBeInTheDocument();
		expect(screen.getByText("(1 critical)")).toBeInTheDocument();
	});

	it("lists open events with their host and says when the list is cut short", async () => {
		renderWith(<SecurityInsights />);
		expect(await screen.findByText("/tmp/x.sh was run")).toBeInTheDocument();
		expect(screen.getByText("Open events (4)")).toBeInTheDocument();
		expect(
			screen.getByText(/Showing the 1 most important of 4 open events/),
		).toBeInTheDocument();
		expect(screen.getAllByRole("link", { name: "web-1" })).toHaveLength(2);
	});

	it("lists problems shared by several hosts and addresses attacking several hosts", async () => {
		securityAPI.getSummary.mockResolvedValue({
			data: summary({
				incidents: [
					{
						id: "inc-1",
						kind: "tmp_program",
						indicator: "abc123",
						host_ids: ["h-high", "h-stale"],
						host_names: ["web-1", ""],
						event_count: 2,
						first_seen: now,
						last_seen: now,
						status: "open",
						resolved_at: null,
					},
					{
						id: "inc-2",
						kind: "config_change",
						indicator: "/etc/ssh/sshd_config@def",
						host_ids: ["h-high", "h-stale"],
						host_names: ["web-1", "db-1"],
						event_count: 2,
						first_seen: now,
						last_seen: now,
						status: "resolved",
						resolved_at: now,
					},
				],
				attackers: [
					{
						ip: "203.0.113.7",
						host_ids: ["h-high", "h-stale", "h-wait"],
						host_names: ["web-1", "db-1", "app-1"],
						failures: 42,
						first_seen: now,
						last_seen: now,
					},
				],
			}),
		});
		renderWith(<SecurityInsights />);
		expect(
			await screen.findByText(
				"The same program ran from a temp folder on 2 hosts",
			),
		).toBeInTheDocument();
		expect(screen.getByText(/sha256\) abc123/)).toBeInTheDocument();
		// A config change shows the file, not the internal path@hash key.
		expect(
			screen.getByText("/etc/ssh/sshd_config changed the same way on 2 hosts"),
		).toBeInTheDocument();
		expect(screen.getByText("Open")).toBeInTheDocument();
		expect(screen.getByText("Closed")).toBeInTheDocument();
		// A host with no name falls back to its id, and still links.
		expect(screen.getByRole("link", { name: "h-stale" })).toHaveAttribute(
			"href",
			"/hosts/h-stale?tab=security",
		);

		expect(screen.getByText("203.0.113.7")).toBeInTheDocument();
		expect(screen.getByText(/42 failed logins on/)).toBeInTheDocument();
		expect(screen.getByRole("link", { name: "app-1" })).toHaveAttribute(
			"href",
			"/hosts/h-wait?tab=security",
		);
	});

	it("says when nothing is shared across hosts", async () => {
		renderWith(<SecurityInsights />);
		expect(
			await screen.findByText(
				"Nothing seen on more than one host at once in this range.",
			),
		).toBeInTheDocument();
		expect(
			screen.getByText(
				"No address failed logins on 3 or more hosts in the last 24 hours.",
			),
		).toBeInTheDocument();
	});

	it("asks for the chosen range", async () => {
		renderWith(<SecurityInsights />);
		await screen.findByText("3 of 5");
		expect(securityAPI.getSummary).toHaveBeenLastCalledWith(30);
		expect(screen.getByRole("button", { name: "30 days" })).toHaveAttribute(
			"aria-pressed",
			"true",
		);
		fireEvent.click(screen.getByRole("button", { name: "7 days" }));
		await waitFor(() =>
			expect(securityAPI.getSummary).toHaveBeenLastCalledWith(7),
		);
		expect(screen.getByRole("button", { name: "7 days" })).toHaveAttribute(
			"aria-pressed",
			"true",
		);
	});

	it("explains how to start when no host has the watchdog on", async () => {
		securityAPI.getSummary.mockResolvedValue({
			data: summary({
				enabled_hosts: 0,
				postures: {},
				hosts: [],
				events: [],
				coverage_ok: 0,
				coverage_total: 0,
				open_events: 0,
				critical_events: 0,
			}),
		});
		renderWith(<SecurityInsights />);
		expect(
			await screen.findByText(
				"The security watchdog is not on for any host yet",
			),
		).toBeInTheDocument();
	});

	it("shows an error with a retry", async () => {
		securityAPI.getSummary.mockRejectedValue(
			Object.assign(new Error("boom"), {
				response: { data: { error: "Failed to load security summary" } },
			}),
		);
		renderWith(<SecurityInsights />);
		expect(
			await screen.findByText(/Failed to load security summary/),
		).toBeInTheDocument();
		expect(screen.getByText("Try again")).toBeInTheDocument();
	});
});

describe("SecurityPostureCard", () => {
	beforeEach(() => {
		vi.clearAllMocks();
		securityAPI.getSummary.mockResolvedValue({ data: summary() });
	});

	it("shows how many hosts need a look and links to Insights", async () => {
		renderWith(<SecurityPostureCard />);
		expect(
			await screen.findByText(/of 3 watched hosts need a look/),
		).toBeInTheDocument();
		expect(screen.getByText("High risk: 1")).toBeInTheDocument();
		expect(screen.getByText("No recent report: 1")).toBeInTheDocument();
		expect(screen.getByText("Waiting for first report: 1")).toBeInTheDocument();
		expect(screen.getByText("4 of 12")).toBeInTheDocument();
		expect(screen.getByText("4 (1 critical)")).toBeInTheDocument();
		expect(screen.getByRole("link", { name: "Open Insights" })).toHaveAttribute(
			"href",
			"/reporting?tab=insights",
		);
		expect(securityAPI.getSummary).toHaveBeenCalledWith(30);
	});

	it("says when no host has the watchdog on", async () => {
		securityAPI.getSummary.mockResolvedValue({
			data: summary({ enabled_hosts: 0, postures: {}, hosts: [] }),
		});
		renderWith(<SecurityPostureCard />);
		expect(
			await screen.findByText(/Not turned on for any host yet/),
		).toBeInTheDocument();
	});
});

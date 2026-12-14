import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen } from "@testing-library/react";
import { MemoryRouter, Route, Routes } from "react-router-dom";
import { beforeEach, describe, expect, it, vi } from "vitest";
import ControlDetail from "../../pages/compliance/ControlDetail";
import { complianceAPI } from "../../utils/complianceApi";

vi.mock("../../utils/complianceApi", () => ({
	complianceAPI: { getFrameworkControl: vi.fn() },
}));

const control = {
	id: "AC-2(1)",
	ref_ids: ["AC-2(1)"],
	title: "Automated System Account Management",
	family: "AC",
	status: "failing",
	rules_mapped: 3,
	rules_with_results: 2,
	hosts_failing: 1,
	hosts_review: 0,
	hosts_passing: 1,
	hosts_assessed: 2,
	hosts_in_scope: 3,
};

const response = {
	framework_id: "nist_800_53_r5",
	control,
	rules: [
		{
			rule_id: "r-1",
			rule_ref:
				"xccdf_org.ssgproject.content_rule_account_disable_post_pw_expiration",
			title: "Set Account Expiration Following Inactivity",
			severity: "medium",
			status: "failing",
			matched_refs: ["AC-2(1)"],
			hosts_failing: 1,
			hosts_review: 0,
			hosts_passing: 1,
		},
		{
			rule_id: null,
			rule_ref: "xccdf_org.ssgproject.content_rule_unscanned",
			title: "Unscanned rule",
			severity: "low",
			status: "not_assessed",
			matched_refs: ["AC-2(1)"],
			hosts_failing: 0,
			hosts_review: 0,
			hosts_passing: 0,
		},
	],
	hosts: [
		{
			host_id: "h-1",
			hostname: "web01",
			friendly_name: "Web 1",
			status: "failing",
			rules_failing: 1,
			rules_passing: 0,
			last_scan_at: new Date().toISOString(),
		},
		{
			host_id: "h-2",
			hostname: "db01",
			friendly_name: null,
			status: "not_assessed",
			rules_failing: 0,
			rules_passing: 0,
			last_scan_at: null,
		},
	],
};

const show = (entry) =>
	render(
		<QueryClientProvider
			client={
				new QueryClient({ defaultOptions: { queries: { retry: false } } })
			}
		>
			<MemoryRouter initialEntries={[entry]}>
				<Routes>
					<Route
						path="/compliance/frameworks/:frameworkId/controls/:controlId"
						element={<ControlDetail />}
					/>
				</Routes>
			</MemoryRouter>
		</QueryClientProvider>,
	);

describe("ControlDetail", () => {
	beforeEach(() => {
		vi.clearAllMocks();
		complianceAPI.getFrameworkControl.mockResolvedValue(response);
	});

	it("decodes the control id from the URL and passes host_id", async () => {
		show(
			"/compliance/frameworks/nist_800_53_r5/controls/AC-2%281%29?host_id=h-1",
		);
		expect(
			await screen.findByText("Automated System Account Management"),
		).toBeInTheDocument();
		expect(complianceAPI.getFrameworkControl).toHaveBeenCalledWith(
			"nist_800_53_r5",
			"AC-2(1)",
			{ host_id: "h-1" },
		);
		expect(
			screen.getByRole("link", { name: /Back to framework/ }),
		).toHaveAttribute(
			"href",
			"/compliance/frameworks/nist_800_53_r5?host_id=h-1",
		);
	});

	it("links rules with an id and hosts to their pages", async () => {
		show("/compliance/frameworks/nist_800_53_r5/controls/AC-2(1)");
		await screen.findByText("Automated System Account Management");
		expect(
			screen.getByRole("link", {
				name: "Set Account Expiration Following Inactivity",
			}),
		).toHaveAttribute("href", "/compliance/rules/r-1");
		expect(
			screen.queryByRole("link", { name: "Unscanned rule" }),
		).not.toBeInTheDocument();
		expect(screen.getByText("Unscanned rule")).toBeInTheDocument();
		expect(screen.getByRole("link", { name: "Web 1" })).toHaveAttribute(
			"href",
			"/compliance/hosts/h-1",
		);
		expect(screen.getByRole("link", { name: "db01" })).toHaveAttribute(
			"href",
			"/compliance/hosts/h-2",
		);
		expect(screen.getByText("Never")).toBeInTheDocument();
		expect(document.body.textContent).not.toMatch(/compliant/i);
	});

	it("explains a control with no automated check", async () => {
		complianceAPI.getFrameworkControl.mockResolvedValue({
			framework_id: "cmmc_l2",
			control: {
				...control,
				id: "PE.L2-3.10.1",
				status: "no_automated_check",
				rules_mapped: 0,
			},
			rules: [],
			hosts: [],
		});
		show("/compliance/frameworks/cmmc_l2/controls/PE.L2-3.10.1");
		expect(
			await screen.findByText(/No automated check maps to this control/),
		).toBeInTheDocument();
		expect(screen.getByText("Manual / no automated check")).toBeInTheDocument();
	});

	it("shows watchdog evidence beside the scan verdict", async () => {
		complianceAPI.getFrameworkControl.mockResolvedValue({
			...response,
			control: {
				...control,
				id: "AC-7",
				watchdog: { signals: 1, open: 1, total: 3 },
			},
			watchdog: {
				window_days: 30,
				since: "2026-11-14T00:00:00Z",
				watched_hosts: 2,
				signals: [
					{
						kind: "event",
						code: "brute_force",
						label: "Brute force",
						refs: ["AC-7"],
						open: 1,
						total: 3,
						last_seen: new Date().toISOString(),
						hosts: [
							{
								host_id: "h 1",
								friendly_name: "Web 1",
								hostname: "web01",
								open: 1,
								total: 2,
							},
							{
								host_id: "h-2",
								friendly_name: "",
								hostname: "db01",
								open: 0,
								total: 1,
							},
						],
					},
					{
						kind: "factor",
						code: "COVERAGE_GAP",
						label: "Coverage gap",
						refs: ["AC-7"],
						open: 0,
						total: 0,
						last_seen: null,
						hosts: [],
					},
				],
			},
		});
		show("/compliance/frameworks/nist_800_53_r5/controls/AC-7");
		expect(
			await screen.findByText("Watchdog evidence (1 of 2 signals)"),
		).toBeInTheDocument();
		expect(screen.getByText(/2 watched hosts/)).toBeInTheDocument();
		expect(screen.getByText(/last 30 days/)).toBeInTheDocument();
		expect(screen.getByText("Brute force")).toBeInTheDocument();
		expect(screen.getByText("1 open")).toBeInTheDocument();
		expect(screen.getByText(/3 in window/)).toBeInTheDocument();
		expect(screen.getByText("None")).toBeInTheDocument();
		expect(screen.getByText("risk factor COVERAGE_GAP")).toBeInTheDocument();
		expect(
			screen.getByRole("link", { name: "Web 1 (1 open)" }),
		).toHaveAttribute("href", "/hosts/h%201?tab=security");
		expect(
			screen
				.getAllByRole("link", { name: "db01" })
				.map((a) => a.getAttribute("href")),
		).toContain("/hosts/h-2?tab=security");
		// The scan verdict is untouched.
		expect(screen.getAllByText("Failing").length).toBeGreaterThan(0);
	});

	it("says when no host is watched", async () => {
		complianceAPI.getFrameworkControl.mockResolvedValue({
			...response,
			watchdog: { window_days: 30, watched_hosts: 0, signals: [] },
		});
		show("/compliance/frameworks/nist_800_53_r5/controls/AC-2(1)");
		expect(
			await screen.findByText(/No host has the security watchdog turned on/),
		).toBeInTheDocument();
	});

	it("has no watchdog panel when the control maps to no signal", async () => {
		show("/compliance/frameworks/nist_800_53_r5/controls/AC-2(1)");
		await screen.findByText("Automated System Account Management");
		expect(screen.queryByText(/Watchdog evidence/)).not.toBeInTheDocument();
	});

	it("shows not found for an unknown control", async () => {
		complianceAPI.getFrameworkControl.mockRejectedValue({
			response: { status: 404 },
		});
		show("/compliance/frameworks/cmmc_l2/controls/nope");
		expect(await screen.findByText("Control not found")).toBeInTheDocument();
	});
});

import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { MemoryRouter, Route, Routes, useLocation } from "react-router-dom";
import { beforeEach, describe, expect, it, vi } from "vitest";
import FrameworkDetail, {
	controlPath,
	groupControls,
} from "../../pages/compliance/FrameworkDetail";
import { complianceAPI } from "../../utils/complianceApi";
import { frameworkDetail } from "./fixtures";

vi.mock("../../utils/complianceApi", () => ({
	complianceAPI: { getFramework: vi.fn() },
}));

function LocationProbe() {
	const loc = useLocation();
	return <div data-testid="location">{`${loc.pathname}${loc.search}`}</div>;
}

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
						path="/compliance/frameworks/:frameworkId"
						element={
							<>
								<FrameworkDetail />
								<LocationProbe />
							</>
						}
					/>
				</Routes>
			</MemoryRouter>
		</QueryClientProvider>,
	);

const location = () => screen.getByTestId("location").textContent;

describe("FrameworkDetail", () => {
	beforeEach(() => {
		vi.clearAllMocks();
		complianceAPI.getFramework.mockResolvedValue(frameworkDetail);
	});

	it("reads the status filter from the URL and sends it to the API", async () => {
		show("/compliance/frameworks/cmmc_l2?status=failing");
		await screen.findByText("CMMC 2.0 Level 2");
		expect(complianceAPI.getFramework).toHaveBeenCalledWith("cmmc_l2", {
			status: "failing",
		});
		expect(screen.getByLabelText("Status filter")).toHaveValue("failing");
	});

	it("round-trips the status and family filters through the URL", async () => {
		show("/compliance/frameworks/cmmc_l2");
		await screen.findByText("CMMC 2.0 Level 2");
		expect(complianceAPI.getFramework).toHaveBeenLastCalledWith("cmmc_l2", {});

		fireEvent.change(screen.getByLabelText("Status filter"), {
			target: { value: "passing" },
		});
		await waitFor(() =>
			expect(location()).toBe("/compliance/frameworks/cmmc_l2?status=passing"),
		);
		await waitFor(() =>
			expect(complianceAPI.getFramework).toHaveBeenLastCalledWith("cmmc_l2", {
				status: "passing",
			}),
		);

		fireEvent.change(screen.getByLabelText("Family filter"), {
			target: { value: "IA" },
		});
		await waitFor(() =>
			expect(location()).toBe(
				"/compliance/frameworks/cmmc_l2?status=passing&family=IA",
			),
		);
		await waitFor(() =>
			expect(complianceAPI.getFramework).toHaveBeenLastCalledWith("cmmc_l2", {
				status: "passing",
				family: "IA",
			}),
		);

		fireEvent.click(screen.getByRole("button", { name: /Clear filters/ }));
		await waitFor(() =>
			expect(location()).toBe("/compliance/frameworks/cmmc_l2"),
		);
	});

	it("legend entries toggle the status filter", async () => {
		show("/compliance/frameworks/cmmc_l2");
		await screen.findByText("CMMC 2.0 Level 2");
		const failing = screen.getByRole("button", { name: /^Failing\s*12$/ });
		fireEvent.click(failing);
		await waitFor(() =>
			expect(location()).toBe("/compliance/frameworks/cmmc_l2?status=failing"),
		);
		fireEvent.click(screen.getByRole("button", { name: /^Failing\s*12$/ }));
		await waitFor(() =>
			expect(location()).toBe("/compliance/frameworks/cmmc_l2"),
		);
	});

	it("ignores an unknown status in the URL", async () => {
		show("/compliance/frameworks/cmmc_l2?status=compliant");
		await screen.findByText("CMMC 2.0 Level 2");
		expect(complianceAPI.getFramework).toHaveBeenCalledWith("cmmc_l2", {});
		expect(screen.getByLabelText("Status filter")).toHaveValue("");
	});

	it("keeps host_id and links controls with it", async () => {
		show("/compliance/frameworks/cmmc_l2?host_id=h1&status=failing");
		await screen.findByText("CMMC 2.0 Level 2");
		expect(complianceAPI.getFramework).toHaveBeenCalledWith("cmmc_l2", {
			host_id: "h1",
			status: "failing",
		});
		// Filters are active, so every family starts expanded.
		expect(screen.getByRole("link", { name: "AC.L2-3.1.1" })).toHaveAttribute(
			"href",
			"/compliance/frameworks/cmmc_l2/controls/AC.L2-3.1.1?host_id=h1",
		);
		expect(screen.getByText("Showing one host")).toBeInTheDocument();
		fireEvent.click(screen.getByRole("button", { name: "Show all hosts" }));
		await waitFor(() =>
			expect(location()).toBe("/compliance/frameworks/cmmc_l2?status=failing"),
		);
	});

	it("groups controls into collapsible families with labelled badges", async () => {
		show("/compliance/frameworks/cmmc_l2");
		await screen.findByText("CMMC 2.0 Level 2");
		const ac = screen.getByRole("button", { name: /AC · Access Control/ });
		expect(ac).toHaveAttribute("aria-expanded", "false");
		expect(screen.queryByText("AC.L2-3.1.1")).not.toBeInTheDocument();

		fireEvent.click(ac);
		expect(ac).toHaveAttribute("aria-expanded", "true");
		expect(screen.getByText("AC.L2-3.1.1")).toBeInTheDocument();

		fireEvent.click(screen.getByRole("button", { name: "Expand all" }));
		expect(screen.getByText("partial host coverage")).toBeInTheDocument();
		expect(screen.getAllByText("Automated checks pass").length).toBeGreaterThan(
			1,
		);
		expect(document.body.textContent).not.toMatch(/compliant/i);
	});

	it("badges controls with watchdog findings", async () => {
		const [ac, ia] = frameworkDetail.controls;
		complianceAPI.getFramework.mockResolvedValue({
			...frameworkDetail,
			watchdog: { window_days: 30, watched_hosts: 2 },
			controls: [
				{ ...ac, watchdog: { signals: 3, open: 2, total: 5 } },
				{ ...ia, watchdog: { signals: 1, open: 0, total: 1 } },
			],
		});
		show("/compliance/frameworks/cmmc_l2?status=failing");
		expect(
			await screen.findByText("2 open watchdog findings"),
		).toBeInTheDocument();
		expect(screen.getByText("1 recent watchdog finding")).toBeInTheDocument();
	});

	it("shows no badge for a control without findings", async () => {
		const [ac] = frameworkDetail.controls;
		complianceAPI.getFramework.mockResolvedValue({
			...frameworkDetail,
			controls: [{ ...ac, watchdog: { signals: 3, open: 0, total: 0 } }],
		});
		show("/compliance/frameworks/cmmc_l2?status=failing");
		await screen.findByText("AC.L2-3.1.1");
		expect(screen.queryByText(/watchdog finding/)).not.toBeInTheDocument();
	});

	it("shows not found for an unknown framework", async () => {
		complianceAPI.getFramework.mockRejectedValue({ response: { status: 404 } });
		show("/compliance/frameworks/nope");
		expect(await screen.findByText("Framework not found")).toBeInTheDocument();
	});

	it("encodes control ids in links", () => {
		expect(controlPath("nist_800_53_r5", "AC-2(1)")).toBe(
			"/compliance/frameworks/nist_800_53_r5/controls/AC-2(1)",
		);
		expect(controlPath("x", "a/b", "h 1")).toBe(
			"/compliance/frameworks/x/controls/a%2Fb?host_id=h%201",
		);
	});

	it("puts controls with an unlisted family in a trailing group", () => {
		const groups = groupControls(
			[
				{ id: "AC", name: "Access Control" },
				{ id: "AU", name: "Audit" },
			],
			[
				{ id: "1", family: "AC" },
				{ id: "2", family: "" },
				{ id: "3", family: "AC" },
			],
		);
		expect(groups.map((g) => [g.id, g.controls.map((c) => c.id)])).toEqual([
			["AC", ["1", "3"]],
			["__other__", ["2"]],
		]);
	});
});

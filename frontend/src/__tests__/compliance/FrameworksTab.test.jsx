import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { beforeEach, describe, expect, it, vi } from "vitest";
import FrameworksTab, {
	frameworkHeadline,
} from "../../components/compliance/FrameworksTab";
import { complianceAPI } from "../../utils/complianceApi";
import { cmmcL2, frameworkList } from "./fixtures";

vi.mock("../../utils/complianceApi", () => ({
	complianceAPI: { getFrameworks: vi.fn() },
}));

const show = () =>
	render(
		<QueryClientProvider
			client={
				new QueryClient({ defaultOptions: { queries: { retry: false } } })
			}
		>
			<MemoryRouter>
				<FrameworksTab />
			</MemoryRouter>
		</QueryClientProvider>,
	);

describe("FrameworksTab", () => {
	beforeEach(() => vi.clearAllMocks());

	it("renders a card per framework with its status bar and headline", async () => {
		complianceAPI.getFrameworks.mockResolvedValue(frameworkList());
		show();

		expect(await screen.findByText("CMMC 2.0 Level 2")).toBeInTheDocument();
		expect(
			screen.getByText(
				"35 of 110 controls have automated evidence · 12 failing",
			),
		).toBeInTheDocument();

		const bars = screen.getAllByRole("img");
		expect(bars).toHaveLength(2);
		expect(bars[0]).toHaveAttribute(
			"aria-label",
			"Failing: 12, Needs review: 3, Automated checks pass: 20, Not assessed: 9, Manual / no automated check: 66",
		);
		const segments = bars[0].querySelectorAll("[data-status]");
		expect([...segments].map((s) => s.dataset.status)).toEqual([
			"failing",
			"review",
			"passing",
			"not_assessed",
			"no_automated_check",
		]);
		expect(segments[0].style.width).toBe(`${(12 / 110) * 100}%`);

		expect(screen.getByText("CMMC 2.0 Level 2").closest("a")).toHaveAttribute(
			"href",
			"/compliance/frameworks/cmmc_l2",
		);
		expect(
			screen.getByText(/Passing checks are evidence, not certification/),
		).toBeInTheDocument();
		expect(
			screen.getByText("Coverage is limited to the checks Docker Bench ran."),
		).toBeInTheDocument();
		expect(screen.getByText("4 unmapped rules")).toBeInTheDocument();
		expect(screen.queryByRole("status")).not.toBeInTheDocument();
		expect(complianceAPI.getFrameworks).toHaveBeenCalledWith();
	});

	it("never uses the word compliant", async () => {
		complianceAPI.getFrameworks.mockResolvedValue(frameworkList("building"));
		const { container } = show();
		await screen.findByText("CMMC 2.0 Level 2");
		expect(container.textContent).not.toMatch(/compliant/i);
		for (const el of container.querySelectorAll("[aria-label],[title]")) {
			expect(el.getAttribute("aria-label") || "").not.toMatch(/compliant/i);
			expect(el.getAttribute("title") || "").not.toMatch(/compliant/i);
		}
	});

	it("shows the building banner while the index is not ready", async () => {
		complianceAPI.getFrameworks.mockResolvedValue(frameworkList("building"));
		show();
		expect(await screen.findByRole("status")).toHaveTextContent(
			"Building framework index…",
		);
	});

	it("explains an unavailable index", async () => {
		complianceAPI.getFrameworks.mockResolvedValue(frameworkList("unavailable"));
		show();
		expect(await screen.findByRole("status")).toHaveTextContent(
			"no SCAP Security Guide content",
		);
	});

	it("shows an error with retry when the request fails", async () => {
		complianceAPI.getFrameworks.mockRejectedValue({
			response: { data: { error: "boom" } },
		});
		show();
		expect(
			await screen.findByText("Failed to load frameworks: boom"),
		).toBeInTheDocument();
		expect(screen.getByRole("button", { name: "Retry" })).toBeInTheDocument();
	});

	it("headline counts only controls with automated results", () => {
		expect(frameworkHeadline(cmmcL2)).toBe(
			"35 of 110 controls have automated evidence · 12 failing",
		);
		expect(frameworkHeadline({})).toBe(
			"0 of 0 controls have automated evidence · 0 failing",
		);
	});
});

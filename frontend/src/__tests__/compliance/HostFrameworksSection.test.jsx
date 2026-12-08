import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen, waitFor } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { HostFrameworksSection } from "../../pages/compliance/HostDetail";
import { complianceAPI } from "../../utils/complianceApi";
import { frameworkList } from "./fixtures";

vi.mock("../../utils/complianceApi", () => ({
	complianceAPI: { getFrameworks: vi.fn() },
}));
vi.mock("../../utils/api", () => ({ dashboardAPI: {} }));
vi.mock("../../contexts/AuthContext", () => ({ useAuth: () => ({}) }));
vi.mock("../../contexts/ToastContext", () => ({ useToast: () => ({}) }));

const show = () =>
	render(
		<QueryClientProvider client={new QueryClient()}>
			<MemoryRouter>
				<HostFrameworksSection hostId="h-1" />
			</MemoryRouter>
		</QueryClientProvider>,
	);

describe("HostFrameworksSection", () => {
	beforeEach(() => vi.clearAllMocks());

	it("lists each framework's failing and passing counts for the host", async () => {
		complianceAPI.getFrameworks.mockResolvedValue(frameworkList());
		show();
		const link = await screen.findByRole("link", { name: /CMMC 2.0 Level 2/ });
		expect(link).toHaveAttribute(
			"href",
			"/compliance/frameworks/cmmc_l2?host_id=h-1",
		);
		expect(link).toHaveTextContent("12 failing · 20 passing · 35 of 110");
		expect(complianceAPI.getFrameworks).toHaveBeenCalledWith({
			host_id: "h-1",
		});
	});

	it("renders nothing when the request fails", async () => {
		complianceAPI.getFrameworks.mockRejectedValue({
			response: { status: 403 },
		});
		const { container } = show();
		await waitFor(() => expect(complianceAPI.getFrameworks).toHaveBeenCalled());
		await waitFor(() => expect(container).toBeEmptyDOMElement());
	});
});

/**
 * Host health card: the seven host health checks and what each finds, for
 * every host (Reporting > Insights) or one host (host Security tab).
 */

import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { HostHealthCard } from "../../components/security/HostHealthCard";

vi.mock("../../utils/api", async (importOriginal) => ({
	...(await importOriginal()),
	hostHealthAPI: { getReport: vi.fn() },
}));

import { hostHealthAPI } from "../../utils/api";

function check(over = {}) {
	return {
		alert_type: "host_reboot_overdue",
		label: "Reboot overdue",
		enabled: true,
		threshold: 7,
		findings: [],
		...over,
	};
}

const rebootFinding = {
	ref: "reboot:h1",
	host_id: "h1",
	host_name: "web-01",
	title: "Reboot overdue on web-01",
	message: "web-01 has needed a reboot for 9 days, since 2026-11-27.",
};

function renderCard(props = {}) {
	const queryClient = new QueryClient({
		defaultOptions: { queries: { retry: false } },
	});
	return render(
		<QueryClientProvider client={queryClient}>
			<MemoryRouter>
				<HostHealthCard {...props} />
			</MemoryRouter>
		</QueryClientProvider>,
	);
}

describe("HostHealthCard", () => {
	beforeEach(() => {
		vi.clearAllMocks();
	});

	it("lists every check with its rule, and expands findings with host links", async () => {
		hostHealthAPI.getReport.mockResolvedValue({
			data: {
				checks: [
					check({ findings: [rebootFinding] }),
					check({
						alert_type: "host_disk_filling",
						label: "Disk filling up",
						threshold: 14,
					}),
				],
			},
		});
		renderCard();

		expect(await screen.findByText("Reboot overdue")).toBeInTheDocument();
		expect(hostHealthAPI.getReport).toHaveBeenCalledWith(undefined);
		expect(screen.getByText("Host health")).toBeInTheDocument();
		expect(
			screen.getByText("A host has needed a reboot for more than 7 days."),
		).toBeInTheDocument();
		expect(
			screen.getByText(
				"At the current rate, a disk will be full within 14 days.",
			),
		).toBeInTheDocument();
		expect(screen.getAllByText("1 problem")).toHaveLength(2);
		expect(screen.getByText("OK")).toBeInTheDocument();

		// Findings stay hidden until the check is opened.
		expect(screen.queryByText(rebootFinding.message)).not.toBeInTheDocument();
		fireEvent.click(screen.getByText("Reboot overdue"));
		expect(screen.getByText(rebootFinding.message)).toBeInTheDocument();
		expect(screen.getByRole("link", { name: "web-01" })).toHaveAttribute(
			"href",
			"/hosts/h1?tab=security",
		);
	});

	it("asks for one host and leaves out host links", async () => {
		hostHealthAPI.getReport.mockResolvedValue({
			data: { checks: [check({ findings: [rebootFinding] })] },
		});
		renderCard({ hostId: "h1" });

		expect(
			await screen.findByText("Health checks for this host"),
		).toBeInTheDocument();
		expect(hostHealthAPI.getReport).toHaveBeenCalledWith("h1");
		fireEvent.click(await screen.findByText("Reboot overdue"));
		expect(screen.getByText(rebootFinding.message)).toBeInTheDocument();
		expect(screen.queryByRole("link")).not.toBeInTheDocument();
	});

	it("marks checks whose alert is off and says where to turn them on", async () => {
		hostHealthAPI.getReport.mockResolvedValue({
			data: { checks: [check({ enabled: false })] },
		});
		renderCard();

		expect(await screen.findByText("Alert off")).toBeInTheDocument();
		expect(screen.getByText("No problems")).toBeInTheDocument();
		expect(screen.getByText(/Reporting > Alert Lifecycle/)).toBeInTheDocument();
	});

	it("shows the error when the report fails", async () => {
		hostHealthAPI.getReport.mockRejectedValue(new Error("boom"));
		renderCard();
		await waitFor(() =>
			expect(screen.getByText(/Could not load/)).toBeInTheDocument(),
		);
	});
});

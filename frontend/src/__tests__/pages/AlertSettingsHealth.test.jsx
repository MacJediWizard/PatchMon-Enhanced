/**
 * Settings > Alert Lifecycle: the host health checks' thresholds and the
 * "Enable recommended health checks" button.
 */

import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { ConfirmProvider } from "../../contexts/ConfirmContext";
import { ToastProvider } from "../../contexts/ToastContext";
import { AlertSettings } from "../../pages/settings/AlertSettings";

vi.mock("../../utils/api", async (importOriginal) => ({
	...(await importOriginal()),
	settingsAPI: { get: vi.fn(), update: vi.fn() },
	alertsAPI: { getAlertConfig: vi.fn(), bulkUpdateAlertConfig: vi.fn() },
	adminUsersAPI: { listForAssignment: vi.fn(), list: vi.fn() },
}));

import { adminUsersAPI, alertsAPI, settingsAPI } from "../../utils/api";

function config(alertType, over = {}) {
	return {
		id: alertType,
		alert_type: alertType,
		is_enabled: false,
		default_severity: "warning",
		category: "host",
		auto_assign_enabled: false,
		notification_enabled: true,
		cleanup_resolved_only: true,
		escalation_enabled: false,
		metadata: { threshold: 7 },
		...over,
	};
}

function renderPage() {
	const queryClient = new QueryClient({
		defaultOptions: { queries: { retry: false } },
	});
	return render(
		<QueryClientProvider client={queryClient}>
			<MemoryRouter>
				<ToastProvider>
					<ConfirmProvider>
						<AlertSettings />
					</ConfirmProvider>
				</ToastProvider>
			</MemoryRouter>
		</QueryClientProvider>,
	);
}

describe("AlertSettings host health checks", () => {
	beforeEach(() => {
		vi.clearAllMocks();
		settingsAPI.get.mockResolvedValue({ data: { alerts_enabled: true } });
		adminUsersAPI.listForAssignment.mockResolvedValue({ data: [] });
		alertsAPI.bulkUpdateAlertConfig.mockResolvedValue({ data: {} });
	});

	it("turns on the recommended checks only, and saves them with Apply", async () => {
		alertsAPI.getAlertConfig.mockResolvedValue({
			data: {
				data: [
					config("host_reboot_overdue", { category: "patching" }),
					config("host_group_drift", {
						default_severity: "informational",
						metadata: { threshold: 5 },
					}),
				],
			},
		});
		renderPage();

		fireEvent.click(
			await screen.findByRole("button", {
				name: /Enable recommended health checks/,
			}),
		);
		// The reboot check is now on, so its threshold shows with its unit.
		const reboot = await screen.findByPlaceholderText("7");
		expect(reboot).toHaveValue(7);
		expect(reboot.parentElement).toHaveTextContent("days");
		expect(
			screen.queryByRole("button", {
				name: /Enable recommended health checks/,
			}),
		).not.toBeInTheDocument();

		fireEvent.click(screen.getByRole("button", { name: /Apply/ }));
		await waitFor(() =>
			expect(alertsAPI.bulkUpdateAlertConfig).toHaveBeenCalled(),
		);
		const sent = alertsAPI.bulkUpdateAlertConfig.mock.calls[0][0];
		const byType = Object.fromEntries(sent.map((c) => [c.alert_type, c]));
		expect(byType.host_reboot_overdue.is_enabled).toBe(true);
		// Group drift is informational and stays off.
		expect(byType.host_group_drift.is_enabled).toBe(false);
	});

	it("hides the button when the recommended checks are already on", async () => {
		alertsAPI.getAlertConfig.mockResolvedValue({
			data: {
				data: [
					config("host_disk_filling", {
						is_enabled: true,
						metadata: { threshold: 14 },
					}),
				],
			},
		});
		renderPage();

		expect(await screen.findByText("Disk filling up")).toBeInTheDocument();
		const disk = screen.getByPlaceholderText("14");
		expect(disk).toHaveValue(14);
		expect(disk.parentElement).toHaveTextContent("days");
		expect(
			screen.queryByRole("button", {
				name: /Enable recommended health checks/,
			}),
		).not.toBeInTheDocument();
	});
});

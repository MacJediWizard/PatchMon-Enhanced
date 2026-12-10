/**
 * Settings > Agent: the config change capture switch.
 */

import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import AgentUpdatesTab from "../../components/settings/AgentUpdatesTab";

vi.mock("../../utils/api", async (importOriginal) => ({
	...(await importOriginal()),
	settingsAPI: {
		get: vi.fn(),
		getServerUrl: vi.fn(),
		update: vi.fn(),
	},
}));

import { settingsAPI } from "../../utils/api";

function renderTab() {
	const queryClient = new QueryClient({
		defaultOptions: { queries: { retry: false }, mutations: { retry: false } },
	});
	return render(
		<QueryClientProvider client={queryClient}>
			<AgentUpdatesTab />
		</QueryClientProvider>,
	);
}

describe("AgentUpdatesTab", () => {
	beforeEach(() => {
		vi.clearAllMocks();
		settingsAPI.getServerUrl.mockResolvedValue({
			data: { server_url: "https://pm.example.test" },
		});
		settingsAPI.update.mockResolvedValue({ data: { success: true } });
	});

	it("config diff capture toggle saves", async () => {
		settingsAPI.get.mockResolvedValue({
			data: {
				update_interval: 60,
				auto_update: false,
				package_cache_refresh_mode: "always",
				package_cache_refresh_max_age: 60,
				apt_disable_retries: true,
			},
		});
		renderTab();
		const toggle = await screen.findByRole("switch", {
			name: "Capture config file changes",
		});
		// Missing from older servers: on, like the column default.
		expect(toggle).toHaveAttribute("aria-checked", "true");
		expect(
			screen.getByText(/password files are never read/),
		).toBeInTheDocument();
		expect(
			screen.getByText(
				/visible to every user who can view hosts and to API tokens/,
			),
		).toBeInTheDocument();
		fireEvent.click(toggle);
		expect(toggle).toHaveAttribute("aria-checked", "false");
		fireEvent.click(screen.getByRole("button", { name: /Save/ }));
		await waitFor(() => expect(settingsAPI.update).toHaveBeenCalled());
		expect(settingsAPI.update.mock.calls[0][0]).toMatchObject({
			securityConfigDiffsEnabled: false,
		});
	});

	it("shows capture off when the server says so", async () => {
		settingsAPI.get.mockResolvedValue({
			data: { update_interval: 60, security_config_diffs_enabled: false },
		});
		renderTab();
		const toggle = await screen.findByRole("switch", {
			name: "Capture config file changes",
		});
		await waitFor(() =>
			expect(toggle).toHaveAttribute("aria-checked", "false"),
		);
	});
});

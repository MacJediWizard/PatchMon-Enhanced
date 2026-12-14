/**
 * Settings > Security watchdog: the extra config files every host watches.
 */
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { ToastProvider } from "../../contexts/ToastContext";
import SecuritySettings from "../../pages/settings/SecuritySettings";

vi.mock("../../utils/api", async (importOriginal) => ({
	...(await importOriginal()),
	securityAPI: {
		getExtraPaths: vi.fn(),
		updateExtraPaths: vi.fn(),
		getTuning: vi.fn(),
		updateTuning: vi.fn(),
	},
}));

import { securityAPI } from "../../utils/api";

const TUNING = {
	ewma_alpha: 0.02,
	anomaly_sigmas: 3,
	band_elevated: 16,
	band_high: 40,
	band_critical: 70,
	risk_fire: 16,
	risk_clear: 12,
	interval_s: 300,
	history_days: 7,
	history_max: 500,
	peer_ip_storage: "full",
};

function renderPage() {
	const queryClient = new QueryClient({
		defaultOptions: { queries: { retry: false }, mutations: { retry: false } },
	});
	return render(
		<QueryClientProvider client={queryClient}>
			<ToastProvider>
				<SecuritySettings />
			</ToastProvider>
		</QueryClientProvider>,
	);
}

describe("SecuritySettings", () => {
	beforeEach(() => {
		vi.clearAllMocks();
		securityAPI.getExtraPaths.mockResolvedValue({
			data: { paths: ["/etc/myapp/app.conf"] },
		});
		securityAPI.getTuning.mockResolvedValue({ data: TUNING });
	});

	it("loads the global list and saves a checked, sorted list", async () => {
		securityAPI.updateExtraPaths.mockResolvedValue({
			data: { paths: ["/etc/myapp/app.conf", "/var/www/site/.htaccess"] },
		});
		renderPage();
		const box = await screen.findByLabelText(
			"Extra files watched on every host",
		);
		expect(box).toHaveValue("/etc/myapp/app.conf");
		fireEvent.change(box, {
			target: { value: "/var/www/site/.htaccess\n/etc/myapp/app.conf" },
		});
		fireEvent.click(screen.getByRole("button", { name: "Save paths" }));
		await waitFor(() =>
			expect(securityAPI.updateExtraPaths).toHaveBeenCalledWith([
				"/etc/myapp/app.conf",
				"/var/www/site/.htaccess",
			]),
		);
	});

	it("will not send a path the server would refuse", async () => {
		renderPage();
		const box = await screen.findByLabelText(
			"Extra files watched on every host",
		);
		fireEvent.change(box, { target: { value: "/etc/*/x.conf" } });
		expect(
			screen.getByText(/a wildcard is allowed only in the file name/),
		).toBeInTheDocument();
		expect(screen.getByRole("button", { name: "Save paths" })).toBeDisabled();
		expect(securityAPI.updateExtraPaths).not.toHaveBeenCalled();
	});

	it("shows why the server did not save", async () => {
		securityAPI.updateExtraPaths.mockRejectedValue(
			Object.assign(new Error("conflict"), {
				response: {
					status: 409,
					data: { error: "security settings are missing" },
				},
			}),
		);
		renderPage();
		const box = await screen.findByLabelText(
			"Extra files watched on every host",
		);
		fireEvent.change(box, { target: { value: "/etc/other.conf" } });
		fireEvent.click(screen.getByRole("button", { name: "Save paths" }));
		expect(await screen.findByRole("alert")).toHaveTextContent(
			"Not saved: security settings are missing",
		);
	});

	it("says when the list cannot be loaded", async () => {
		securityAPI.getExtraPaths.mockRejectedValue(
			Object.assign(new Error("no"), {
				response: { status: 403, data: { error: "Forbidden" } },
			}),
		);
		renderPage();
		expect(
			await screen.findByText(/Could not load the watched paths: Forbidden/),
		).toBeInTheDocument();
	});

	it("saves edited scoring settings as numbers", async () => {
		securityAPI.updateTuning.mockImplementation((t) =>
			Promise.resolve({ data: t }),
		);
		renderPage();
		const sigmas = await screen.findByLabelText(
			"Unusual after (standard deviations)",
		);
		expect(sigmas).toHaveValue(3);
		const save = screen.getByRole("button", { name: "Save" });
		expect(save).toBeDisabled();
		fireEvent.change(sigmas, { target: { value: "2.5" } });
		fireEvent.change(screen.getByLabelText("Check interval (seconds)"), {
			target: { value: "600" },
		});
		fireEvent.click(save);
		await waitFor(() =>
			expect(securityAPI.updateTuning).toHaveBeenCalledWith({
				...TUNING,
				anomaly_sigmas: 2.5,
				interval_s: 600,
			}),
		);
	});

	it("will not save scoring settings the server would refuse", async () => {
		renderPage();
		const clear = await screen.findByLabelText("Clear alert below score");
		fireEvent.change(clear, { target: { value: "20" } });
		expect(
			screen.getByText("Must be below the alert score"),
		).toBeInTheDocument();
		expect(screen.getByRole("button", { name: "Save" })).toBeDisabled();
	});

	it("fills in the defaults on reset, then saves them", async () => {
		securityAPI.getTuning.mockResolvedValue({
			data: { ...TUNING, band_high: 50, ewma_alpha: 0.1 },
		});
		securityAPI.updateTuning.mockImplementation((t) =>
			Promise.resolve({ data: t }),
		);
		renderPage();
		const high = await screen.findByLabelText("High risk from score");
		expect(high).toHaveValue(50);
		fireEvent.click(screen.getByRole("button", { name: "Reset to defaults" }));
		expect(high).toHaveValue(40);
		expect(securityAPI.updateTuning).not.toHaveBeenCalled();
		fireEvent.click(screen.getByRole("button", { name: "Save" }));
		await waitFor(() =>
			expect(securityAPI.updateTuning).toHaveBeenCalledWith(TUNING),
		);
	});

	it("shows the server's reason when scoring settings are refused", async () => {
		securityAPI.updateTuning.mockRejectedValue(
			Object.assign(new Error("bad"), {
				response: {
					status: 400,
					data: { error: "band_high must be above band_elevated" },
				},
			}),
		);
		renderPage();
		fireEvent.change(await screen.findByLabelText("Alert at score"), {
			target: { value: "30" },
		});
		fireEvent.click(screen.getByRole("button", { name: "Save" }));
		expect(
			await screen.findByText(/band_high must be above band_elevated/),
		).toBeInTheDocument();
	});
});

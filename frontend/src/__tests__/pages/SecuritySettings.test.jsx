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
	},
}));

import { securityAPI } from "../../utils/api";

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
});

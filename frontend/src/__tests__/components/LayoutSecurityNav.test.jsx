import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen, within } from "@testing-library/react";
import { MemoryRouter, Route, Routes } from "react-router-dom";
import { beforeEach, describe, expect, it, vi } from "vitest";
import Layout from "../../components/Layout";

const perms = vi.hoisted(() => ({ hosts: true }));
vi.mock("../../contexts/AuthContext", () => ({
	useAuth: () => ({
		user: { id: "u1", username: "alice", role: "admin" },
		logout: vi.fn(),
		canViewDashboard: () => true,
		canViewHosts: () => perms.hosts,
		canManageHosts: () => perms.hosts,
		canViewPackages: () => true,
		canViewUsers: () => false,
		canManageUsers: () => false,
		canViewReports: () => true,
		canExportData: () => false,
		canManageSettings: () => false,
		hasModule: () => true,
		hasPermission: () => false,
	}),
}));
vi.mock("../../contexts/SettingsContext", () => ({
	useSettings: () => ({ settings: {}, isLoading: false }),
}));
vi.mock("../../contexts/UpdateNotificationContext", () => ({
	useUpdateNotification: () => ({ updateAvailable: false }),
}));
vi.mock("../../contexts/ColorThemeContext", () => ({
	useColorTheme: () => ({ themeConfig: {} }),
}));
vi.mock("../../components/CommunityLinks", () => ({
	useCommunityLinks: () => ({ links: [] }),
}));
vi.mock("../../components/Logo", () => ({ default: () => null }));
vi.mock("../../components/GlobalSearch", () => ({ default: () => null }));
vi.mock("../../components/ReleaseNotesModal", () => ({ default: () => null }));
vi.mock("../../components/DonateModal", () => ({ default: () => null }));
vi.mock("../../utils/api", async (importOriginal) => {
	const actual = await importOriginal();
	const ok = (data) => vi.fn(() => Promise.resolve({ data }));
	return {
		...actual,
		dashboardAPI: {
			getNavigationStats: ok({}),
			getHostCounts: ok({ total: 0 }),
			getWsStatusSummary: ok({}),
		},
		settingsAPI: { getPublic: ok({}) },
		versionAPI: { getCurrent: ok({}) },
		alertsAPI: { getAlertStats: ok({ data: {} }) },
	};
});

const renderAt = (path) =>
	render(
		<QueryClientProvider
			client={
				new QueryClient({ defaultOptions: { queries: { retry: false } } })
			}
		>
			<MemoryRouter initialEntries={[path]}>
				<Routes>
					<Route path="*" element={<Layout />} />
				</Routes>
			</MemoryRouter>
		</QueryClientProvider>,
	);

const securityLinks = () =>
	screen
		.queryAllByRole("link")
		.filter((a) => a.getAttribute("href") === "/security");

beforeEach(() => {
	perms.hosts = true;
	localStorage.clear();
});

describe("Layout Security item", () => {
	it("links to the Security page for someone who can view hosts", () => {
		renderAt("/hosts");
		const links = securityLinks();
		expect(links.length).toBeGreaterThan(0);
		expect(within(links[0]).getByText("Security")).toBeInTheDocument();
	});

	it("is not shown to someone who cannot view hosts", () => {
		perms.hosts = false;
		renderAt("/hosts");
		expect(securityLinks()).toHaveLength(0);
	});

	// Like Hosts, the page gets the wide search bar in place of a title.
	it("gives the page the wide search bar, as on Hosts", () => {
		renderAt("/security");
		expect(screen.queryByRole("heading", { level: 2 })).toBeNull();
	});

	it("titles pages that are not full width", () => {
		renderAt("/users");
		expect(screen.getByRole("heading", { level: 2 })).toBeInTheDocument();
	});
});

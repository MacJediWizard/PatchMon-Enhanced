import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import {
	fireEvent,
	render,
	screen,
	waitFor,
	within,
} from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import Hosts from "../../pages/Hosts";
import { dashboardAPI, userPreferencesAPI } from "../../utils/api";

const { HOSTS } = vi.hoisted(() => {
	const host = (overrides) => ({
		api_id: `api-${overrides.id}`,
		os_type: "Ubuntu",
		os_version: "22.04",
		status: "active",
		host_group_memberships: [],
		updatesCount: 0,
		securityUpdatesCount: 0,
		last_update: new Date().toISOString(),
		agent_version: "2.1.21",
		security_enabled: false,
		security_posture: null,
		security_risk_score: null,
		...overrides,
	});
	// The server already applies the posture rule: a stale or learning host
	// arrives with no score.
	const HOSTS = [
		host({ id: "h-off", friendly_name: "watchdog-off" }),
		host({
			id: "h-low",
			friendly_name: "low-risk",
			security_enabled: true,
			security_posture: "LOW",
			security_risk_score: 8,
		}),
		host({
			id: "h-high",
			friendly_name: "high-risk",
			security_enabled: true,
			security_posture: "HIGH",
			security_risk_score: 61,
		}),
		host({
			id: "h-stale",
			friendly_name: "stale-host",
			security_enabled: true,
			security_posture: "STALE",
		}),
		host({
			id: "h-mid",
			friendly_name: "elevated-host",
			security_enabled: true,
			security_posture: "ELEVATED",
			security_risk_score: 30,
		}),
	];
	return { HOSTS };
});

vi.mock("../../contexts/AuthContext", () => ({
	useAuth: () => ({
		canManageHosts: () => true,
		canManagePatching: () => true,
		hasModule: () => true,
	}),
}));
vi.mock("../../contexts/ToastContext", () => ({
	useToast: () => ({ success: vi.fn(), error: vi.fn(), warning: vi.fn() }),
}));

vi.mock("../../utils/api", async (importOriginal) => {
	const actual = await importOriginal();
	const ok = (data) => vi.fn(() => Promise.resolve({ data }));
	return {
		...actual,
		dashboardAPI: {
			getHosts: ok({ items: HOSTS, total: HOSTS.length, limit: 50, offset: 0 }),
			getHostFilterOptions: ok({ osDistribution: [] }),
			getHostCounts: ok({ total: HOSTS.length }),
			getWsStatusSummary: ok({}),
		},
		hostGroupsAPI: { list: ok([]) },
		settingsAPI: { getPublic: ok({}), get: ok({}), update: ok({}) },
		userPreferencesAPI: { get: ok({}), update: ok({}) },
		alertsAPI: { getAlertConfigByType: ok({ data: {} }) },
		adminHostsAPI: {},
	};
});

const renderHosts = () => {
	const queryClient = new QueryClient({
		defaultOptions: { queries: { retry: false } },
	});
	return render(
		<QueryClientProvider client={queryClient}>
			<MemoryRouter initialEntries={["/hosts"]}>
				<Hosts />
			</MemoryRouter>
		</QueryClientProvider>,
	);
};

const desktopRow = (name) =>
	screen
		.getAllByText(name)
		.map((el) => el.closest("tr"))
		.find(Boolean);

beforeEach(() => {
	localStorage.clear();
	dashboardAPI.getHosts.mockImplementation(() =>
		Promise.resolve({
			data: { items: HOSTS, total: HOSTS.length, limit: 50, offset: 0 },
		}),
	);
	userPreferencesAPI.get.mockImplementation(() =>
		Promise.resolve({ data: {} }),
	);
	vi.stubGlobal(
		"fetch",
		vi.fn(() =>
			Promise.resolve({ ok: true, json: () => Promise.resolve({ data: {} }) }),
		),
	);
});

afterEach(() => {
	vi.unstubAllGlobals();
});

const showSecurity = () =>
	userPreferencesAPI.get.mockImplementation(() =>
		Promise.resolve({
			data: {
				hosts_column_config: [
					{ id: "host", visible: true, order: 1 },
					{ id: "security", visible: true, order: 17 },
				],
			},
		}),
	);

const securityHeader = async () =>
	(await screen.findAllByRole("columnheader", { name: /^security$/i }))[0];

// Friendly names in table order, the ones in the fixture only.
const rowOrder = () => {
	const names = HOSTS.map((h) => h.friendly_name);
	return screen
		.getAllByRole("row")
		.map((r) => names.find((n) => within(r).queryByText(n)))
		.filter(Boolean)
		.filter((n, i, all) => all.indexOf(n) === i);
};

// Each test renders the whole Hosts page, which takes seconds in jsdom: the
// 5 s default timed out when the pre-commit hook ran the Go checks alongside.
describe("Hosts table security column", { timeout: 15000 }, () => {
	it("hides the Security column by default", async () => {
		renderHosts();
		await screen.findAllByText("high-risk");
		expect(
			screen.queryByRole("columnheader", { name: /^security$/i }),
		).toBeNull();
	});

	it("shows status and score, and no score when there is none", async () => {
		showSecurity();
		renderHosts();
		await securityHeader();

		const high = within(desktopRow("high-risk"));
		expect(high.getByText("High risk")).toBeInTheDocument();
		expect(high.getByText("61")).toBeInTheDocument();
		expect(high.getByRole("link", { name: /High risk/ })).toHaveAttribute(
			"href",
			"/hosts/h-high?tab=security",
		);

		const stale = within(desktopRow("stale-host"));
		expect(stale.getByText("No recent report")).toBeInTheDocument();
		expect(stale.queryByTitle(/Risk score/)).toBeNull();

		const off = within(desktopRow("watchdog-off"));
		expect(
			off.getByTitle("The security watchdog is off for this host"),
		).toHaveTextContent("—");
	});

	it("asks the server to sort by risk from the header", async () => {
		showSecurity();
		renderHosts();
		const header = await securityHeader();
		fireEvent.click(within(header).getByRole("button", { name: /security/i }));
		await waitFor(() =>
			expect(dashboardAPI.getHosts).toHaveBeenLastCalledWith(
				expect.objectContaining({ sort: "security_risk" }),
			),
		);
	});

	// An older server sends a bare array and the page sorts it itself.
	it("sorts by risk on the page too, hosts with no score last", async () => {
		showSecurity();
		dashboardAPI.getHosts.mockImplementation(() =>
			Promise.resolve({ data: HOSTS }),
		);
		renderHosts();
		const header = await securityHeader();
		const button = within(header).getByRole("button", { name: /security/i });

		fireEvent.click(button);
		await waitFor(() =>
			expect(rowOrder().slice(0, 3)).toEqual([
				"low-risk",
				"elevated-host",
				"high-risk",
			]),
		);
		expect(rowOrder().slice(3).sort()).toEqual(["stale-host", "watchdog-off"]);

		fireEvent.click(button);
		await waitFor(() =>
			expect(rowOrder().slice(0, 3)).toEqual([
				"high-risk",
				"elevated-host",
				"low-risk",
			]),
		);
		expect(rowOrder().slice(3).sort()).toEqual(["stale-host", "watchdog-off"]);
	});
});

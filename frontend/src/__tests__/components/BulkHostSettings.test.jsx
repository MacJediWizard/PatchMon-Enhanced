/**
 * Watchdog settings for many hosts: filters, and what each change sends.
 */

import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import {
	fireEvent,
	render,
	screen,
	waitFor,
	within,
} from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { beforeEach, describe, expect, it, vi } from "vitest";
import BulkHostSettings, {
	filterSettingsHosts,
	hostSettingsKey,
	recommendedPatch,
	updateText,
} from "../../components/security/BulkHostSettings";
import { securityAPI } from "../../utils/api";

const toast = vi.hoisted(() => ({ success: vi.fn(), error: vi.fn() }));
vi.mock("../../contexts/ToastContext", () => ({ useToast: () => toast }));
vi.mock("../../utils/api", async (importOriginal) => ({
	...(await importOriginal()),
	securityAPI: { listHostSettings: vi.fn(), bulkUpdateSettings: vi.fn() },
}));

const HOSTS = [
	{
		host_id: "h1",
		name: "web-1",
		os_type: "ubuntu",
		enabled: true,
		collectors: ["auth", "listeners"],
		interval_s: null,
		effective_interval_s: 300,
		last_report_at: null,
		agent_online: true,
	},
	{
		host_id: "h2",
		name: "db-1",
		os_type: "freebsd",
		enabled: false,
		collectors: [],
		interval_s: 600,
		effective_interval_s: 600,
		last_report_at: null,
		agent_online: false,
	},
	{
		host_id: "h3",
		name: "mail-1",
		os_type: "debian",
		enabled: false,
		collectors: ["auth"],
		interval_s: null,
		effective_interval_s: 300,
		last_report_at: null,
		agent_online: true,
	},
];
const LIST = {
	hosts: HOSTS,
	available: ["auth", "listeners", "configs"],
	recommended: ["auth", "listeners"],
	global_interval_s: 300,
};

let queryClient;
const renderIt = (canManage = true) => {
	queryClient = new QueryClient({
		defaultOptions: { queries: { retry: false } },
	});
	return render(
		<QueryClientProvider client={queryClient}>
			<MemoryRouter>
				<BulkHostSettings canManage={canManage} />
			</MemoryRouter>
		</QueryClientProvider>,
	);
};
const rows = () =>
	within(screen.getByRole("table"))
		.getAllByRole("link")
		.map((a) => a.textContent);
const sent = () => securityAPI.bulkUpdateSettings.mock.calls.at(-1)[0];
const select = (...names) => {
	for (const n of names) fireEvent.click(screen.getByLabelText(`Select ${n}`));
};

beforeEach(() => {
	vi.clearAllMocks();
	securityAPI.listHostSettings.mockResolvedValue({ data: LIST });
	securityAPI.bulkUpdateSettings.mockResolvedValue({
		data: { updated: [{ host_id: "h2" }], skipped: [] },
	});
});

describe("helpers", () => {
	it("filters by on, off and text", () => {
		const names = (o) => filterSettingsHosts(HOSTS, o).map((h) => h.name);
		expect(names({ state: "on", text: "" })).toEqual(["web-1"]);
		expect(names({ state: "off", text: "" })).toEqual(["db-1", "mail-1"]);
		expect(names({ state: "", text: "BSD" })).toEqual(["db-1"]);
		expect(names({ state: "on", text: "db" })).toEqual([]);
	});

	it("builds the recommended patch and the result text", () => {
		expect(recommendedPatch(["auth", "configs"])).toEqual({
			auth: true,
			configs: true,
		});
		expect(updateText({ updated: [{}], skipped: [] })).toBe(
			"Updated 1 host. Agents pick the change up with their next report.",
		);
		expect(updateText({ updated: [{}, {}], skipped: ["x"] })).toBe(
			"Updated 2 hosts. 1 no longer exist and were skipped. Agents pick the change up with their next report.",
		);
	});
});

describe("BulkHostSettings", () => {
	it("lists every host with its settings", async () => {
		renderIt();
		expect(
			await screen.findByText("Watchdog on each host (1 of 3 on)"),
		).toBeInTheDocument();
		expect(rows()).toEqual(["web-1", "db-1", "mail-1"]);
		const web = screen.getByText("web-1").closest("tr");
		expect(within(web).getByText("2 of 3")).toBeInTheDocument();
		expect(within(web).getByText("(global)")).toBeInTheDocument();
		expect(within(web).getByText("Online")).toBeInTheDocument();
		const db = screen.getByText("db-1").closest("tr");
		expect(within(db).getByText("10 minutes")).toBeInTheDocument();
		expect(within(db).queryByText("(global)")).toBeNull();
		expect(within(db).getByText("Never")).toBeInTheDocument();
		expect(screen.getByRole("link", { name: "db-1" })).toHaveAttribute(
			"href",
			"/hosts/h2?tab=security",
		);
	});

	it("filters the table", async () => {
		renderIt();
		await screen.findByRole("table");
		fireEvent.change(screen.getByLabelText("Watchdog"), {
			target: { value: "off" },
		});
		expect(rows()).toEqual(["db-1", "mail-1"]);
		expect(screen.getByText("Showing 2 of 3 hosts.")).toBeInTheDocument();
		fireEvent.change(screen.getByLabelText("Search"), {
			target: { value: "nope" },
		});
		expect(
			screen.getByText("No hosts match these filters."),
		).toBeInTheDocument();
	});

	it("turns the selected hosts on with the recommended checks", async () => {
		renderIt();
		await screen.findByRole("table");
		const on = screen.getByRole("button", {
			name: "Turn on with recommended checks",
		});
		expect(on).toBeDisabled();
		select("db-1", "mail-1");
		expect(screen.getByText("2 hosts selected")).toBeInTheDocument();
		fireEvent.click(on);
		await waitFor(() =>
			expect(sent()).toEqual({
				host_ids: ["h2", "h3"],
				enabled: true,
				collectors: { auth: true, listeners: true },
			}),
		);
		await waitFor(() =>
			expect(toast.success).toHaveBeenCalledWith(
				"Updated 1 host. Agents pick the change up with their next report.",
			),
		);
	});

	it("selects only the hosts shown", async () => {
		renderIt();
		await screen.findByRole("table");
		fireEvent.change(screen.getByLabelText("Watchdog"), {
			target: { value: "on" },
		});
		fireEvent.click(screen.getByLabelText("Select all hosts shown"));
		fireEvent.change(screen.getByLabelText("Watchdog"), {
			target: { value: "" },
		});
		expect(screen.getByText("1 host selected")).toBeInTheDocument();
		expect(screen.getByLabelText("Select all hosts shown").indeterminate).toBe(
			true,
		);
	});

	it("changes only the checks picked", async () => {
		renderIt();
		await screen.findByRole("table");
		select("web-1");
		fireEvent.click(screen.getByRole("button", { name: "Change checks" }));
		const list = screen.getByRole("list", { name: "Checks to change" });
		const apply = screen.getByRole("button", { name: "Apply 0 changes" });
		expect(apply).toBeDisabled();
		const group = (label) => within(list).getByRole("group", { name: label });
		fireEvent.click(
			within(group("Config file changes")).getByRole("button", { name: "On" }),
		);
		fireEvent.click(
			within(group("Login failures")).getByRole("button", { name: "Off" }),
		);
		fireEvent.click(
			within(group("Listening ports")).getByRole("button", { name: "Off" }),
		);
		fireEvent.click(
			within(group("Listening ports")).getByRole("button", { name: "Leave" }),
		);
		fireEvent.click(screen.getByRole("button", { name: "Apply 2 changes" }));
		await waitFor(() =>
			expect(sent()).toEqual({
				host_ids: ["h1"],
				collectors: { configs: true, auth: false },
			}),
		);
		await waitFor(() =>
			expect(
				screen.queryByRole("list", { name: "Checks to change" }),
			).toBeNull(),
		);
	});

	it("sets a custom interval or goes back to the global one", async () => {
		renderIt();
		await screen.findByRole("table");
		select("db-1");
		fireEvent.click(screen.getByRole("button", { name: "Set interval" }));
		expect(
			screen.getByText(/Use the global default \(every 5 minutes\)/),
		).toBeInTheDocument();
		fireEvent.click(screen.getByRole("button", { name: "Apply interval" }));
		await waitFor(() =>
			expect(sent()).toEqual({ host_ids: ["h2"], interval_s: null }),
		);

		fireEvent.click(
			await screen.findByRole("button", { name: "Set interval" }),
		);
		fireEvent.click(screen.getByLabelText(/Custom/));
		const box = screen.getByLabelText(
			"Seconds between reports for the selected hosts",
		);
		fireEvent.change(box, { target: { value: "5" } });
		expect(
			screen.getByRole("button", { name: "Apply interval" }),
		).toBeDisabled();
		fireEvent.change(box, { target: { value: "900" } });
		fireEvent.click(screen.getByRole("button", { name: "Apply interval" }));
		await waitFor(() =>
			expect(sent()).toEqual({ host_ids: ["h2"], interval_s: 900 }),
		);
	});

	it("asks before turning the watchdog off", async () => {
		renderIt();
		await screen.findByRole("table");
		select("web-1");
		fireEvent.click(screen.getByRole("button", { name: "Turn off" }));
		expect(securityAPI.bulkUpdateSettings).not.toHaveBeenCalled();
		fireEvent.click(screen.getByRole("button", { name: "Turn off on 1 host" }));
		await waitFor(() =>
			expect(sent()).toEqual({ host_ids: ["h1"], enabled: false }),
		);
	});

	it("changes one host from its row", async () => {
		renderIt();
		await screen.findByRole("table");
		fireEvent.click(screen.getByRole("switch", { name: "Watchdog on db-1" }));
		await waitFor(() =>
			expect(sent()).toEqual({
				host_ids: ["h2"],
				enabled: true,
				collectors: { auth: true, listeners: true },
			}),
		);
		// A host that already has checks keeps them.
		fireEvent.click(screen.getByRole("switch", { name: "Watchdog on mail-1" }));
		await waitFor(() =>
			expect(sent()).toEqual({ host_ids: ["h3"], enabled: true }),
		);

		const web = screen.getByText("web-1").closest("tr");
		fireEvent.click(within(web).getByRole("button", { name: /2 of 3/ }));
		const checks = screen.getByRole("list", { name: "Checks on web-1" });
		fireEvent.click(
			within(checks).getByRole("switch", { name: "Listening ports on web-1" }),
		);
		await waitFor(() =>
			expect(sent()).toEqual({
				host_ids: ["h1"],
				collectors: { listeners: false },
			}),
		);
	});

	it("keeps the last check on while the watchdog is on", async () => {
		securityAPI.listHostSettings.mockResolvedValue({
			data: {
				...LIST,
				hosts: [{ ...HOSTS[0], collectors: ["auth"] }, ...HOSTS.slice(1)],
			},
		});
		renderIt();
		await screen.findByRole("table");
		const web = screen.getByText("web-1").closest("tr");
		fireEvent.click(within(web).getByRole("button", { name: /1 of 3/ }));
		const checks = screen.getByRole("list", { name: "Checks on web-1" });
		expect(
			within(checks).getByRole("switch", { name: "Login failures on web-1" }),
		).toBeDisabled();
		expect(
			within(checks).getByRole("switch", { name: "Listening ports on web-1" }),
		).toBeEnabled();
		expect(
			screen.getByText(/The watchdog needs at least one check/),
		).toBeInTheDocument();

		// A host with the watchdog off can switch its last check off.
		const mail = screen.getByText("mail-1").closest("tr");
		fireEvent.click(within(mail).getByRole("button", { name: /1 of 3/ }));
		const mailChecks = screen.getByRole("list", { name: "Checks on mail-1" });
		const auth = within(mailChecks).getByRole("switch", {
			name: "Login failures on mail-1",
		});
		expect(auth).toBeEnabled();
		fireEvent.click(auth);
		await waitFor(() =>
			expect(sent()).toEqual({
				host_ids: ["h3"],
				collectors: { auth: false },
			}),
		);
	});

	it("refreshes the summary and each changed host", async () => {
		renderIt();
		await screen.findByRole("table");
		const spy = vi.spyOn(queryClient, "invalidateQueries");
		select("web-1", "db-1");
		fireEvent.click(screen.getByRole("button", { name: "Turn off" }));
		fireEvent.click(
			screen.getByRole("button", { name: "Turn off on 2 hosts" }),
		);
		await waitFor(() => expect(spy).toHaveBeenCalledTimes(4));
		const keys = spy.mock.calls.map((c) => c[0].queryKey);
		expect(keys).toEqual([
			hostSettingsKey,
			["security-summary"],
			["host-security", "h1"],
			["host-security", "h2"],
		]);
	});

	it("shows why a change was not saved", async () => {
		securityAPI.bulkUpdateSettings.mockRejectedValue({
			response: { data: { error: "host db-1 has no checks on" } },
		});
		renderIt();
		await screen.findByRole("table");
		select("db-1");
		fireEvent.click(screen.getByRole("button", { name: "Turn off" }));
		fireEvent.click(screen.getByRole("button", { name: "Turn off on 1 host" }));
		expect(await screen.findByRole("alert")).toHaveTextContent(
			"Not saved: host db-1 has no checks on",
		);
		expect(toast.success).not.toHaveBeenCalled();
	});

	it("is read-only without can manage hosts", async () => {
		renderIt(false);
		await screen.findByRole("table");
		expect(screen.queryAllByRole("checkbox")).toHaveLength(0);
		expect(
			screen.queryByRole("button", { name: "Turn on with recommended checks" }),
		).toBeNull();
		for (const s of screen.getAllByRole("switch")) expect(s).toBeDisabled();
		fireEvent.click(screen.getByRole("button", { name: /2 of 3/ }));
		for (const s of screen.getAllByRole("switch")) expect(s).toBeDisabled();
	});

	it("offers to try again when the list fails", async () => {
		securityAPI.listHostSettings.mockRejectedValueOnce(new Error("boom"));
		renderIt();
		expect(
			await screen.findByText(/Could not load host settings/),
		).toBeInTheDocument();
		fireEvent.click(screen.getByRole("button", { name: "Try again" }));
		expect(await screen.findByRole("table")).toBeInTheDocument();
	});
});

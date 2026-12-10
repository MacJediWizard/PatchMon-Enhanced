/**
 * Ask a security question: the AI only picks a saved query; nothing runs
 * until Run is pressed, and the picker works with no AI.
 */

import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { beforeEach, describe, expect, it, vi } from "vitest";
import SecurityAsk, {
	ASK_COPY,
	emptyText,
} from "../../components/security/SecurityAsk";

vi.mock("../../utils/api", async (importOriginal) => ({
	...(await importOriginal()),
	securityAPI: {
		askCatalogue: vi.fn(),
		askRun: vi.fn(),
		askInterpret: vi.fn(),
	},
	dashboardAPI: { getHostOptions: vi.fn() },
	hostGroupsAPI: { list: vi.fn() },
}));

import { dashboardAPI, hostGroupsAPI, securityAPI } from "../../utils/api";

const selectors = [
	{ name: "host", label: "Host", kind: "host", required: false },
	{ name: "group", label: "Group", kind: "group", required: false },
	{
		name: "limit",
		label: "Rows",
		kind: "int",
		required: false,
		min: 1,
		max: 200,
		default: 100,
	},
];

const CATALOGUE = [
	{
		id: "listeners_on_port",
		title: "Hosts with a port open",
		group: "Listening ports",
		params: [
			{
				name: "port",
				label: "Port",
				kind: "port",
				required: true,
				min: 1,
				max: 65535,
			},
			{
				name: "scope",
				label: "Address",
				kind: "enum",
				required: false,
				values: ["any", "non_loopback", "loopback"],
				default: "any",
			},
			...selectors,
		],
		columns: [
			{ key: "host", label: "Host", kind: "host" },
			{ key: "port", label: "Port", kind: "int" },
			{ key: "proc", label: "Program", kind: "text" },
		],
	},
	{
		id: "ssh_keys_on_host",
		title: "Known SSH keys on a host",
		group: "SSH keys",
		params: [{ ...selectors[0], required: true }, ...selectors.slice(1)],
		columns: [{ key: "host", label: "Host", kind: "host" }],
	},
	{
		id: "hosts_by_posture",
		title: "Hosts with a given posture",
		group: "Posture",
		// Required with no default: the server omits "default".
		params: [
			{
				name: "posture",
				label: "Posture",
				kind: "enum",
				required: true,
				values: ["HEALTHY", "AT_RISK"],
			},
		],
		columns: [{ key: "host", label: "Host", kind: "host" }],
	},
	{
		id: "events_open",
		title: "Open alerts",
		group: "Alerts",
		params: [],
		columns: [
			{ key: "host", label: "Host", kind: "host" },
			{ key: "event_id", label: "Alert", kind: "link" },
		],
	},
];

function catalogue(aiAvailable) {
	return {
		data: { version: "1", ai_available: aiAvailable, queries: CATALOGUE },
	};
}

function mapped(over = {}) {
	return {
		data: {
			mapped: true,
			cached: false,
			query: {
				query_id: "listeners_on_port",
				params: { port: 22, scope: "non_loopback", limit: 100 },
				words:
					"Hosts listening on port 22 on a non-loopback address, all hosts",
				host_names: {},
				unused_mentions: [],
				...over,
			},
			ai_run: { id: "r1", status: "ok" },
		},
	};
}

function result(over = {}) {
	return {
		data: {
			query_id: "listeners_on_port",
			params: { port: 22 },
			words: "Hosts listening on port 22, all hosts",
			columns: CATALOGUE[0].columns,
			rows: [{ host: "web1", host_id: "h1", port: 22, proc: "sshd" }],
			truncated: false,
			incomplete: false,
			limit: 100,
			hosts_in_scope: 3,
			hosts_checked: 3,
			hosts_without_data: 0,
			...over,
		},
	};
}

function renderAsk(props = {}) {
	const queryClient = new QueryClient({
		defaultOptions: { queries: { retry: false }, mutations: { retry: false } },
	});
	render(
		<QueryClientProvider client={queryClient}>
			<MemoryRouter>
				<SecurityAsk {...props} />
			</MemoryRouter>
		</QueryClientProvider>,
	);
	return queryClient;
}

async function ask(question) {
	const box = await screen.findByLabelText(ASK_COPY.title);
	fireEvent.change(box, { target: { value: question } });
	fireEvent.click(screen.getByRole("button", { name: /Interpret/ }));
}

const httpError = (status, data = {}) =>
	Object.assign(new Error(`status ${status}`), { response: { status, data } });

describe("SecurityAsk", () => {
	beforeEach(() => {
		vi.clearAllMocks();
		securityAPI.askCatalogue.mockResolvedValue(catalogue(true));
		securityAPI.askRun.mockResolvedValue(result());
		dashboardAPI.getHostOptions.mockResolvedValue({
			data: [{ id: "h1", friendly_name: "web1" }],
		});
		hostGroupsAPI.list.mockResolvedValue({
			data: [{ id: "g1", name: "Production" }],
		});
	});

	it("renders picker only when ai is unavailable", async () => {
		securityAPI.askCatalogue.mockResolvedValue(catalogue(false));
		renderAsk();
		expect(await screen.findByText(ASK_COPY.aiOff)).toBeInTheDocument();
		expect(screen.queryByLabelText(ASK_COPY.title)).not.toBeInTheDocument();
		expect(
			screen.queryByRole("button", { name: /Interpret/ }),
		).not.toBeInTheDocument();
		const select = screen.getByLabelText("Saved query");
		fireEvent.change(select, { target: { value: "listeners_on_port" } });
		fireEvent.change(screen.getByLabelText(/Port/), {
			target: { value: "443" },
		});
		fireEvent.click(screen.getByRole("button", { name: /Run/ }));
		await waitFor(() =>
			expect(securityAPI.askRun).toHaveBeenCalledWith({
				query_id: "listeners_on_port",
				params: { port: 443, scope: "any", limit: 100 },
			}),
		);
		expect(securityAPI.askInterpret).not.toHaveBeenCalled();
	});

	it("interpret shows chip and does not run until Run is clicked", async () => {
		securityAPI.askInterpret.mockResolvedValue(mapped());
		renderAsk();
		await ask("which hosts have ssh open?");
		const chip = await screen.findByTestId("ask-chip");
		expect(chip).toHaveTextContent(ASK_COPY.aiPicked);
		expect(chip).toHaveTextContent(
			"Hosts listening on port 22 on a non-loopback address, all hosts",
		);
		expect(chip).toHaveAttribute("title", ASK_COPY.chipTip);
		expect(securityAPI.askInterpret).toHaveBeenCalledWith(
			"which hosts have ssh open?",
			undefined,
		);
		expect(securityAPI.askRun).not.toHaveBeenCalled();
		fireEvent.click(screen.getByRole("button", { name: /Run/ }));
		await waitFor(() =>
			expect(securityAPI.askRun).toHaveBeenCalledWith({
				query_id: "listeners_on_port",
				params: { port: 22, scope: "non_loopback", limit: 100 },
			}),
		);
	});

	it("edited params are sent to run and chip says Your query", async () => {
		securityAPI.askInterpret.mockResolvedValue(mapped());
		securityAPI.askRun.mockResolvedValue(
			result({ words: "Hosts listening on port 2222, all hosts" }),
		);
		renderAsk();
		await ask("which hosts have ssh open?");
		await screen.findByTestId("ask-chip");
		fireEvent.click(screen.getByRole("button", { name: "Change the query" }));
		const port = await screen.findByLabelText(/Port/);
		expect(port).toHaveValue(22);
		fireEvent.change(port, { target: { value: "2222" } });
		fireEvent.click(screen.getByRole("button", { name: /Run/ }));
		await waitFor(() =>
			expect(securityAPI.askRun).toHaveBeenCalledWith({
				query_id: "listeners_on_port",
				params: { port: 2222, scope: "non_loopback", limit: 100 },
			}),
		);
		const chip = await screen.findByTestId("ask-chip");
		expect(chip).toHaveTextContent(ASK_COPY.yourQuery);
		expect(chip).toHaveTextContent("Hosts listening on port 2222, all hosts");
		expect(chip).not.toHaveTextContent(ASK_COPY.aiPicked);
	});

	it("results header uses result words, never the question", async () => {
		securityAPI.askInterpret.mockResolvedValue(mapped());
		renderAsk();
		await ask("zz secret wording of my question");
		await screen.findByTestId("ask-chip");
		fireEvent.click(screen.getByRole("button", { name: /Run/ }));
		expect(
			await screen.findByText(
				"Results for: Hosts listening on port 22, all hosts",
			),
		).toBeInTheDocument();
		expect(screen.getByRole("link", { name: "web1" })).toHaveAttribute(
			"href",
			"/hosts/h1?tab=security",
		);
		expect(
			screen.queryByText(/zz secret wording/, { selector: "h5, p, em" }),
		).not.toBeInTheDocument();
	});

	it("unused mention warning", async () => {
		securityAPI.askInterpret.mockResolvedValue(
			mapped({ unused_mentions: ["web1", "Production"] }),
		);
		renderAsk();
		await ask("is web1 in Production listening on 22");
		expect(
			await screen.findByText(
				"Your question mentioned web1, Production, but this query is not limited to it.",
			),
		).toBeInTheDocument();
	});

	it("not mapped shows fixed message and picker", async () => {
		securityAPI.askInterpret.mockResolvedValue({
			data: {
				mapped: false,
				reason: "not_mapped",
				message: "MODEL TEXT SHOULD NOT SHOW",
				ai_run: { status: "dropped" },
			},
		});
		renderAsk();
		await ask("what is the meaning of life");
		expect(await screen.findByText(ASK_COPY.notMapped)).toBeInTheDocument();
		expect(screen.queryByText("MODEL TEXT SHOULD NOT SHOW")).toBeNull();
		expect(screen.getByLabelText("Saved query")).toBeInTheDocument();
		expect(securityAPI.askRun).not.toHaveBeenCalled();
	});

	it("budget and unavailable messages", async () => {
		securityAPI.askInterpret.mockResolvedValueOnce({
			data: { mapped: false, reason: "budget", ai_run: {} },
		});
		renderAsk();
		await ask("which hosts have ssh open?");
		expect(await screen.findByText(ASK_COPY.budget)).toBeInTheDocument();
		securityAPI.askInterpret.mockResolvedValueOnce({
			data: { mapped: false, reason: "unavailable", ai_run: {} },
		});
		await ask("which hosts have ssh open?");
		expect(await screen.findByText(ASK_COPY.unavailable)).toBeInTheDocument();
		securityAPI.askInterpret.mockRejectedValueOnce(httpError(429));
		await ask("which hosts have ssh open?");
		expect(await screen.findByText(ASK_COPY.rateLimited)).toBeInTheDocument();
	});

	it("409 invalidates catalogue and shows picker", async () => {
		securityAPI.askInterpret.mockRejectedValue(
			httpError(409, { error: "Ask is turned off" }),
		);
		renderAsk();
		await ask("which hosts have ssh open?");
		securityAPI.askCatalogue.mockResolvedValue(catalogue(false));
		await waitFor(() =>
			expect(securityAPI.askCatalogue).toHaveBeenCalledTimes(2),
		);
		expect(await screen.findByText(ASK_COPY.aiOff)).toBeInTheDocument();
		expect(screen.getByLabelText("Saved query")).toBeInTheDocument();
	});

	it("truncated footer, coverage footer and note", async () => {
		securityAPI.askCatalogue.mockResolvedValue(catalogue(false));
		securityAPI.askRun.mockResolvedValue(
			result({
				truncated: true,
				limit: 1,
				hosts_in_scope: 5,
				hosts_checked: 4,
				hosts_without_data: 1,
				note: "Listening ports come from the last report.",
			}),
		);
		renderAsk();
		fireEvent.change(await screen.findByLabelText("Saved query"), {
			target: { value: "listeners_on_port" },
		});
		fireEvent.change(screen.getByLabelText(/Port/), {
			target: { value: "22" },
		});
		fireEvent.click(screen.getByRole("button", { name: /Run/ }));
		expect(
			await screen.findByText(
				"1 row. Showing the first 1. Narrow the question to see the rest.",
			),
		).toBeInTheDocument();
		expect(
			screen.getByText("Checked 4 of 5 hosts; 1 has no recent data."),
		).toBeInTheDocument();
		expect(
			screen.getByText("Listening ports come from the last report."),
		).toBeInTheDocument();
	});

	it("incomplete empty result never says found nothing", async () => {
		securityAPI.askCatalogue.mockResolvedValue(catalogue(false));
		securityAPI.askRun.mockResolvedValue(
			result({ rows: [], incomplete: true }),
		);
		renderAsk();
		fireEvent.change(await screen.findByLabelText("Saved query"), {
			target: { value: "listeners_on_port" },
		});
		fireEvent.change(screen.getByLabelText(/Port/), {
			target: { value: "22" },
		});
		fireEvent.click(screen.getByRole("button", { name: /Run/ }));
		expect(
			await screen.findByText(ASK_COPY.emptyIncomplete),
		).toBeInTheDocument();
		expect(screen.queryByText(/found nothing/)).toBeNull();
		expect(screen.queryByText(/No matches on the/)).toBeNull();
	});

	it("host tab pins host, hides host and group selectors, sends host_id", async () => {
		securityAPI.askInterpret.mockResolvedValue(
			mapped({
				query_id: "ssh_keys_on_host",
				params: { host: "h1", limit: 100 },
				words: "Known SSH keys on web1",
			}),
		);
		renderAsk({ hostId: "h1", compact: true });
		await ask("which keys are here");
		await waitFor(() =>
			expect(securityAPI.askInterpret).toHaveBeenCalledWith(
				"which keys are here",
				"h1",
			),
		);
		await screen.findByTestId("ask-chip");
		fireEvent.click(screen.getByRole("button", { name: "Change the query" }));
		expect(await screen.findByLabelText("Saved query")).toBeInTheDocument();
		expect(screen.queryByLabelText(/^Host/)).toBeNull();
		expect(screen.queryByLabelText(/^Group/)).toBeNull();
		// Every query is offered on the Host tab.
		expect(
			screen.getByRole("option", { name: "Hosts with a port open" }),
		).toBeInTheDocument();
		fireEvent.click(screen.getByRole("button", { name: /Run/ }));
		await waitFor(() =>
			expect(securityAPI.askRun).toHaveBeenCalledWith({
				query_id: "ssh_keys_on_host",
				params: { host: "h1", limit: 100 },
			}),
		);
		expect(dashboardAPI.getHostOptions).not.toHaveBeenCalled();
		expect(hostGroupsAPI.list).not.toHaveBeenCalled();
	});

	it("required enum with no default starts empty and blocks Run until chosen", async () => {
		securityAPI.askCatalogue.mockResolvedValue(catalogue(false));
		renderAsk();
		fireEvent.change(await screen.findByLabelText("Saved query"), {
			target: { value: "hosts_by_posture" },
		});
		const posture = screen.getByLabelText(/Posture/);
		expect(posture).toHaveValue("");
		expect(posture).toBeRequired();
		expect(screen.getByRole("option", { name: "Choose…" })).toBeDisabled();
		fireEvent.click(screen.getByRole("button", { name: /Run/ }));
		expect(securityAPI.askRun).not.toHaveBeenCalled();
		fireEvent.change(posture, { target: { value: "HEALTHY" } });
		fireEvent.click(screen.getByRole("button", { name: /Run/ }));
		await waitFor(() =>
			expect(securityAPI.askRun).toHaveBeenCalledWith({
				query_id: "hosts_by_posture",
				params: { posture: "HEALTHY" },
			}),
		);
	});

	it("required host asks for a host instead of offering All hosts", async () => {
		securityAPI.askCatalogue.mockResolvedValue(catalogue(false));
		renderAsk();
		fireEvent.change(await screen.findByLabelText("Saved query"), {
			target: { value: "ssh_keys_on_host" },
		});
		const host = screen.getByLabelText(/^Host/);
		expect(host).toBeRequired();
		expect(host).toHaveValue("");
		expect(
			screen.getByRole("option", { name: "Choose a host…" }),
		).toBeDisabled();
		expect(screen.queryByRole("option", { name: "All hosts" })).toBeNull();
		fireEvent.click(screen.getByRole("button", { name: /Run/ }));
		expect(securityAPI.askRun).not.toHaveBeenCalled();
	});

	it("a new interpretation clears the last run error", async () => {
		securityAPI.askInterpret.mockResolvedValue(mapped());
		securityAPI.askRun.mockRejectedValue(httpError(504));
		renderAsk();
		await ask("which hosts have ssh open?");
		await screen.findByTestId("ask-chip");
		fireEvent.click(screen.getByRole("button", { name: /Run/ }));
		const err = await screen.findByRole("alert");
		expect(err).toHaveTextContent(ASK_COPY.timeout);
		await ask("which hosts have ssh open on 2222?");
		await waitFor(() => expect(screen.queryByRole("alert")).toBeNull());
		expect(screen.queryByText(ASK_COPY.timeout)).toBeNull();
	});

	it("editing after a run drops the old result and chip", async () => {
		securityAPI.askInterpret.mockResolvedValue(mapped());
		renderAsk();
		await ask("which hosts have ssh open?");
		await screen.findByTestId("ask-chip");
		fireEvent.click(screen.getByRole("button", { name: /Run/ }));
		await screen.findByText(
			"Results for: Hosts listening on port 22, all hosts",
		);
		fireEvent.click(screen.getByRole("button", { name: "Change the query" }));
		fireEvent.change(await screen.findByLabelText(/Port/), {
			target: { value: "443" },
		});
		expect(screen.queryByTestId("ask-chip")).toBeNull();
		expect(screen.queryByText(/Results for:/)).toBeNull();
	});

	it("alert links name the host and open that alert", async () => {
		securityAPI.askCatalogue.mockResolvedValue(catalogue(false));
		securityAPI.askRun.mockResolvedValue(
			result({
				query_id: "events_open",
				words: "Open alerts",
				columns: CATALOGUE[3].columns,
				rows: [{ host: "web1", host_id: "h1", event_id: "ev 1" }],
			}),
		);
		renderAsk();
		fireEvent.change(await screen.findByLabelText("Saved query"), {
			target: { value: "events_open" },
		});
		fireEvent.click(screen.getByRole("button", { name: /Run/ }));
		const link = await screen.findByRole("link", {
			name: "Open alert on web1",
		});
		expect(link).toHaveAttribute("href", "/hosts/h1?tab=security&event=ev%201");
	});

	it("counts are singular for one host and results are announced", async () => {
		securityAPI.askCatalogue.mockResolvedValue(catalogue(false));
		securityAPI.askRun.mockResolvedValue(
			result({ rows: [], hosts_in_scope: 1, hosts_checked: 1 }),
		);
		renderAsk();
		fireEvent.change(await screen.findByLabelText("Saved query"), {
			target: { value: "listeners_on_port" },
		});
		fireEvent.change(screen.getByLabelText(/Port/), {
			target: { value: "22" },
		});
		fireEvent.click(screen.getByRole("button", { name: /Run/ }));
		const empty = await screen.findByText("No matches on the 1 host checked.");
		expect(empty.closest("[aria-live]")).toHaveAttribute("aria-live", "polite");
		expect(screen.getByText("Checked 1 of 1 host.")).toBeInTheDocument();
	});
});

describe("emptyText", () => {
	it("says the check had no data when the query reads one check", () => {
		expect(
			emptyText({
				hosts_checked: 5,
				hosts_without_data: 2,
				check: "listeners",
			}),
		).toBe(
			"No matches on the 5 hosts checked. 2 hosts have no recent data from this check (it is off, failing, or has not reported yet), so they were not checked.",
		);
	});

	it("keeps the general wording without a check", () => {
		expect(emptyText({ hosts_checked: 1, hosts_without_data: 1 })).toBe(
			"No matches on the 1 host checked. 1 host has no recent data, so it was not checked.",
		);
	});
});

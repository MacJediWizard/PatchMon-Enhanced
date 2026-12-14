/**
 * The ports table: what is listening, where each port stands, and what the
 * buttons send.
 */

import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { fireEvent, render, screen, within } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import {
	ListenersCard,
	ListenersTable,
	MissingListeners,
} from "../../components/security/ListenersCard";

vi.mock("../../utils/api", async (importOriginal) => ({
	...(await importOriginal()),
	adminHostsAPI: { getSecurityListeners: vi.fn() },
}));

import { adminHostsAPI } from "../../utils/api";

const now = new Date().toISOString();

const LISTENERS = [
	{
		proto: "tcp",
		addr: "0.0.0.0",
		port: 22,
		proc: "sshd",
		pkg: "openssh-server",
		lib_pkgs: [],
		updated_at: now,
		key: "tcp:22",
		source: "learned",
		state: "expected",
	},
	{
		proto: "tcp",
		addr: "0.0.0.0",
		port: 8080,
		proc: "",
		pkg: "",
		lib_pkgs: [],
		updated_at: now,
		key: "tcp:8080",
		source: "",
		state: "new",
		event_id: "ev-new",
	},
	{
		proto: "udp",
		addr: "127.0.0.1",
		port: 41000,
		proc: "dnsmasq",
		pkg: "dnsmasq-base",
		lib_pkgs: [],
		updated_at: now,
		key: "udp:ephemeral:dnsmasq",
		source: "pinned",
		state: "known",
	},
];

const MISSING = [
	{
		key: "tcp:25",
		proto: "tcp",
		port: 25,
		proc: "master",
		misses: 1,
		state: "pending",
	},
	{
		key: "tcp:443",
		proto: "tcp",
		port: 443,
		proc: "nginx",
		misses: 3,
		state: "missing",
		event_id: "ev-miss",
	},
];

const rowOf = (text) => screen.getByText(text).closest("tr");

describe("ListenersTable", () => {
	it("shows port, address, program, package, state and list source", () => {
		render(<ListenersTable listeners={LISTENERS} canManage={false} />);
		const ssh = rowOf("TCP 22");
		expect(ssh).toHaveTextContent("0.0.0.0");
		expect(ssh).toHaveTextContent("sshd");
		expect(ssh).toHaveTextContent("openssh-server");
		expect(ssh).toHaveTextContent("Expected");
		expect(ssh).toHaveTextContent("Learned");
		const app = rowOf("TCP 8080");
		expect(app).toHaveTextContent("unknown");
		expect(app).toHaveTextContent("none");
		expect(app).toHaveTextContent("New");
		expect(app).toHaveTextContent("Not on the list");
		expect(rowOf("UDP 41000")).toHaveTextContent("Pinned");
		expect(screen.queryByRole("button")).toBeNull();
	});

	it("accepts a new port and pins or unpins a known one", () => {
		const onAccept = vi.fn();
		const onBaselineChange = vi.fn();
		render(
			<ListenersTable
				listeners={LISTENERS}
				canManage
				onAccept={onAccept}
				onBaselineChange={onBaselineChange}
			/>,
		);
		const app = rowOf("TCP 8080");
		fireEvent.click(within(app).getByText("Accept as normal"));
		expect(onAccept).toHaveBeenCalledWith("ev-new");
		// Not on the list: nothing to pin.
		expect(within(app).queryByText("Pin")).toBeNull();
		fireEvent.click(within(rowOf("TCP 22")).getByText("Pin"));
		expect(onBaselineChange).toHaveBeenCalledWith({
			kind: "listener",
			key: "tcp:22",
			action: "pin",
		});
		fireEvent.click(within(rowOf("UDP 41000")).getByText("Unpin"));
		expect(onBaselineChange).toHaveBeenLastCalledWith({
			kind: "listener",
			key: "udp:ephemeral:dnsmasq",
			action: "unpin",
		});
	});

	it("says so when nothing is listening", () => {
		render(<ListenersTable listeners={[]} />);
		expect(
			screen.getByText("No listening ports reported yet."),
		).toBeInTheDocument();
	});
});

describe("MissingListeners", () => {
	it("lists expected ports that went away, and stops expecting a missing one", () => {
		const onStopExpecting = vi.fn();
		render(
			<MissingListeners
				missing={MISSING}
				missingAfter={3}
				canManage
				onStopExpecting={onStopExpecting}
			/>,
		);
		const pending = screen.getByText("TCP 25").closest("li");
		expect(pending).toHaveTextContent("last used by master");
		expect(pending).toHaveTextContent("Not seen lately");
		expect(pending).toHaveTextContent(
			"Absent from 1 report in a row; an event opens at 3",
		);
		// Nothing to stop expecting until the event opens.
		expect(within(pending).queryByRole("button")).toBeNull();
		const gone = screen.getByText("TCP 443").closest("li");
		expect(gone).toHaveTextContent("Missing");
		expect(gone).toHaveTextContent("Absent from 3 reports in a row");
		fireEvent.click(within(gone).getByText("Stop expecting this port"));
		expect(onStopExpecting).toHaveBeenCalledWith({
			id: "ev-miss",
			type: "listener_missing",
			evidence: { proto: "tcp", port: 443, proc: "nginx" },
		});
	});

	it("shows nothing when no expected port is away", () => {
		const { container } = render(<MissingListeners missing={[]} />);
		expect(container).toBeEmptyDOMElement();
	});

	it("hides the button from users who cannot manage hosts", () => {
		render(<MissingListeners missing={MISSING} canManage={false} />);
		expect(screen.queryByRole("button")).toBeNull();
	});
});

describe("ListenersCard", () => {
	const renderCard = () =>
		render(
			<QueryClientProvider
				client={
					new QueryClient({ defaultOptions: { queries: { retry: false } } })
				}
			>
				<ListenersCard hostId="host-1" canManage={false} />
			</QueryClientProvider>,
		);

	beforeEach(() => vi.clearAllMocks());

	it("loads the host's ports", async () => {
		adminHostsAPI.getSecurityListeners.mockResolvedValue({
			data: {
				listeners: LISTENERS,
				missing: MISSING,
				missing_after: 3,
				learning: false,
			},
		});
		renderCard();
		expect(await screen.findByText("TCP 22")).toBeInTheDocument();
		expect(adminHostsAPI.getSecurityListeners).toHaveBeenCalledWith("host-1");
		expect(screen.getByText("Expected but not listening")).toBeInTheDocument();
		expect(screen.queryByText(/still learning/)).toBeNull();
	});

	it("says when the host is still learning", async () => {
		adminHostsAPI.getSecurityListeners.mockResolvedValue({
			data: { listeners: [], missing: [], missing_after: 3, learning: true },
		});
		renderCard();
		expect(
			await screen.findByText(
				"PatchMon is still learning this host, so no port is expected yet.",
			),
		).toBeInTheDocument();
	});

	it("shows a load failure", async () => {
		adminHostsAPI.getSecurityListeners.mockRejectedValue(new Error("boom"));
		renderCard();
		expect(
			await screen.findByText(/Could not load the listening ports/),
		).toBeInTheDocument();
	});
});

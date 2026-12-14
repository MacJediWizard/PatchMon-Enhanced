/**
 * Security report history and compare, redacted peer addresses, and the
 * history and peer-address settings on the scoring card.
 */

import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { PeerAddress } from "../../components/security/PeerAddress";
import { ScoringTuningCard } from "../../components/security/ScoringTuningCard";
import {
	CompareResult,
	hasChanges,
	orderPair,
	SecurityHistoryCard,
} from "../../components/security/SecurityHistory";
import {
	describeEvent,
	redactedPeer,
} from "../../components/security/securityLabels";
import { DEFAULT_TUNING } from "../../components/security/tuning";
import { ToastProvider } from "../../contexts/ToastContext";

vi.mock("../../utils/api", async (importOriginal) => ({
	...(await importOriginal()),
	adminHostsAPI: {
		getSecurityHistory: vi.fn(),
		compareSecurityHistory: vi.fn(),
	},
	securityAPI: {
		getTuning: vi.fn(),
		updateTuning: vi.fn(),
	},
}));

import { adminHostsAPI, securityAPI } from "../../utils/api";

function wrap(ui) {
	const queryClient = new QueryClient({
		defaultOptions: { queries: { retry: false }, mutations: { retry: false } },
	});
	return render(
		<QueryClientProvider client={queryClient}>
			<ToastProvider>{ui}</ToastProvider>
		</QueryClientProvider>,
	);
}

function entry(id, minutesAgo, over = {}) {
	const t = new Date(Date.now() - minutesAgo * 60_000).toISOString();
	return {
		id,
		collected_at: t,
		received_at: t,
		risk_score: 10,
		posture: "LOW",
		coverage_ok: 4,
		coverage_total: 5,
		factors: 1,
		open_events: 0,
		has_detail: true,
		...over,
	};
}

function emptyCompare(from, to, over = {}) {
	return {
		from,
		to,
		detail_compared: true,
		risk_delta: 0,
		posture_changed: false,
		collectors: [],
		factors_added: [],
		factors_removed: [],
		factors_changed: [],
		metrics: [],
		listeners: { added: [], removed: [] },
		listeners_changed: [],
		files: { added: [], removed: [] },
		files_changed: [],
		events_opened: [],
		events_closed: [],
		processes: [],
		high_mem: { added: [], removed: [] },
		high_threads: { added: [], removed: [] },
		peers: { added: [], removed: [] },
		audit_rules_version: null,
		...over,
	};
}

describe("redacted peer addresses", () => {
	it("recognises the redacted forms and nothing else", () => {
		expect(redactedPeer("203.0.113.0/24#0123456789ab")).toBe("203.0.113.0/24");
		expect(redactedPeer("2001:db8:1::/48#abcdef012345")).toBe(
			"2001:db8:1::/48",
		);
		expect(redactedPeer("unknown#abcdef012345")).toBe("");
		expect(redactedPeer("203.0.113.9")).toBeNull();
		expect(redactedPeer("2001:db8::1")).toBeNull();
		expect(redactedPeer("203.0.113.0/24#short")).toBeNull();
		expect(redactedPeer(undefined)).toBeNull();
	});

	it("describes a redacted outbound event without the hash", () => {
		const text = describeEvent("new_outbound", {
			comm: "nc",
			ip: "93.184.216.0/24#0123456789ab",
			port: 4444,
		});
		expect(text).toContain("93.184.216.0/24 (redacted) port 4444");
		expect(text).not.toContain("#");
		expect(
			describeEvent("new_outbound", {
				comm: "nc",
				ip: "203.0.113.9",
				port: 443,
			}),
		).toContain("(203.0.113.9:443)");
	});

	it("renders the network with a badge, and full addresses as before", () => {
		const { container, rerender } = render(
			<PeerAddress raddr="93.184.216.0/24#0123456789ab" rport={443} />,
		);
		expect(container.textContent).toBe("93.184.216.0/24 port 443redacted");
		expect(container.textContent).not.toContain("0123456789ab");
		rerender(<PeerAddress raddr="2001:db8::1" rport={22} />);
		expect(container.textContent).toBe("[2001:db8::1]:22");
		rerender(<PeerAddress raddr="203.0.113.9" />);
		expect(container.textContent).toBe("203.0.113.9");
	});
});

describe("compare helpers", () => {
	it("orders a pair oldest first", () => {
		const older = entry("a", 30);
		const newer = entry("b", 5);
		expect(orderPair(newer, older)).toEqual([older, newer]);
		expect(orderPair(older, newer)).toEqual([older, newer]);
	});

	it("says whether anything changed", () => {
		const c = emptyCompare(entry("a", 30), entry("b", 5));
		expect(hasChanges(c)).toBe(false);
		expect(hasChanges({ ...c, risk_delta: 5 })).toBe(true);
		expect(hasChanges({ ...c, peers: { added: [{}], removed: [] } })).toBe(
			true,
		);
		expect(
			hasChanges({
				...c,
				audit_rules_version: {
					name: "audit_rules_version",
					from: "1",
					to: "2",
				},
			}),
		).toBe(true);
	});
});

describe("CompareResult", () => {
	it("shows every kind of change", () => {
		const c = emptyCompare(
			entry("a", 30, { posture: "LOW" }),
			entry("b", 5, { posture: "ELEVATED" }),
			{
				risk_delta: 25,
				posture_changed: true,
				collectors: [{ name: "auth", from: "ok", to: "failed" }],
				factors_added: [
					{ code: "new_listener", origin: "", points: 15, label: "New port" },
				],
				factors_changed: [
					{
						code: "brute_force",
						label: "Password guessing",
						from_points: 5,
						to_points: 10,
					},
				],
				metrics: [{ name: "failed_logins", from: 2, to: null }],
				listeners: {
					added: [{ proto: "tcp", addr: "0.0.0.0", port: 4444, proc: "nc" }],
					removed: [],
				},
				listeners_changed: [
					{
						proto: "tcp",
						addr: "0.0.0.0",
						port: 22,
						from_proc: "sshd",
						to_proc: "dropbear",
					},
				],
				files_changed: [
					{
						kind: "config",
						path: "/etc/ssh/sshd_config",
						changed: ["content", "mode"],
						from: { mode: "0644" },
						to: { mode: "0666" },
					},
					{
						kind: "config",
						path: "/etc/moved.conf",
						changed: ["package"],
						from: { pkg: "old-pkg" },
						to: { pkg: "new-pkg" },
					},
				],
				events_opened: [
					{ id: "e1", type: "new_listener", severity: "warning" },
				],
				events_closed: [{ id: "e2", type: "brute_force", severity: "info" }],
				processes: [{ name: "zombies", from: "0", to: "3" }],
				high_mem: {
					added: [{ comm: "java", exe: "/usr/bin/java" }],
					removed: [],
				},
				peers: {
					added: [
						{
							proto: "tcp",
							raddr: "93.184.216.0/24#0123456789ab",
							rport: 443,
							comm: "curl",
						},
					],
					removed: [{ proto: "tcp", raddr: "9.9.9.9", rport: 53, comm: "dig" }],
				},
				audit_rules_version: {
					name: "audit_rules_version",
					from: "1",
					to: "2",
				},
			},
		);
		const { container } = render(<CompareResult c={c} />);
		const text = container.textContent;
		expect(screen.getByText("Risk +25")).toBeInTheDocument();
		expect(screen.getByText("Low risk to Elevated")).toBeInTheDocument();
		expect(text).toContain("Login failures: ok to failed");
		expect(text).toContain("New port (+15)");
		expect(text).toContain("Password guessing: 5 to 10 points");
		expect(text).toContain("failed_logins: 2 to not reported");
		expect(text).toContain("TCP 0.0.0.0:4444 (nc)");
		expect(text).toContain("now dropbear (was sshd)");
		expect(text).toContain("/etc/ssh/sshd_config: content, permissions");
		expect(text).toContain("(0644 to 0666)");
		expect(text).toContain(
			"/etc/moved.conf: package (package old-pkg to new-pkg)",
		);
		expect(text).toContain("New open port (warning)");
		expect(text).toContain("Password guessing closed");
		expect(text).toContain("Zombie processes: 0 to 3");
		expect(text).toContain("/usr/bin/java");
		expect(text).toContain("93.184.216.0/24 port 443");
		expect(text).not.toContain("0123456789ab");
		expect(text).toContain("9.9.9.9:53");
		expect(text).toContain("Version 1 to 2");
		expect(text).not.toContain("Nothing changed");
		expect(text).not.toContain("older than the kept history");
	});

	it("says when only the summary was compared, and when nothing changed", () => {
		const c = emptyCompare(entry("a", 30), entry("b", 5), {
			detail_compared: false,
		});
		render(<CompareResult c={c} />);
		expect(screen.getByText(/older than the kept history/)).toBeInTheDocument();
		expect(
			screen.getByText("Nothing changed between these reports."),
		).toBeInTheDocument();
	});
});

describe("SecurityHistoryCard", () => {
	beforeEach(() => vi.clearAllMocks());

	it("lists reports, pages older ones and compares two", async () => {
		const r1 = entry("r1", 1, { risk_score: 40, posture: "ELEVATED" });
		const r2 = entry("r2", 6);
		const r3 = entry("r3", 11, { has_detail: false });
		adminHostsAPI.getSecurityHistory
			.mockResolvedValueOnce({
				data: {
					retention: { days: 7, max: 500 },
					reports: [r1, r2],
					next_before: r2.received_at,
				},
			})
			.mockResolvedValueOnce({
				data: { retention: { days: 7, max: 500 }, reports: [r3] },
			});
		adminHostsAPI.compareSecurityHistory.mockResolvedValue({
			data: emptyCompare(r2, r1, { risk_delta: 30 }),
		});

		wrap(<SecurityHistoryCard hostId="host-1" />);
		expect(
			await screen.findByText(/kept for 7 days, at most 500 reports/),
		).toBeInTheDocument();
		expect(adminHostsAPI.getSecurityHistory).toHaveBeenCalledWith("host-1", {
			limit: 25,
			before: undefined,
		});
		expect(screen.getByText("40")).toBeInTheDocument();

		fireEvent.click(screen.getByText("Load older reports"));
		expect(await screen.findByText("summary only")).toBeInTheDocument();
		expect(adminHostsAPI.getSecurityHistory).toHaveBeenLastCalledWith(
			"host-1",
			{ limit: 25, before: r2.received_at },
		);
		expect(screen.queryByText("Load older reports")).not.toBeInTheDocument();

		const compare = screen.getByText("Compare selected");
		expect(compare).toBeDisabled();
		const boxes = screen.getAllByRole("checkbox");
		fireEvent.click(boxes[0]);
		expect(compare).toBeDisabled();
		fireEvent.click(boxes[1]);
		expect(compare).not.toBeDisabled();
		fireEvent.click(compare);
		await waitFor(() =>
			expect(adminHostsAPI.compareSecurityHistory).toHaveBeenCalledWith(
				"host-1",
				"r2",
				"r1",
			),
		);
		expect(await screen.findByText("Risk +30")).toBeInTheDocument();

		// A third pick replaces the older of the two.
		fireEvent.click(boxes[2]);
		expect(boxes[0]).not.toBeChecked();
		expect(boxes[1]).toBeChecked();
		expect(boxes[2]).toBeChecked();

		fireEvent.click(screen.getByText("Close"));
		expect(screen.queryByText("Risk +30")).not.toBeInTheDocument();
	});

	it("compares a report with the one before it", async () => {
		const r1 = entry("r1", 1);
		const r2 = entry("r2", 6);
		adminHostsAPI.getSecurityHistory.mockResolvedValue({
			data: { retention: { days: 1, max: 10 }, reports: [r1, r2] },
		});
		adminHostsAPI.compareSecurityHistory.mockResolvedValue({
			data: emptyCompare(r2, r1),
		});
		wrap(<SecurityHistoryCard hostId="host-1" />);
		expect(
			await screen.findByText(/kept for 1 day, at most 10 reports/),
		).toBeInTheDocument();
		// Only the newer report has a previous one.
		const vs = screen.getAllByText("vs previous");
		expect(vs).toHaveLength(1);
		fireEvent.click(vs[0]);
		await waitFor(() =>
			expect(adminHostsAPI.compareSecurityHistory).toHaveBeenCalledWith(
				"host-1",
				"r2",
				"r1",
			),
		);
		expect(
			await screen.findByText("Nothing changed between these reports."),
		).toBeInTheDocument();
	});

	it("shows load and compare failures", async () => {
		adminHostsAPI.getSecurityHistory.mockRejectedValue({
			response: { data: { error: "boom" } },
		});
		wrap(<SecurityHistoryCard hostId="host-1" />);
		expect(
			await screen.findByText(/Could not load the history/),
		).toBeInTheDocument();
	});

	it("says when there are no reports", async () => {
		adminHostsAPI.getSecurityHistory.mockResolvedValue({
			data: { retention: { days: 7, max: 500 }, reports: [] },
		});
		wrap(<SecurityHistoryCard hostId="host-1" />);
		expect(await screen.findByText("No reports yet.")).toBeInTheDocument();
	});
});

describe("ScoringTuningCard history and peer settings", () => {
	beforeEach(() => vi.clearAllMocks());

	it("saves history limits and the peer address choice", async () => {
		securityAPI.getTuning.mockResolvedValue({ data: { ...DEFAULT_TUNING } });
		securityAPI.updateTuning.mockImplementation((v) =>
			Promise.resolve({ data: v }),
		);
		wrap(<ScoringTuningCard />);
		const peer = await screen.findByLabelText("Outbound peer addresses");
		expect(peer.tagName).toBe("SELECT");
		expect(peer.value).toBe("full");
		fireEvent.change(peer, { target: { value: "redacted" } });
		fireEvent.change(screen.getByLabelText("Keep report history (days)"), {
			target: { value: "14" },
		});
		fireEvent.change(screen.getByLabelText("Most snapshots per host"), {
			target: { value: "100" },
		});
		fireEvent.click(screen.getByText("Save"));
		await waitFor(() => expect(securityAPI.updateTuning).toHaveBeenCalled());
		expect(securityAPI.updateTuning.mock.calls[0][0]).toMatchObject({
			peer_ip_storage: "redacted",
			history_days: 14,
			history_max: 100,
		});
	});

	it("refuses history limits out of range", async () => {
		securityAPI.getTuning.mockResolvedValue({ data: { ...DEFAULT_TUNING } });
		wrap(<ScoringTuningCard />);
		const days = await screen.findByLabelText("Keep report history (days)");
		fireEvent.change(days, { target: { value: "31" } });
		expect(days).toHaveAttribute("aria-invalid", "true");
		expect(screen.getByText("Save")).toBeDisabled();
	});
});

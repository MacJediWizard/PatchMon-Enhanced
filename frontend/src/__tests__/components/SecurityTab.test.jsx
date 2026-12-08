/**
 * Host Security tab: what it shows, and what each button sends.
 */

import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { AUDIT_RULES } from "../../components/security/auditRules";
import SecurityTab from "../../components/security/SecurityTab";
import { ToastProvider } from "../../contexts/ToastContext";

global.ResizeObserver = vi.fn().mockImplementation(() => ({
	observe: vi.fn(),
	unobserve: vi.fn(),
	disconnect: vi.fn(),
}));

vi.mock("../../utils/api", async (importOriginal) => ({
	...(await importOriginal()),
	adminHostsAPI: {
		getSecurityOverview: vi.fn(),
		updateSecuritySettings: vi.fn(),
		acceptSecurityEvent: vi.fn(),
		resolveSecurityEvent: vi.fn(),
		changeSecurityBaseline: vi.fn(),
		installAuditRules: vi.fn(),
		auditRulesInstallStatus: vi.fn(),
	},
	aiAPI: { getRuns: vi.fn() },
	hostHealthAPI: { getReport: vi.fn() },
}));

import { adminHostsAPI, aiAPI, hostHealthAPI } from "../../utils/api";

const now = new Date().toISOString();
const RECOMMENDED = ["auth", "listeners", "configs", "processes"];

function overview(over = {}) {
	return {
		overview: {
			settings: {
				enabled: true,
				collectors: { auth: true, listeners: true, file_access: true },
			},
			state: {
				phase: "learned",
				sample_count: 80,
				risk_score: 25,
				posture: "ELEVATED",
				last_report_at: now,
				stale: false,
			},
			latest: {
				collected_at: now,
				received_at: now,
				coverage_ok: 2,
				coverage_total: 3,
				risk_score: 25,
				posture: "ELEVATED",
				factors: [
					{
						code: "NEW_LISTENER",
						origin: "c-sentinel",
						points: 15,
						label: "New listening port",
						evidence: ["tcp:4444"],
					},
				],
				checks: {
					auth: { status: "ok" },
					listeners: { status: "ok" },
					file_access: {
						status: "unavailable",
						reason: "auditd is not running",
					},
				},
			},
			events: [
				{
					id: "ev-listener",
					type: "new_listener",
					severity: "warning",
					evidence: { proto: "tcp", port: 4444, proc: "nc" },
					first_seen: now,
					last_seen: now,
					count: 1,
					resolved_at: null,
					acceptable: true,
				},
				{
					id: "ev-tmp",
					type: "tmp_exec",
					severity: "critical",
					evidence: { path: "/tmp/x.sh" },
					first_seen: now,
					last_seen: now,
					count: 1,
					resolved_at: null,
					acceptable: false,
				},
				{
					id: "ev-old",
					type: "brute_force",
					severity: "warning",
					evidence: { ip: "203.0.113.9", failures: 12 },
					first_seen: now,
					last_seen: now,
					count: 1,
					resolved_at: now,
					acceptable: false,
				},
			],
			baseline_keys: [
				{
					kind: "listener",
					key: "tcp:22",
					source: "learned",
					first_seen: now,
					last_seen: now,
				},
				{
					kind: "listener",
					key: "tcp:443",
					source: "pinned",
					first_seen: now,
					last_seen: now,
				},
				{
					kind: "config",
					key: "/etc/ssh/sshd_config",
					source: "learned",
					first_seen: now,
					last_seen: now,
				},
			],
			trend: [],
			learning: { learning_samples: 10, learned_samples: 50 },
			...over,
		},
		available: [
			"auth",
			"privesc",
			"file_access",
			"tmp_exec",
			"listeners",
			"configs",
			"processes",
		],
		recommended: RECOMMENDED,
	};
}

function renderTab(canManage = true) {
	const queryClient = new QueryClient({
		defaultOptions: {
			queries: { retry: false },
			mutations: { retry: false },
		},
	});
	return render(
		<QueryClientProvider client={queryClient}>
			<ToastProvider>
				<SecurityTab hostId="host-1" canManage={canManage} />
			</ToastProvider>
		</QueryClientProvider>,
	);
}

describe("SecurityTab", () => {
	beforeEach(() => {
		vi.clearAllMocks();
		adminHostsAPI.getSecurityOverview.mockResolvedValue({ data: overview() });
		aiAPI.getRuns.mockResolvedValue({ data: { runs: [] } });
		hostHealthAPI.getReport.mockResolvedValue({ data: { checks: [] } });
		for (const fn of [
			"updateSecuritySettings",
			"acceptSecurityEvent",
			"resolveSecurityEvent",
			"changeSecurityBaseline",
		]) {
			adminHostsAPI[fn].mockResolvedValue({ data: { success: true } });
		}
	});

	it("shows posture, coverage, check reasons, factors and open events", async () => {
		renderTab();
		expect(await screen.findByText("Elevated")).toBeInTheDocument();
		expect(screen.getByText("Risk score 25 / 100")).toBeInTheDocument();
		expect(screen.getByText(/2 of 3 checks working/)).toBeInTheDocument();
		expect(screen.getByText("Why: auditd is not running")).toBeInTheDocument();
		expect(screen.getByText("New listening port")).toBeInTheDocument();
		expect(
			screen.getByText("TCP 4444 is open, opened by nc"),
		).toBeInTheDocument();
		expect(screen.getByText("Events (2 open)")).toBeInTheDocument();
		// Resolved events stay hidden until asked for.
		expect(screen.queryByText(/12 failed logins/)).not.toBeInTheDocument();
		fireEvent.click(screen.getByLabelText("Show resolved"));
		expect(
			screen.getByText("12 failed logins from 203.0.113.9"),
		).toBeInTheDocument();
	});

	it("filters events from a factor", async () => {
		renderTab();
		fireEvent.click(await screen.findByText("Show events"));
		expect(screen.getByText(/Showing: New open port/)).toBeInTheDocument();
		expect(screen.queryByText(/\/tmp\/x.sh/)).not.toBeInTheDocument();
	});

	it("offers Accept only for acceptable events and sends the event id", async () => {
		renderTab();
		const accept = await screen.findAllByText("Accept as normal");
		expect(accept).toHaveLength(1);
		fireEvent.click(accept[0]);
		await waitFor(() =>
			expect(adminHostsAPI.acceptSecurityEvent).toHaveBeenCalledWith(
				"host-1",
				"ev-listener",
			),
		);
		fireEvent.click(screen.getAllByText("Mark resolved")[1]);
		await waitFor(() =>
			expect(adminHostsAPI.resolveSecurityEvent).toHaveBeenCalledWith(
				"host-1",
				"ev-tmp",
			),
		);
	});

	it("pins, unpins and removes known-good items, with a confirm step for remove", async () => {
		renderTab();
		expect(await screen.findByText("tcp:22")).toBeInTheDocument();
		fireEvent.click(screen.getByText("Pin"));
		await waitFor(() =>
			expect(adminHostsAPI.changeSecurityBaseline).toHaveBeenCalledWith(
				"host-1",
				{ kind: "listener", key: "tcp:22", action: "pin" },
			),
		);
		fireEvent.click(screen.getByText("Unpin"));
		await waitFor(() =>
			expect(adminHostsAPI.changeSecurityBaseline).toHaveBeenCalledWith(
				"host-1",
				{ kind: "listener", key: "tcp:443", action: "unpin" },
			),
		);
		fireEvent.click(screen.getAllByText("Remove")[0]);
		expect(adminHostsAPI.changeSecurityBaseline).toHaveBeenCalledTimes(2);
		fireEvent.click(screen.getByText("Confirm remove"));
		await waitFor(() =>
			expect(adminHostsAPI.changeSecurityBaseline).toHaveBeenCalledWith(
				"host-1",
				{ kind: "listener", key: "tcp:22", action: "remove" },
			),
		);
		fireEvent.click(screen.getByRole("tab", { name: /Config files/ }));
		expect(screen.getByText("/etc/ssh/sshd_config")).toBeInTheDocument();
	});

	it("turning a check off sends the whole collector map", async () => {
		renderTab();
		fireEvent.click(
			await screen.findByRole("switch", { name: "Sensitive file changes" }),
		);
		await waitFor(() =>
			expect(adminHostsAPI.updateSecuritySettings).toHaveBeenCalledWith(
				"host-1",
				{
					enabled: true,
					collectors: { auth: true, listeners: true, file_access: false },
				},
			),
		);
	});

	it("turning the watchdog on with no checks turns on the recommended ones", async () => {
		adminHostsAPI.getSecurityOverview.mockResolvedValue({
			data: overview({
				settings: { enabled: false, collectors: {} },
				state: null,
				latest: null,
				events: [],
				baseline_keys: [],
			}),
		});
		renderTab();
		fireEvent.click(
			await screen.findByRole("switch", { name: "Security watchdog" }),
		);
		await waitFor(() =>
			expect(adminHostsAPI.updateSecuritySettings).toHaveBeenCalledWith(
				"host-1",
				{
					enabled: true,
					collectors: {
						auth: true,
						listeners: true,
						configs: true,
						processes: true,
					},
				},
			),
		);
		// Off: no posture banner pretending the host is healthy.
		expect(screen.queryByTestId("security-posture")).not.toBeInTheDocument();
	});

	it("shows a stale host as out of date, never as its old posture", async () => {
		adminHostsAPI.getSecurityOverview.mockResolvedValue({
			data: overview({
				state: {
					phase: "learned",
					sample_count: 80,
					risk_score: 0,
					posture: "HEALTHY",
					last_report_at: now,
					stale: true,
				},
			}),
		});
		renderTab();
		expect(await screen.findByText("No recent report")).toBeInTheDocument();
		expect(screen.queryByText("Healthy")).not.toBeInTheDocument();
	});

	it("shows learning progress instead of a score while learning", async () => {
		adminHostsAPI.getSecurityOverview.mockResolvedValue({
			data: overview({
				state: {
					phase: "learning",
					sample_count: 7,
					risk_score: null,
					posture: "LEARNING",
					last_report_at: now,
					stale: false,
				},
			}),
		});
		renderTab();
		const bar = await screen.findByRole("progressbar");
		expect(bar).toHaveAttribute("aria-valuenow", "7");
		expect(bar).toHaveAttribute("aria-valuemax", "50");
		expect(screen.getByText("7 / 50 reports")).toBeInTheDocument();
		expect(screen.queryByText(/Risk score/)).not.toBeInTheDocument();
	});

	it("reports the agent's install answer, including a refusal", async () => {
		adminHostsAPI.installAuditRules.mockResolvedValue({
			data: {
				success: false,
				message: "auditd is not installed on this host",
				code: "auditd_missing",
			},
		});
		renderTab();
		fireEvent.click(await screen.findByText("Install auditd and rules"));
		expect(
			await screen.findByText("auditd is not installed on this host"),
		).toBeInTheDocument();
		expect(adminHostsAPI.installAuditRules).toHaveBeenCalledWith("host-1", {
			installAuditd: true,
		});
		expect(adminHostsAPI.auditRulesInstallStatus).not.toHaveBeenCalled();
	});

	it("keeps asking while auditd installs, then reports the outcome", async () => {
		vi.useFakeTimers({ shouldAdvanceTime: true });
		try {
			adminHostsAPI.installAuditRules.mockResolvedValue({
				data: { code: "pending", request_id: "req-9", message: "Installing" },
			});
			adminHostsAPI.auditRulesInstallStatus
				.mockResolvedValueOnce({
					data: { code: "pending", request_id: "req-9" },
				})
				.mockResolvedValueOnce({
					data: {
						success: true,
						code: "installed",
						message: "Audit rules installed and loaded",
					},
				});
			renderTab();
			fireEvent.click(await screen.findByText("Install auditd and rules"));
			expect(await screen.findByText("Installing…")).toBeInTheDocument();
			await vi.advanceTimersByTimeAsync(3000);
			await vi.advanceTimersByTimeAsync(3000);
			expect(
				await screen.findByText("Audit rules installed and loaded"),
			).toBeInTheDocument();
			expect(adminHostsAPI.auditRulesInstallStatus).toHaveBeenCalledTimes(2);
			expect(adminHostsAPI.auditRulesInstallStatus).toHaveBeenCalledWith(
				"host-1",
				"req-9",
			);
		} finally {
			vi.useRealTimers();
		}
	});

	it("hides every change button from users who cannot manage hosts", async () => {
		renderTab(false);
		expect(await screen.findByText("Elevated")).toBeInTheDocument();
		expect(screen.queryByRole("switch")).not.toBeInTheDocument();
		for (const label of [
			"Accept as normal",
			"Mark resolved",
			"Pin",
			"Remove",
			"Install auditd and rules",
		]) {
			expect(screen.queryByText(label)).not.toBeInTheDocument();
		}
		expect(screen.getByText("Copy rules")).toBeInTheDocument();
	});

	it("shows an error with a retry when the overview fails", async () => {
		adminHostsAPI.getSecurityOverview.mockRejectedValue(
			Object.assign(new Error("boom"), {
				response: { data: { error: "Host not found" } },
			}),
		);
		renderTab();
		expect(await screen.findByText(/Host not found/)).toBeInTheDocument();
		expect(screen.getByText("Try again")).toBeInTheDocument();
	});
});

describe("audit rules copy", () => {
	it("matches the rules block in docs/security-audit-rules.md", () => {
		const doc = readFileSync(
			resolve(__dirname, "../../../../docs/security-audit-rules.md"),
			"utf8",
		);
		const blocks = [...doc.matchAll(/^```[a-z]*\n([\s\S]*?)^```$/gm)].map(
			(m) => m[1],
		);
		const rules = blocks.find((b) =>
			b.startsWith("## PatchMon security watchdog"),
		);
		expect(rules).toBeDefined();
		expect(AUDIT_RULES).toBe(rules);
	});
});

describe("SecurityTab AI notes", () => {
	beforeEach(() => {
		vi.clearAllMocks();
		adminHostsAPI.getSecurityOverview.mockResolvedValue({ data: overview() });
	});

	it("is hidden when the AI has said nothing about this host", async () => {
		aiAPI.getRuns.mockResolvedValue({ data: { runs: [] } });
		renderTab();
		await screen.findByText("Elevated");
		await waitFor(() => expect(aiAPI.getRuns).toHaveBeenCalled());
		expect(
			screen.queryByText("AI notes for this host"),
		).not.toBeInTheDocument();
	});

	it("lists alert checks and daily looks for this host, including failures", async () => {
		aiAPI.getRuns.mockResolvedValue({
			data: {
				runs: [
					{
						id: "r1",
						feature: "triage",
						status: "ok",
						model: "m",
						output: { items: [{ text: "Probably a scanner.", cited_ids: [] }] },
						created_at: now,
					},
					{
						id: "r2",
						feature: "review",
						status: "error",
						error: "budget used up",
						output: null,
						created_at: now,
					},
				],
			},
		});
		renderTab();
		expect(
			await screen.findByText("AI notes for this host"),
		).toBeInTheDocument();
		expect(aiAPI.getRuns).toHaveBeenCalledWith({
			subject_type: "host",
			subject_id: "host-1",
			limit: 10,
		});
		expect(screen.getByText("Alert check")).toBeInTheDocument();
		expect(screen.getByText("Probably a scanner.")).toBeInTheDocument();
		expect(screen.getByText("Daily look")).toBeInTheDocument();
		expect(
			screen.getByText("The AI could not answer this time: budget used up"),
		).toBeInTheDocument();
	});
});

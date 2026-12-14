/**
 * Host Security tab: what it shows, and what each button sends.
 */

import { readFileSync } from "node:fs";
import { resolve } from "node:path";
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
import {
	AUDIT_RULES,
	AUDIT_RULES_VERSION,
} from "../../components/security/auditRules";
import SecurityTab from "../../components/security/SecurityTab";
import { ConfirmProvider } from "../../contexts/ConfirmContext";
import { ToastProvider } from "../../contexts/ToastContext";

global.ResizeObserver = class {
	observe() {}
	unobserve() {}
	disconnect() {}
};

vi.mock("../../utils/api", async (importOriginal) => ({
	...(await importOriginal()),
	adminHostsAPI: {
		getSecurityOverview: vi.fn(),
		updateSecuritySettings: vi.fn(),
		acceptSecurityEvent: vi.fn(),
		resolveSecurityEvent: vi.fn(),
		changeSecurityBaseline: vi.fn(),
		resetSecurityBaseline: vi.fn(),
		installAuditRules: vi.fn(),
		stopExpectingSecurityListener: vi.fn(),
		getSecurityExtraPaths: vi.fn().mockResolvedValue({
			data: { paths: [], global: [] },
		}),
		updateSecurityExtraPaths: vi.fn(),
		getSecurityFiles: vi.fn().mockResolvedValue({ data: { files: [] } }),
		getSecurityListeners: vi.fn().mockResolvedValue({
			data: { listeners: [], missing: [], missing_after: 3, learning: false },
		}),
		getSecurityAuditTimeline: vi.fn().mockResolvedValue({
			data: { hours: 24, points: [], truncated: false },
		}),
		auditRulesInstallStatus: vi.fn(),
		getSecurityEventContext: vi.fn(),
		askSecurityEventHint: vi.fn(),
		askSecurityEventExplain: vi.fn(),
		getPatchPriority: vi.fn(),
		explainPatchPriority: vi.fn(),
		securityCheckNow: vi.fn(),
		getSecurityProcesses: vi.fn(),
		getSecurityHistory: vi.fn().mockResolvedValue({
			data: { retention: { days: 7, max: 500 }, reports: [] },
		}),
	},
	aiAPI: { getRuns: vi.fn() },
	hostHealthAPI: { getReport: vi.fn() },
	securityAPI: {
		askCatalogue: vi.fn().mockResolvedValue({
			data: { version: "1", ai_available: false, queries: [] },
		}),
		askRun: vi.fn(),
		askInterpret: vi.fn(),
	},
}));

import {
	adminHostsAPI,
	aiAPI,
	formatDate,
	hostHealthAPI,
} from "../../utils/api";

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

function renderTab(canManage = true, focusEventId = "") {
	const queryClient = new QueryClient({
		defaultOptions: {
			queries: { retry: false },
			mutations: { retry: false },
		},
	});
	return render(
		<QueryClientProvider client={queryClient}>
			<MemoryRouter>
				<ConfirmProvider>
					<ToastProvider>
						<SecurityTab
							hostId="host-1"
							canManage={canManage}
							focusEventId={focusEventId}
						/>
					</ToastProvider>
				</ConfirmProvider>
			</MemoryRouter>
		</QueryClientProvider>,
	);
}

describe("SecurityTab", () => {
	beforeEach(() => {
		vi.clearAllMocks();
		adminHostsAPI.getSecurityOverview.mockResolvedValue({ data: overview() });
		adminHostsAPI.getPatchPriority.mockResolvedValue({
			data: { items: [], counts: {} },
		});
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

	it("offers the running programs only when the processes check worked", async () => {
		const base = overview().overview.latest;
		const withProcs = (status) =>
			overview({
				latest: {
					...base,
					checks: { ...base.checks, processes: { status } },
				},
			});
		adminHostsAPI.getSecurityOverview.mockResolvedValue({
			data: withProcs("ok"),
		});
		adminHostsAPI.getSecurityProcesses.mockResolvedValue({
			data: {
				available: true,
				total: 1,
				truncated: false,
				dropped: 0,
				processes: [{ pid: 1, ppid: 0, comm: "init", rss_mb: 3 }],
			},
		});
		const { unmount } = renderTab();
		// A role query over the whole tab is slow; find the button by its text.
		const show = (await screen.findByText("Show running programs")).closest(
			"button",
		);
		expect(show).toHaveAttribute("aria-expanded", "false");
		fireEvent.click(show);
		expect(await screen.findByText("init")).toBeInTheDocument();
		expect(adminHostsAPI.getSecurityProcesses).toHaveBeenCalledWith("host-1");
		unmount();

		adminHostsAPI.getSecurityOverview.mockResolvedValue({
			data: withProcs("error"),
		});
		renderTab();
		await screen.findByRole("heading", { name: "Listening ports" });
		expect(screen.queryByText("Show running programs")).not.toBeInTheDocument();
	});

	it("a linked event is shown and marked even when resolved", async () => {
		renderTab(true, "ev-old");
		const text = await screen.findByText(/12 failed logins/);
		const row = text.closest("li");
		expect(row).toHaveAttribute("aria-current", "true");
		expect(screen.getByLabelText("Show resolved")).not.toBeChecked();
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
		const list = screen.getByText(/Showing: New open port/).closest(".card");
		// The audit timeline lists the temp folder event on its own; the events
		// list is the one being filtered.
		expect(within(list).queryByText(/\/tmp\/x.sh/)).not.toBeInTheDocument();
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

	it("offers an update when the host has older audit rules", async () => {
		const data = overview();
		data.overview.latest.audit_rules_version = AUDIT_RULES_VERSION - 1;
		adminHostsAPI.getSecurityOverview.mockResolvedValue({ data });
		renderTab();
		expect(await screen.findByText("Update audit rules")).toBeInTheDocument();
		expect(
			screen.getByText(
				new RegExp(
					`version ${AUDIT_RULES_VERSION - 1} of the audit rules; version\\s+${AUDIT_RULES_VERSION}`,
				),
			),
		).toBeInTheDocument();
		expect(
			screen.queryByText("Install auditd and rules"),
		).not.toBeInTheDocument();
	});

	it.each([
		["not reported", undefined],
		["current", AUDIT_RULES_VERSION],
	])("does not ask for an update when the version is %s", async (_, v) => {
		const data = overview();
		if (v !== undefined) data.overview.latest.audit_rules_version = v;
		adminHostsAPI.getSecurityOverview.mockResolvedValue({ data });
		renderTab();
		expect(
			await screen.findByText("Install auditd and rules"),
		).toBeInTheDocument();
		expect(screen.queryByText("Update audit rules")).not.toBeInTheDocument();
	});

	it("warns about global watch paths left out by the 50-path cap", async () => {
		adminHostsAPI.getSecurityExtraPaths.mockResolvedValueOnce({
			data: {
				paths: ["/etc/a.conf"],
				global: ["/opt/x.conf", "/opt/y.conf"],
				effective: ["/etc/a.conf", "/opt/x.conf"],
				dropped: ["/opt/y.conf"],
			},
		});
		renderTab();
		const alert = await screen.findByRole("alert");
		expect(alert).toHaveTextContent("at most 50 paths");
		expect(alert).toHaveTextContent("/opt/y.conf");
		expect(alert).not.toHaveTextContent("/opt/x.conf");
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
			"Check now",
		]) {
			expect(screen.queryByText(label)).not.toBeInTheDocument();
		}
		expect(screen.getByText("Copy rules")).toBeInTheDocument();
	});

	it("Check now asks the agent and says when it is offline", async () => {
		adminHostsAPI.securityCheckNow
			.mockResolvedValueOnce({ data: { status: "queued" } })
			.mockResolvedValueOnce({ data: { status: "offline" } });
		renderTab(true);
		const button = await screen.findByRole("button", { name: /Check now/ });
		fireEvent.click(button);
		expect(await screen.findByText(/Check requested/)).toBeInTheDocument();
		expect(adminHostsAPI.securityCheckNow).toHaveBeenCalledWith("host-1");
		await waitFor(() => expect(button).not.toBeDisabled());
		fireEvent.click(button);
		expect(await screen.findByText(/The agent is offline/)).toBeInTheDocument();
	});

	it("offers no Check now while the watchdog is off", async () => {
		const off = overview();
		off.overview.settings.enabled = false;
		adminHostsAPI.getSecurityOverview.mockResolvedValue({ data: off });
		renderTab(true);
		expect(await screen.findByText("Security")).toBeInTheDocument();
		expect(
			screen.queryByRole("button", { name: /Check now/ }),
		).not.toBeInTheDocument();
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
		adminHostsAPI.getPatchPriority.mockResolvedValue({
			data: { items: [], counts: {} },
		});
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

const OUTBOUND = {
	id: "ev-out",
	type: "new_outbound",
	severity: "warning",
	evidence: { ip: "10.0.0.4", port: 28787, comm: "nginx", key: "nginx:28787" },
	first_seen: now,
	last_seen: now,
	count: 1,
	resolved_at: null,
	acceptable: true,
};

const UNIT = {
	id: "ev-unit",
	type: "unit_change",
	severity: "warning",
	evidence: { path: "/etc/systemd/system/x.service" },
	first_seen: now,
	last_seen: now,
	count: 1,
	resolved_at: null,
	acceptable: true,
};

const FACTS = [
	{
		id: "fact:far_host",
		code: "far_host",
		params: {},
		text: "10.0.0.4 is Server04, a host PatchMon monitors.",
		limits: false,
	},
	{
		id: "fact:accept_scope",
		code: "accept_scope",
		params: {},
		text: "Accepting allows any program named nginx to reach port 28787 on any address, not only this one.",
		limits: false,
	},
];

function context(over = {}) {
	return {
		event_id: "ev-out",
		host_id: "host-1",
		type: "new_outbound",
		eligible: true,
		hint_eligible: true,
		facts: FACTS,
		max_verdict: "investigate",
		digest: "d1",
		...over,
	};
}

function hintRun(output, over = {}) {
	return {
		id: "run-1",
		feature: "accept_hint",
		status: "ok",
		created_at: now,
		output: {
			items: [{ text: "Server04 serves this port.", cited_ids: [] }],
			...output,
		},
		...over,
	};
}

async function openWhy(events = [OUTBOUND], canManage = true) {
	adminHostsAPI.getSecurityOverview.mockResolvedValue({
		data: overview({ events }),
	});
	renderTab(canManage);
	fireEvent.click(await screen.findByText("Why did this happen?"));
	await screen.findByText("What PatchMon knows");
}

describe("SecurityTab event context", () => {
	beforeEach(() => {
		vi.clearAllMocks();
		aiAPI.getRuns.mockResolvedValue({ data: { runs: [] } });
		hostHealthAPI.getReport.mockResolvedValue({ data: { checks: [] } });
		adminHostsAPI.getPatchPriority.mockResolvedValue({
			data: { items: [], counts: {} },
		});
		adminHostsAPI.acceptSecurityEvent.mockResolvedValue({
			data: { success: true },
		});
	});

	it("shows PatchMon facts for a new outbound event with AI off", async () => {
		adminHostsAPI.getSecurityEventContext.mockResolvedValue({
			data: context(),
		});
		await openWhy();
		expect(adminHostsAPI.getSecurityEventContext).toHaveBeenCalledWith(
			"host-1",
			"ev-out",
		);
		expect(
			screen.getByText("10.0.0.4 is Server04, a host PatchMon monitors."),
		).toBeInTheDocument();
		expect(screen.queryByText("AI opinion")).not.toBeInTheDocument();
		expect(screen.queryByText("Ask AI")).not.toBeInTheDocument();
	});

	it("shows accept scope first", async () => {
		adminHostsAPI.getSecurityEventContext.mockResolvedValue({
			data: context(),
		});
		await openWhy();
		const items = screen
			.getByText("What PatchMon knows")
			.parentElement.querySelectorAll("li");
		expect(items[0].textContent).toMatch(/^Note: Accepting allows any program/);
		expect(items[1].textContent).toMatch(/Server04/);
	});

	it("hides Ask AI for persistence events", async () => {
		adminHostsAPI.getSecurityEventContext.mockResolvedValue({
			data: context({
				event_id: "ev-unit",
				type: "unit_change",
				hint_eligible: false,
				ai_hint_available: true,
			}),
		});
		await openWhy([UNIT]);
		expect(screen.queryByText("Ask AI")).not.toBeInTheDocument();
		expect(screen.queryByText("AI opinion")).not.toBeInTheDocument();
	});

	it("hides Ask AI when accept hints are unavailable", async () => {
		adminHostsAPI.getSecurityEventContext.mockResolvedValue({
			data: context({ ai_hint_available: false, ai_hint_stale: false }),
		});
		await openWhy();
		expect(screen.queryByText("Ask AI")).not.toBeInTheDocument();
	});

	it("hides Ask AI from users who cannot manage hosts, but shows the facts", async () => {
		adminHostsAPI.getSecurityEventContext.mockResolvedValue({
			data: context({ ai_hint_available: true }),
		});
		await openWhy([OUTBOUND], false);
		expect(screen.getByText(/Server04, a host/)).toBeInTheDocument();
		expect(screen.queryByText("Ask AI")).not.toBeInTheDocument();
	});

	it("asks the AI and shows its answer below the facts", async () => {
		const run = hintRun({ verdict: "investigate" });
		adminHostsAPI.getSecurityEventContext
			.mockResolvedValueOnce({
				data: context({ ai_hint_available: true, ai_hint_stale: false }),
			})
			.mockResolvedValue({
				data: context({
					ai_hint_available: true,
					ai_hint_stale: false,
					ai_hint: run,
				}),
			});
		adminHostsAPI.askSecurityEventHint.mockResolvedValue({
			data: { run, cached: false },
		});
		await openWhy();
		fireEvent.click(screen.getByText("Ask AI"));
		expect(await screen.findByText("AI: worth checking")).toBeInTheDocument();
		expect(adminHostsAPI.askSecurityEventHint).toHaveBeenCalledWith(
			"host-1",
			"ev-out",
		);
		expect(screen.getByText("Server04 serves this port.")).toBeInTheDocument();
		expect(screen.getByText(/Written by AI/)).toBeInTheDocument();
		// The facts are refetched so they match what the AI saw.
		await waitFor(() =>
			expect(adminHostsAPI.getSecurityEventContext).toHaveBeenCalledTimes(2),
		);
		// Nothing changed: asking again would only return the cached answer.
		const again = screen.getByText("Ask again").closest("button");
		expect(again).toBeDisabled();
		expect(again).toHaveAttribute(
			"title",
			"Nothing has changed since the last answer",
		);
	});

	it("offers to ask again when the facts changed", async () => {
		adminHostsAPI.getSecurityEventContext.mockResolvedValue({
			data: context({
				ai_hint_available: true,
				ai_hint_stale: true,
				ai_hint: hintRun({ verdict: "investigate" }),
			}),
		});
		await openWhy();
		const again = screen
			.getByText("Ask again (facts changed)")
			.closest("button");
		expect(again).not.toBeDisabled();
	});

	it("does not show a stale probably-expected verdict the facts no longer allow", async () => {
		adminHostsAPI.getSecurityEventContext.mockResolvedValue({
			data: context({
				ai_hint_available: true,
				ai_hint_stale: true,
				max_verdict: "investigate",
				ai_hint: hintRun({ verdict: "likely_expected" }),
			}),
		});
		await openWhy();
		expect(screen.getByText("AI: worth checking")).toBeInTheDocument();
		expect(screen.queryByText("AI: probably expected")).not.toBeInTheDocument();
	});

	it("keeps a stale probably-expected verdict the facts still allow", async () => {
		adminHostsAPI.getSecurityEventContext.mockResolvedValue({
			data: context({
				ai_hint_available: true,
				ai_hint_stale: true,
				max_verdict: "likely_expected",
				ai_hint: hintRun({ verdict: "likely_expected" }),
			}),
		});
		await openWhy();
		expect(screen.getByText("AI: probably expected")).toBeInTheDocument();
	});

	it("offers no context for event types without facts", async () => {
		adminHostsAPI.getSecurityOverview.mockResolvedValue({
			data: overview({
				events: [
					{
						...UNIT,
						id: "ev-cfg",
						type: "config_drift",
						evidence: { path: "/etc/nginx/nginx.conf" },
					},
				],
			}),
		});
		renderTab(true);
		expect(await screen.findByText("Accept as normal")).toBeInTheDocument();
		expect(screen.queryByText("Why did this happen?")).not.toBeInTheDocument();
	});

	it("never renders the verdict in a green badge", async () => {
		adminHostsAPI.getSecurityEventContext.mockResolvedValue({
			data: context({
				ai_hint_available: true,
				ai_hint_stale: false,
				ai_hint: hintRun({ verdict: "likely_expected" }),
			}),
		});
		await openWhy();
		const badge = screen.getByText("AI: probably expected");
		expect(badge.className).toMatch(/bg-blue-50/);
		expect(badge.className).not.toMatch(/green/);
		for (const el of screen.getByTestId("ai-hint").querySelectorAll("*")) {
			expect(String(el.className)).not.toMatch(/green/);
		}
	});

	it("shows the downgrade explanation", async () => {
		adminHostsAPI.getSecurityEventContext.mockResolvedValue({
			data: context({
				ai_hint_available: true,
				ai_hint_stale: false,
				ai_hint: hintRun({
					verdict: "investigate",
					downgraded: true,
					model_verdict: "likely_expected",
				}),
			}),
		});
		await openWhy();
		expect(screen.getByText("AI: worth checking")).toBeInTheDocument();
		expect(screen.queryByText("AI: probably expected")).not.toBeInTheDocument();
		expect(
			screen.getByText(
				/The AI suggested this was expected, but PatchMon's facts/,
			),
		).toBeInTheDocument();
	});

	it("labels a stale hint", async () => {
		adminHostsAPI.getSecurityEventContext.mockResolvedValue({
			data: context({
				ai_hint_available: true,
				ai_hint_stale: true,
				ai_hint: hintRun({ verdict: "investigate" }),
			}),
		});
		await openWhy();
		expect(
			screen.getByText("Facts have changed since this was written"),
		).toBeInTheDocument();
		expect(screen.getByTestId("ai-hint").className).toMatch(/opacity-60/);
	});

	it("says when today's hint budget is used up", async () => {
		adminHostsAPI.getSecurityEventContext.mockResolvedValue({
			data: context({
				ai_hint_available: true,
				ai_hint_stale: false,
				ai_hint: hintRun({}, { status: "budget", output: null }),
			}),
		});
		await openWhy();
		expect(
			screen.getByText("Today's AI budget for accept hints is used up."),
		).toBeInTheDocument();
	});

	it("Accept still needs a click after a likely_expected hint", async () => {
		adminHostsAPI.getSecurityEventContext.mockResolvedValue({
			data: context({
				ai_hint_available: true,
				ai_hint_stale: false,
				ai_hint: hintRun({ verdict: "likely_expected" }),
			}),
		});
		await openWhy();
		await screen.findByText("AI: probably expected");
		const accept = screen.getByText("Accept as normal").closest("button");
		expect(accept).not.toBeDisabled();
		expect(adminHostsAPI.acceptSecurityEvent).not.toHaveBeenCalled();
		// No verdict in the row itself, only inside the panel.
		expect(accept.parentElement.textContent).not.toMatch(/AI:/);
		fireEvent.click(accept);
		await waitFor(() =>
			expect(adminHostsAPI.acceptSecurityEvent).toHaveBeenCalledWith(
				"host-1",
				"ev-out",
			),
		);
	});
});

describe("SecurityTab what changed", () => {
	const DRIFT = {
		id: "ev-drift",
		type: "config_drift",
		severity: "warning",
		evidence: { path: "/etc/cron.d/backup", sha256: "b".repeat(64) },
		first_seen: now,
		last_seen: now,
		count: 1,
		resolved_at: null,
		acceptable: true,
	};
	const UNIT = {
		id: "ev-unit",
		type: "unit_change",
		severity: "warning",
		evidence: { path: "/etc/systemd/system/app.service" },
		first_seen: now,
		last_seen: now,
		count: 1,
		resolved_at: now,
		acceptable: false,
	};

	beforeEach(() => {
		vi.clearAllMocks();
		aiAPI.getRuns.mockResolvedValue({ data: { runs: [] } });
		hostHealthAPI.getReport.mockResolvedValue({ data: { checks: [] } });
		adminHostsAPI.getPatchPriority.mockResolvedValue({
			data: { items: [], counts: {} },
		});
		adminHostsAPI.getSecurityEventContext.mockResolvedValue({
			data: { config_diffs: [], facts: [] },
		});
		adminHostsAPI.getSecurityOverview.mockResolvedValue({
			data: overview({ events: [DRIFT, UNIT] }),
		});
	});

	it("What changed toggle on config_drift and unit_change", async () => {
		renderTab();
		fireEvent.click(await screen.findByText("Show resolved"));
		const toggles = await screen.findAllByText("What changed?");
		expect(toggles).toHaveLength(2);
		const first = toggles[0].closest("button");
		expect(first).toHaveAttribute("aria-expanded", "false");
		fireEvent.click(first);
		expect(first).toHaveAttribute("aria-expanded", "true");
		await screen.findByText(/PatchMon did not capture this change/);
		expect(adminHostsAPI.getSecurityEventContext).toHaveBeenCalledWith(
			"host-1",
			"ev-drift",
		);
		fireEvent.click(toggles[1].closest("button"));
		await waitFor(() =>
			expect(adminHostsAPI.getSecurityEventContext).toHaveBeenCalledWith(
				"host-1",
				"ev-unit",
			),
		);
	});

	it("What changed is not in the accept action row", async () => {
		renderTab();
		const toggle = (await screen.findByText("What changed?")).closest("button");
		const accept = screen.getByText("Accept as normal").closest("button");
		const actionRow = accept.parentElement;
		expect(actionRow.contains(toggle)).toBe(false);
		fireEvent.click(toggle);
		const panel = await screen.findByTestId("config-diff");
		expect(actionRow.contains(panel)).toBe(false);
		// The panel sits below the row's own text.
		const text = screen.getByText(/First seen/);
		expect(
			text.compareDocumentPosition(panel) & Node.DOCUMENT_POSITION_FOLLOWING,
		).toBeTruthy();
	});
});

describe("SecurityTab missing listeners and watched files", () => {
	const MISSING = {
		id: "ev-missing",
		type: "listener_missing",
		severity: "warning",
		evidence: {
			key: "tcp:22",
			proto: "tcp",
			port: 22,
			proc: "sshd",
			misses: 3,
		},
		first_seen: now,
		last_seen: now,
		count: 1,
		resolved_at: null,
		acceptable: false,
	};

	beforeEach(() => {
		vi.clearAllMocks();
		aiAPI.getRuns.mockResolvedValue({ data: { runs: [] } });
		hostHealthAPI.getReport.mockResolvedValue({ data: { checks: [] } });
		adminHostsAPI.getPatchPriority.mockResolvedValue({
			data: { items: [], counts: {} },
		});
		adminHostsAPI.getSecurityOverview.mockResolvedValue({
			data: overview({ events: [MISSING] }),
		});
		adminHostsAPI.getSecurityExtraPaths.mockResolvedValue({
			data: { paths: ["/opt/app/app.conf"], global: ["/etc/myapp/*.conf"] },
		});
		adminHostsAPI.getSecurityFiles.mockResolvedValue({
			data: {
				files: [
					{
						kind: "config",
						path: "/etc/ssh/sshd_config",
						sha256: "a".repeat(64),
						mode: "0600",
						owner: "root:root",
						mtime: now,
						updated_at: now,
						pkg: "openssh-server",
						state: "changed",
						event_id: "ev-drift",
					},
					{
						kind: "unit",
						path: "/etc/systemd/system/app.service",
						sha256: "b".repeat(64),
						mode: "0644",
						owner: "root:root",
						mtime: null,
						updated_at: now,
					},
				],
			},
		});
		adminHostsAPI.stopExpectingSecurityListener.mockResolvedValue({
			data: { key: "tcp:22" },
		});
	});

	it("shows the missing port and its program", async () => {
		renderTab();
		expect(
			await screen.findByText(
				"TCP 22 is no longer listening for 3 reports in a row, last opened by sshd",
			),
		).toBeInTheDocument();
		expect(screen.getByText("Expected port not listening")).toBeInTheDocument();
		// Not acceptable: the way out is to stop expecting the port.
		expect(screen.queryByText("Accept as normal")).not.toBeInTheDocument();
	});

	it("asks before it stops expecting a port, and does nothing on cancel", async () => {
		renderTab();
		fireEvent.click(await screen.findByText("Stop expecting this port"));
		expect(
			await screen.findByText("Stop expecting TCP 22?"),
		).toBeInTheDocument();
		fireEvent.click(screen.getByRole("button", { name: "Cancel" }));
		await waitFor(() =>
			expect(
				screen.queryByText("Stop expecting TCP 22?"),
			).not.toBeInTheDocument(),
		);
		expect(adminHostsAPI.stopExpectingSecurityListener).not.toHaveBeenCalled();

		fireEvent.click(screen.getByText("Stop expecting this port"));
		fireEvent.click(
			await screen.findByRole("button", { name: "Stop expecting" }),
		);
		await waitFor(() =>
			expect(adminHostsAPI.stopExpectingSecurityListener).toHaveBeenCalledWith(
				"host-1",
				"ev-missing",
			),
		);
	});

	it("shows a refusal from the server", async () => {
		adminHostsAPI.stopExpectingSecurityListener.mockRejectedValue(
			Object.assign(new Error("conflict"), {
				response: { data: { error: "event is not a missing listener" } },
			}),
		);
		renderTab();
		fireEvent.click(await screen.findByText("Stop expecting this port"));
		fireEvent.click(
			await screen.findByRole("button", { name: "Stop expecting" }),
		);
		expect(
			await screen.findByText(/event is not a missing listener/),
		).toBeInTheDocument();
	});

	it("hides stop expecting and path editing from users who cannot manage hosts", async () => {
		renderTab(false);
		expect(
			await screen.findByText(/TCP 22 is no longer listening/),
		).toBeInTheDocument();
		expect(await screen.findByText("/opt/app/app.conf")).toBeInTheDocument();
		expect(screen.getByText("/etc/myapp/*.conf")).toBeInTheDocument();
		expect(
			screen.queryByText("Stop expecting this port"),
		).not.toBeInTheDocument();
		expect(screen.queryByRole("textbox")).not.toBeInTheDocument();
		expect(screen.queryByText("Save paths")).not.toBeInTheDocument();
	});

	it("checks host paths before saving and sends them sorted", async () => {
		adminHostsAPI.updateSecurityExtraPaths.mockResolvedValue({
			data: {
				paths: ["/etc/b.conf", "/opt/app/app.conf"],
				global: ["/etc/myapp/*.conf"],
			},
		});
		renderTab();
		const box = await screen.findByLabelText("Extra files for this host");
		expect(box).toHaveValue("/opt/app/app.conf");
		const save = screen.getByRole("button", { name: "Save paths" });
		expect(save).toBeDisabled();

		fireEvent.change(box, {
			target: { value: "/opt/app/app.conf\n/tmp/evil" },
		});
		expect(
			screen.getByText(/\/tmp\/evil: must be under \/etc/),
		).toBeInTheDocument();
		expect(save).toBeDisabled();

		fireEvent.change(box, {
			target: { value: "/opt/app/app.conf\n\n/etc/b.conf\n" },
		});
		expect(save).not.toBeDisabled();
		fireEvent.click(save);
		await waitFor(() =>
			expect(adminHostsAPI.updateSecurityExtraPaths).toHaveBeenCalledWith(
				"host-1",
				["/etc/b.conf", "/opt/app/app.conf"],
			),
		);
		await waitFor(() =>
			expect(box).toHaveValue("/etc/b.conf\n/opt/app/app.conf"),
		);
	});

	it("shows the server's reason when it refuses the paths", async () => {
		adminHostsAPI.updateSecurityExtraPaths.mockRejectedValue(
			Object.assign(new Error("bad"), {
				response: {
					status: 400,
					data: { error: '"/etc/x" is not allowed here' },
				},
			}),
		);
		renderTab();
		const box = await screen.findByLabelText("Extra files for this host");
		fireEvent.change(box, { target: { value: "/etc/x" } });
		fireEvent.click(screen.getByRole("button", { name: "Save paths" }));
		expect(await screen.findByRole("alert")).toHaveTextContent(
			'Not saved: "/etc/x" is not allowed here',
		);
		// What was typed stays, so it can be fixed.
		expect(box).toHaveValue("/etc/x");
	});

	it("shows the admin command split on the tab", async () => {
		const ov = overview();
		ov.overview.latest.privesc = { count: 5, sudo: 3, su: 2 };
		adminHostsAPI.getSecurityOverview.mockResolvedValue({ data: ov });
		renderTab();
		expect(
			await screen.findByText("Admin commands and file access"),
		).toBeInTheDocument();
		expect(screen.getByText("su").closest("div")).toHaveTextContent("2");
	});

	it("lists watched files with mode, owner and modified time without a click", async () => {
		renderTab();
		expect(screen.queryByText("Show watched files")).toBeNull();
		expect(await screen.findByText("/etc/ssh/sshd_config")).toBeInTheDocument();
		expect(adminHostsAPI.getSecurityFiles).toHaveBeenCalledWith("host-1");
		const unitRow = screen
			.getByText("/etc/systemd/system/app.service")
			.closest("tr");
		expect(unitRow).toHaveTextContent("0644");
		expect(unitRow).toHaveTextContent("not reported");
		const sshdRow = screen.getByText("/etc/ssh/sshd_config").closest("tr");
		expect(sshdRow).toHaveTextContent("0600");
		expect(sshdRow).toHaveTextContent(formatDate(now));
		// Package, state and the start of the hash, the whole hash on hover.
		expect(sshdRow).toHaveTextContent("openssh-server");
		expect(sshdRow).toHaveTextContent("Changed");
		expect(sshdRow).toHaveTextContent("a".repeat(12));
		expect(sshdRow).not.toHaveTextContent("a".repeat(13));
		expect(sshdRow.querySelector(`[title="${"a".repeat(64)}"]`)).not.toBeNull();
		// No package, no state from an older server.
		expect(unitRow).toHaveTextContent("none");
		expect(unitRow).toHaveTextContent("?");
	});
});

describe("SecurityTab check interval and baseline reset", () => {
	const withInterval = (intervalS, effective) => {
		const data = overview();
		data.overview.settings = {
			...data.overview.settings,
			interval_s: intervalS,
			effective_interval_s: effective,
		};
		return data;
	};

	beforeEach(() => {
		vi.clearAllMocks();
		adminHostsAPI.getPatchPriority.mockResolvedValue({
			data: { items: [], counts: {} },
		});
		aiAPI.getRuns.mockResolvedValue({ data: { runs: [] } });
		hostHealthAPI.getReport.mockResolvedValue({ data: { checks: [] } });
		adminHostsAPI.updateSecuritySettings.mockResolvedValue({ data: {} });
		adminHostsAPI.resetSecurityBaseline.mockResolvedValue({
			data: { reset: true },
		});
	});

	it("shows the effective interval and saves a custom one with the settings", async () => {
		adminHostsAPI.getSecurityOverview.mockResolvedValue({
			data: withInterval(null, 300),
		});
		renderTab();
		expect(await screen.findByText("5 minutes")).toBeInTheDocument();
		expect(screen.getByText(/the global default\./)).toBeInTheDocument();
		const save = screen.getByRole("button", { name: "Save interval" });
		expect(save).toBeDisabled();
		const seconds = screen.getByLabelText("Seconds between reports");
		expect(seconds).toBeDisabled();
		fireEvent.click(screen.getByRole("radio", { name: /Custom/ }));
		fireEvent.change(seconds, { target: { value: "30" } });
		expect(screen.getByText("Between 60 and 3600 seconds")).toBeInTheDocument();
		expect(save).toBeDisabled();
		fireEvent.change(seconds, { target: { value: "900" } });
		fireEvent.click(save);
		await waitFor(() =>
			expect(adminHostsAPI.updateSecuritySettings).toHaveBeenCalledWith(
				"host-1",
				{
					enabled: true,
					collectors: { auth: true, listeners: true, file_access: true },
					interval_s: 900,
				},
			),
		);
	});

	it("going back to the global default sends null", async () => {
		adminHostsAPI.getSecurityOverview.mockResolvedValue({
			data: withInterval(120, 120),
		});
		renderTab();
		expect(await screen.findByText("2 minutes")).toBeInTheDocument();
		expect(screen.getByLabelText("Seconds between reports")).toHaveValue(120);
		fireEvent.click(screen.getByRole("radio", { name: /global default/ }));
		fireEvent.click(screen.getByRole("button", { name: "Save interval" }));
		await waitFor(() =>
			expect(adminHostsAPI.updateSecuritySettings).toHaveBeenCalledWith(
				"host-1",
				expect.objectContaining({ interval_s: null }),
			),
		);
	});

	it("hides the interval form from people who cannot manage the host", async () => {
		adminHostsAPI.getSecurityOverview.mockResolvedValue({
			data: withInterval(null, 300),
		});
		renderTab(false);
		expect(await screen.findByText("5 minutes")).toBeInTheDocument();
		expect(
			screen.queryByRole("button", { name: "Save interval" }),
		).not.toBeInTheDocument();
		expect(
			screen.queryByRole("button", { name: "Reset baseline" }),
		).not.toBeInTheDocument();
	});

	it("asks before resetting the baseline and keeps accepted items by default", async () => {
		adminHostsAPI.getSecurityOverview.mockResolvedValue({
			data: withInterval(null, 300),
		});
		renderTab();
		fireEvent.click(
			await screen.findByRole("button", { name: "Reset baseline" }),
		);
		const dialog = screen.getByRole("dialog", {
			name: "Reset this host's baseline?",
		});
		expect(dialog).toHaveTextContent(/starts learning\s+again/);
		const keep = screen.getByRole("checkbox", {
			name: /Keep items you accepted or pinned/,
		});
		expect(keep).toBeChecked();
		fireEvent.click(screen.getByRole("button", { name: "Cancel" }));
		expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
		expect(adminHostsAPI.resetSecurityBaseline).not.toHaveBeenCalled();

		fireEvent.click(screen.getByRole("button", { name: "Reset baseline" }));
		fireEvent.click(
			screen.getByRole("checkbox", {
				name: /Keep items you accepted or pinned/,
			}),
		);
		const buttons = screen.getAllByRole("button", { name: "Reset baseline" });
		fireEvent.click(buttons[buttons.length - 1]);
		await waitFor(() =>
			expect(adminHostsAPI.resetSecurityBaseline).toHaveBeenCalledWith(
				"host-1",
				false,
			),
		);
		await waitFor(() =>
			expect(screen.queryByRole("dialog")).not.toBeInTheDocument(),
		);
	});
});

describe("SecurityTab ports and audit timeline", () => {
	beforeEach(() => {
		vi.clearAllMocks();
		adminHostsAPI.getSecurityOverview.mockResolvedValue({ data: overview() });
		adminHostsAPI.getPatchPriority.mockResolvedValue({
			data: { items: [], counts: {} },
		});
		aiAPI.getRuns.mockResolvedValue({ data: { runs: [] } });
		hostHealthAPI.getReport.mockResolvedValue({ data: { checks: [] } });
		adminHostsAPI.acceptSecurityEvent.mockResolvedValue({
			data: { success: true, resolved: 1 },
		});
		adminHostsAPI.changeSecurityBaseline.mockResolvedValue({
			data: { success: true },
		});
		adminHostsAPI.getSecurityListeners.mockResolvedValue({
			data: {
				listeners: [
					{
						proto: "tcp",
						addr: "0.0.0.0",
						port: 4444,
						proc: "nc",
						pkg: "netcat",
						lib_pkgs: [],
						updated_at: now,
						key: "tcp:4444",
						source: "",
						state: "new",
						event_id: "ev-port",
					},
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
				],
				missing: [],
				missing_after: 3,
				learning: false,
			},
		});
	});

	const card = async (title) =>
		(await screen.findByRole("heading", { name: title })).closest(".card");

	it("lists the ports and accepts or pins from the table, then reloads it", async () => {
		renderTab();
		const ports = await card("Listening ports");
		const row = (await within(ports).findByText("TCP 4444")).closest("tr");
		expect(row).toHaveTextContent("netcat");
		fireEvent.click(within(row).getByText("Accept as normal"));
		await waitFor(() =>
			expect(adminHostsAPI.acceptSecurityEvent).toHaveBeenCalledWith(
				"host-1",
				"ev-port",
			),
		);
		await waitFor(() =>
			expect(adminHostsAPI.getSecurityListeners).toHaveBeenCalledTimes(2),
		);
		fireEvent.click(
			within(within(ports).getByText("TCP 22").closest("tr")).getByText("Pin"),
		);
		await waitFor(() =>
			expect(adminHostsAPI.changeSecurityBaseline).toHaveBeenCalledWith(
				"host-1",
				{ kind: "listener", key: "tcp:22", action: "pin" },
			),
		);
	});

	it("shows the audit timeline with the host's audit events", async () => {
		renderTab();
		const timeline = await card("Audit activity over time");
		expect(adminHostsAPI.getSecurityAuditTimeline).toHaveBeenCalledWith(
			"host-1",
			24,
		);
		expect(
			await within(timeline).findByText(/\/tmp\/x.sh/),
		).toBeInTheDocument();
	});

	it("hides the table buttons from users who cannot manage hosts", async () => {
		renderTab(false);
		const ports = await card("Listening ports");
		await within(ports).findByText("TCP 4444");
		expect(within(ports).queryByRole("button")).toBeNull();
	});
});

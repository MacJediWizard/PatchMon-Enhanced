/**
 * Suspicious-program chains, the programs and connections card, and what the
 * Security tab says about checks an old agent does not know.
 */
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen, within } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { beforeEach, describe, expect, it, vi } from "vitest";
import SecurityTab, {
	ActivityCard,
	AuditActivityCard,
} from "../../components/security/SecurityTab";
import { ProcessChain } from "../../components/security/ui";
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

import { adminHostsAPI, aiAPI, hostHealthAPI } from "../../utils/api";

const now = new Date().toISOString();

const webShell = {
	pattern: "web_shell",
	key: "web_shell:sh",
	comm: "sh",
	exe: "/bin/sh",
	chain: ["sh", "php-fpm", "systemd"],
	user: "user_ab12cd34",
	pid: 4242,
	count: 1,
};

describe("ProcessChain", () => {
	it("draws the program first, then what started it", () => {
		render(<ProcessChain evidence={webShell} />);
		const items = within(screen.getByRole("list", { name: "Started by" }))
			.getAllByRole("listitem")
			.map((li) => li.textContent.replace("←", "").trim());
		expect(items).toEqual(["sh", "php-fpm", "systemd"]);
		expect(
			screen.getByText("program /bin/sh · user user_ab12cd34 · pid 4242"),
		).toBeInTheDocument();
	});

	it("draws nothing for a shell surge or empty evidence", () => {
		const { container } = render(
			<>
				<ProcessChain
					evidence={{ pattern: "shell_surge", count: 30, baseline: 3 }}
				/>
				<ProcessChain evidence={null} />
			</>,
		);
		expect(container).toBeEmptyDOMElement();
	});
});

describe("ActivityCard", () => {
	it("stays hidden when the server sends no programs or connections", () => {
		const { container } = render(<ActivityCard latest={{ factors: [] }} />);
		expect(container).toBeEmptyDOMElement();
	});

	it("shows stuck, long-running and high-memory programs", () => {
		render(
			<ActivityCard
				latest={{
					processes: {
						stuck: 2,
						long_running: 5,
						high_mem: [
							{
								comm: "java",
								exe: "/usr/bin/java",
								rss_mb: 2048.4,
								user: "user_11aa22bb",
							},
						],
					},
				}}
			/>,
		);
		expect(screen.getByText("Programs and connections")).toBeInTheDocument();
		expect(screen.getByText("Stuck").nextSibling).toHaveTextContent("2");
		expect(
			screen.getByText("Running over 30 days").nextSibling,
		).toHaveTextContent("5");
		expect(screen.getByText("Using over 1 GB").nextSibling).toHaveTextContent(
			"1",
		);
		expect(screen.getByText("java")).toBeInTheDocument();
		expect(screen.getByText("2,048 MB")).toBeInTheDocument();
		expect(screen.getByText("user_11aa22bb")).toBeInTheDocument();
		expect(screen.queryByText("Outbound connections")).not.toBeInTheDocument();
	});

	it("shows thread counts from newer agents", () => {
		render(
			<ActivityCard
				latest={{
					processes: {
						stuck: 0,
						threads: 1834,
						high_mem: [
							{
								comm: "java",
								exe: "/usr/bin/java",
								rss_mb: 2048,
								threads: 212,
							},
						],
						high_threads: [
							{
								comm: "chrome",
								exe: "/opt/google/chrome/chrome",
								threads: 1450,
							},
						],
					},
				}}
			/>,
		);
		expect(screen.getByText("All threads").nextSibling).toHaveTextContent(
			"1834",
		);
		expect(screen.getByText("Over 1000 threads").nextSibling).toHaveTextContent(
			"1",
		);
		expect(screen.getByText("212")).toBeInTheDocument();
		expect(screen.getByText("Running very many threads")).toBeInTheDocument();
		expect(screen.getByText("chrome")).toBeInTheDocument();
		expect(screen.getByText("1,450")).toBeInTheDocument();
	});

	it("leaves thread counts out when an older agent does not send them", () => {
		render(
			<ActivityCard
				latest={{
					processes: {
						stuck: 0,
						high_mem: [{ comm: "java", rss_mb: 2048 }],
					},
				}}
			/>,
		);
		// Missing means not reported: no tile, no column, never a 0.
		expect(screen.queryByText("Threads")).not.toBeInTheDocument();
		expect(screen.queryByText("All threads")).not.toBeInTheDocument();
		expect(screen.queryByText("Over 1000 threads")).not.toBeInTheDocument();
		expect(
			screen.queryByText("Running very many threads"),
		).not.toBeInTheDocument();
	});

	it("lists connections and notes when the list was cut short", () => {
		render(
			<ActivityCard
				latest={{
					connections: {
						total: 120,
						truncated: true,
						peers: [
							{
								proto: "tcp",
								raddr: "203.0.113.9",
								rport: 443,
								lport: 51234,
								comm: "curl",
								exe: "/usr/bin/curl",
								count: 3,
							},
							{ proto: "tcp6", raddr: "2001:db8::1", rport: 22, comm: "" },
						],
					},
				}}
			/>,
		);
		expect(screen.getByText("120 open")).toBeInTheDocument();
		expect(screen.getByText("203.0.113.9:443")).toBeInTheDocument();
		expect(screen.getByText("[2001:db8::1]:22")).toBeInTheDocument();
		expect(screen.getByText("unknown")).toBeInTheDocument();
		expect(
			screen.getByText(/Only the busiest connections are shown/),
		).toBeInTheDocument();
	});

	it("says when there were no outbound connections", () => {
		render(<ActivityCard latest={{ connections: { total: 0, peers: [] } }} />);
		expect(
			screen.getByText("No outbound connections in the last report."),
		).toBeInTheDocument();
	});
});

function overview() {
	return {
		overview: {
			settings: {
				enabled: true,
				collectors: { auth: true, process_tree: true, connections: true },
			},
			state: {
				phase: "learned",
				sample_count: 80,
				risk_score: 40,
				posture: "HIGH",
				last_report_at: now,
				stale: false,
			},
			latest: {
				collected_at: now,
				received_at: now,
				coverage_ok: 1,
				coverage_total: 3,
				risk_score: 40,
				posture: "HIGH",
				factors: [],
				checks: {
					auth: { status: "ok" },
					process_tree: { status: "ok" },
					connections: {
						status: "unsupported",
						reason: "update the PatchMon agent to use this check",
					},
				},
				processes: { stuck: 1, long_running: 0, high_mem: [] },
			},
			events: [
				{
					id: "ev-proc",
					type: "suspicious_process",
					severity: "critical",
					evidence: webShell,
					first_seen: now,
					last_seen: now,
					count: 1,
					resolved_at: null,
					acceptable: true,
				},
			],
			baseline_keys: [],
			trend: [],
			learning: { learning_samples: 10, learned_samples: 50 },
		},
		recommended: ["auth"],
	};
}

describe("SecurityTab with the new checks", () => {
	beforeEach(() => {
		vi.clearAllMocks();
		adminHostsAPI.getSecurityOverview.mockResolvedValue({ data: overview() });
		aiAPI.getRuns.mockResolvedValue({ data: { runs: [] } });
		hostHealthAPI.getReport.mockResolvedValue({ data: { checks: [] } });
	});

	function renderTab() {
		const queryClient = new QueryClient({
			defaultOptions: { queries: { retry: false } },
		});
		return render(
			<QueryClientProvider client={queryClient}>
				<MemoryRouter>
					<ConfirmProvider>
						<ToastProvider>
							<SecurityTab hostId="host-1" canManage />
						</ToastProvider>
					</ConfirmProvider>
				</MemoryRouter>
			</QueryClientProvider>,
		);
	}

	it("shows a suspicious program with its chain", async () => {
		renderTab();
		expect(
			await screen.findByText(
				"Web server started a shell: sh <- php-fpm <- systemd",
			),
		).toBeInTheDocument();
		expect(
			screen.getByRole("list", { name: "Started by" }),
		).toBeInTheDocument();
		expect(screen.getByText("Programs and connections")).toBeInTheDocument();
	});

	it("asks for an agent update for checks an old agent does not know", async () => {
		renderTab();
		expect(await screen.findByText("Agent update needed")).toBeInTheDocument();
		expect(screen.getByText("Suspicious programs")).toBeInTheDocument();
		expect(screen.getByText("Outbound connections")).toBeInTheDocument();
	});

	it("explains the FreeBSD audit setup", async () => {
		renderTab();
		expect(await screen.findByText("lo,ex,fw,fm")).toBeInTheDocument();
		expect(
			screen.getByText(/One-click install is\s+Linux only/),
		).toBeInTheDocument();
	});
});

describe("AuditActivityCard", () => {
	it("stays hidden when the agent sent none of it", () => {
		const { container } = render(
			<AuditActivityCard latest={{ factors: [] }} />,
		);
		expect(container).toBeEmptyDOMElement();
	});

	it("shows only the total for an older agent", () => {
		render(<AuditActivityCard latest={{ privesc: { count: 4 } }} />);
		expect(screen.getByText("All admin commands")).toBeInTheDocument();
		expect(screen.getByText("4")).toBeInTheDocument();
		for (const tool of ["sudo", "su", "pkexec", "doas"]) {
			expect(screen.queryByText(tool)).toBeNull();
		}
		expect(screen.queryByText(/denials/)).toBeNull();
		expect(screen.queryByText(/Permission or owner changes/)).toBeNull();
	});

	it("shows the split, denials and permission changes side by side", () => {
		render(
			<AuditActivityCard
				latest={{
					privesc: { count: 5, sudo: 3, su: 2, pkexec: 0 },
					mac_denials: {
						lsm: "apparmor",
						mode: "enforcing",
						total: 11,
						truncated: true,
						denials: [
							{
								lsm: "apparmor",
								profile: "/usr/sbin/nginx",
								op: "open",
								class: "file",
								denied: "r",
								comm: "nginx",
								exe: "/usr/sbin/nginx",
								target: "/etc/shadow",
								count: 9,
							},
						],
					},
					file_access: {
						perm_changes: [
							{
								path: "/etc/sudoers",
								exe: "/usr/bin/chmod",
								user: "user_0000000a",
								op: "attr",
								count: 3,
							},
						],
					},
				}}
			/>,
		);
		const tile = (label) => screen.getByText(label).closest("div");
		expect(tile("sudo")).toHaveTextContent("3");
		expect(tile("su")).toHaveTextContent("2");
		expect(tile("pkexec")).toHaveTextContent("0");
		expect(screen.queryByText("doas")).toBeNull();

		expect(
			screen.getByText("AppArmor denials (enforcing): 11"),
		).toBeInTheDocument();
		expect(screen.getByText(/most frequent/)).toBeInTheDocument();
		const denial = screen.getByText("/etc/shadow").closest("tr");
		expect(denial).toHaveTextContent("open (r)");
		expect(denial).toHaveTextContent("nginx /usr/sbin/nginx");
		expect(denial).toHaveTextContent("9");

		const perm = screen.getByText("/etc/sudoers").closest("tr");
		expect(perm).toHaveTextContent("/usr/bin/chmod");
		expect(perm).toHaveTextContent("3");
		expect(screen.queryByText(/user_0000000a/)).toBeNull();
	});

	it("says so when the latest report had no denials or changes", () => {
		render(
			<AuditActivityCard
				latest={{
					mac_denials: { lsm: "selinux", total: 0, denials: [] },
					file_access: { perm_changes: [] },
				}}
			/>,
		);
		expect(screen.getByText("SELinux denials: 0")).toBeInTheDocument();
		expect(
			screen.getByText("No denials in the latest report."),
		).toBeInTheDocument();
		expect(screen.getByText("None in the latest report.")).toBeInTheDocument();
	});
});

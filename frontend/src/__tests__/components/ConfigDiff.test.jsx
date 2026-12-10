/**
 * "What changed?": the captured diff first, PatchMon's rules next, the AI last.
 */

import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { ConfigDiff } from "../../components/security/ConfigDiff";

vi.mock("../../utils/api", async (importOriginal) => ({
	...(await importOriginal()),
	adminHostsAPI: {
		getSecurityEventContext: vi.fn(),
		askSecurityEventExplain: vi.fn(),
	},
}));

import { adminHostsAPI } from "../../utils/api";

const now = new Date().toISOString();

function diff(over = {}) {
	return {
		id: "d1",
		path: "/etc/cron.d/backup",
		source: "config",
		status: "ok",
		lines: [
			{ op: " ", n: 1, text: "SHELL=/bin/sh" },
			{ op: "-", n: 2, text: "0 1 * * * root /usr/bin/backup" },
			{ op: "+", n: 2, text: "0 1 * * * root /tmp/x.sh" },
		],
		added: 1,
		removed: 1,
		redacted: 0,
		truncated: false,
		flags: [],
		pkg_note: "No installed package owns this file.",
		created_at: now,
		current: true,
		...over,
	};
}

function ctx(over = {}) {
	return {
		event_id: "ev-drift",
		type: "config_drift",
		facts: [],
		config_diffs: [diff()],
		explain_eligible: true,
		...over,
	};
}

function explainRun(output, over = {}) {
	return {
		id: "run-1",
		feature: "config_explain",
		status: "ok",
		created_at: now,
		output: {
			items: [{ text: "The job now runs a file from /tmp.", cited_ids: [] }],
			...output,
		},
		...over,
	};
}

function renderDiff(data) {
	adminHostsAPI.getSecurityEventContext.mockResolvedValue({ data });
	const queryClient = new QueryClient({
		defaultOptions: { queries: { retry: false }, mutations: { retry: false } },
	});
	return render(
		<QueryClientProvider client={queryClient}>
			<ConfigDiff hostId="host-1" eventId="ev-drift" canAsk />
		</QueryClientProvider>,
	);
}

describe("ConfigDiff", () => {
	beforeEach(() => vi.clearAllMocks());

	it("renders added and removed lines as text", async () => {
		const evil = "<img src=x onerror=alert(1)>";
		renderDiff(
			ctx({
				config_diffs: [
					diff({
						lines: [
							{ op: "-", n: 2, text: "0 1 * * * root /usr/bin/backup" },
							{ op: "+", n: 2, text: evil },
						],
					}),
				],
			}),
		);
		const added = await screen.findByText(evil);
		expect(added.closest("li")).toHaveAttribute("data-op", "+");
		expect(added.closest("li").className).toMatch(/green/);
		const removed = screen.getByText("0 1 * * * root /usr/bin/backup");
		expect(removed.closest("li").className).toMatch(/red/);
		expect(document.querySelector("img")).toBeNull();
		expect(screen.getByText("+1 −1")).toBeInTheDocument();
		expect(screen.getByText("current")).toBeInTheDocument();
	});

	it("shows redacted pill and hidden-values note", async () => {
		renderDiff(
			ctx({
				config_diffs: [
					diff({
						lines: [{ op: "+", n: 1, text: "DB_PASSWORD=[REDACTED]" }],
						redacted: 2,
						truncated: true,
					}),
				],
			}),
		);
		expect(await screen.findByTestId("redacted-pill")).toBeInTheDocument();
		expect(screen.queryByText(/\[REDACTED\]/)).not.toBeInTheDocument();
		expect(
			screen.getByText("2 values were hidden before leaving the host."),
		).toBeInTheDocument();
		expect(
			screen.getByText("Only part of this change is shown."),
		).toBeInTheDocument();
	});

	it("shows flags from rules", async () => {
		renderDiff(
			ctx({
				config_diffs: [
					diff({
						flags: [
							{
								code: "cron_tmp_exec",
								line: 2,
								text: "A cron job now runs a program from /tmp.",
							},
						],
					}),
				],
			}),
		);
		expect(await screen.findByText("Worth a look")).toBeInTheDocument();
		expect(
			screen.getByText("A cron job now runs a program from /tmp."),
		).toBeInTheDocument();
		expect(
			screen.getByText("No installed package owns this file."),
		).toBeInTheDocument();
	});

	it("shows status copy for withheld file", async () => {
		renderDiff(
			ctx({
				config_diffs: [diff({ status: "withheld", lines: [] })],
				explain_eligible: false,
			}),
		);
		expect(
			await screen.findByText(
				"This file holds password data, so PatchMon never reads its content.",
			),
		).toBeInTheDocument();
	});

	it("shows hidden only copy", async () => {
		renderDiff(
			ctx({
				config_diffs: [diff({ status: "hidden_only", lines: [] })],
				explain_eligible: false,
			}),
		);
		expect(
			await screen.findByText(
				"Only hidden values changed (for example a rotated password or token).",
			),
		).toBeInTheDocument();
	});

	it("shows no +0 −0 counts for a change it cannot show", async () => {
		renderDiff(
			ctx({
				config_diffs: [
					diff({
						id: "d1",
						status: "hidden_only",
						lines: [],
						added: 0,
						removed: 0,
					}),
					diff({
						id: "d2",
						status: "too_large",
						lines: [],
						added: 0,
						removed: 0,
						current: false,
					}),
					diff({
						id: "d3",
						status: "too_many",
						lines: [],
						added: 3,
						removed: 1,
						current: false,
					}),
				],
				explain_eligible: false,
			}),
		);
		await screen.findAllByTestId("config-diff-entry");
		expect(screen.queryByText("+0 −0")).toBeNull();
		expect(screen.getByText("+3 −1")).toBeInTheDocument();
	});

	it("shows not captured copy when no diffs", async () => {
		renderDiff(ctx({ config_diffs: [], explain_eligible: false }));
		expect(
			await screen.findByText(/PatchMon did not capture this change\./),
		).toBeInTheDocument();
		expect(screen.getByText(/SSH, sudo, PAM, cron/)).toBeInTheDocument();
	});

	it("hides Ask AI when ai_explain_available is false", async () => {
		renderDiff(ctx({ ai_explain_available: false }));
		await screen.findByText("0 1 * * * root /tmp/x.sh");
		expect(
			screen.queryByText("Ask AI what this change means"),
		).not.toBeInTheDocument();
		expect(screen.queryByTestId("ai-explain")).not.toBeInTheDocument();
	});

	it("neutral verdict is muted and says not a check", async () => {
		renderDiff(
			ctx({
				ai_explain_available: true,
				ai_explain_stale: false,
				ai_explain: explainRun({ verdict: "neutral" }),
			}),
		);
		const badge = await screen.findByText("AI saw no weakening (not a check)");
		expect(badge.className).not.toMatch(/green|emerald/);
		expect(screen.queryByText(/\bok\b/i)).not.toBeInTheDocument();
		expect(
			screen.getByText(
				"AI can be wrong. It never changes or accepts anything.",
			),
		).toBeInTheDocument();
	});

	it("AI block renders after deterministic content", async () => {
		renderDiff(
			ctx({
				ai_explain_available: true,
				config_diffs: [
					diff({
						flags: [
							{ code: "cron_tmp_exec", line: 2, text: "Runs from /tmp." },
						],
					}),
				],
			}),
		);
		const button = await screen.findByText("Ask AI what this change means");
		const order = [
			screen.getByText("0 1 * * * root /tmp/x.sh"),
			screen.getByText("Runs from /tmp."),
			screen.getByText("No installed package owns this file."),
			button,
		];
		for (let i = 1; i < order.length; i++) {
			expect(
				order[i - 1].compareDocumentPosition(order[i]) &
					Node.DOCUMENT_POSITION_FOLLOWING,
			).toBeTruthy();
		}
	});

	it("shows downgraded note", async () => {
		renderDiff(
			ctx({
				ai_explain_available: true,
				ai_explain: explainRun({
					verdict: "unclear",
					downgraded: true,
					model_verdict: "neutral",
				}),
			}),
		);
		expect(await screen.findByText("AI: unclear")).toBeInTheDocument();
		expect(
			screen.getByText(
				"The AI saw no weakening, but PatchMon's rules found something to look at, so it is shown as unclear.",
			),
		).toBeInTheDocument();
	});

	it("shows stale note", async () => {
		renderDiff(
			ctx({
				ai_explain_available: true,
				ai_explain_stale: true,
				ai_explain: explainRun({ verdict: "weakens" }),
			}),
		);
		expect(await screen.findByText("AI: weakens security")).toBeInTheDocument();
		expect(
			screen.getByText(
				"The change has moved on since this explanation. Ask again.",
			),
		).toBeInTheDocument();
		expect(
			screen.getByText("Ask AI what this change means").closest("button"),
		).not.toBeDisabled();
	});
});

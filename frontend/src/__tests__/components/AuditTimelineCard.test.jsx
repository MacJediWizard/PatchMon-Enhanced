/**
 * The audit timeline: per-report audit counts over a chosen period, their
 * totals, and the host's audit events.
 */

import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import {
	AuditEventList,
	AuditTimelineCard,
	AuditTimelineChart,
	auditTotals,
} from "../../components/security/AuditTimelineCard";

global.ResizeObserver = class {
	observe() {}
	unobserve() {}
	disconnect() {}
};

vi.mock("../../utils/api", async (importOriginal) => ({
	...(await importOriginal()),
	adminHostsAPI: { getSecurityAuditTimeline: vi.fn() },
}));

import { adminHostsAPI } from "../../utils/api";

const now = Date.now();
const at = (hoursAgo) => new Date(now - hoursAgo * 3600_000).toISOString();

const point = (id, hoursAgo, counts = {}) => ({
	report_id: id,
	at: at(hoursAgo),
	privesc: null,
	su: null,
	file_access: null,
	perm_changes: null,
	tmp_exec: null,
	denials: null,
	...counts,
});

const POINTS = [
	point("r1", 3, { privesc: 2, tmp_exec: 0 }),
	point("r2", 2, { privesc: 0, su: 1, tmp_exec: 3, denials: 4 }),
	point("r3", 1, { privesc: 5 }),
];

const renderCard = (events = []) =>
	render(
		<QueryClientProvider
			client={
				new QueryClient({ defaultOptions: { queries: { retry: false } } })
			}
		>
			<AuditTimelineCard hostId="host-1" events={events} />
		</QueryClientProvider>,
	);

describe("auditTotals", () => {
	it("sums each count and keeps never-reported ones null", () => {
		expect(auditTotals(POINTS)).toEqual({
			privesc: 7,
			su: 1,
			file_access: null,
			perm_changes: null,
			tmp_exec: 3,
			denials: 4,
		});
		expect(auditTotals([])).toEqual({
			privesc: null,
			su: null,
			file_access: null,
			perm_changes: null,
			tmp_exec: null,
			denials: null,
		});
	});

	it("ignores values that are not numbers", () => {
		expect(
			auditTotals([point("x", 1, { privesc: "3", su: Number.NaN })]),
		).toMatchObject({ privesc: null, su: null });
	});
});

describe("AuditTimelineChart", () => {
	it("draws the chart when a count was reported", () => {
		render(
			<AuditTimelineChart
				points={POINTS}
				hours={24}
				totals={auditTotals(POINTS)}
			/>,
		);
		expect(screen.getByTestId("audit-timeline-chart")).toBeInTheDocument();
	});

	it("explains an empty period instead of drawing flat zeros", () => {
		const empty = [point("r1", 1)];
		render(
			<AuditTimelineChart
				points={empty}
				hours={24}
				totals={auditTotals(empty)}
			/>,
		);
		expect(screen.queryByTestId("audit-timeline-chart")).toBeNull();
		expect(
			screen.getByText(/No audit counts in this period/),
		).toBeInTheDocument();
	});
});

describe("AuditEventList", () => {
	const ev = (id, type, lastSeen, extra = {}) => ({
		id,
		type,
		severity: "warning",
		evidence: {},
		first_seen: lastSeen,
		last_seen: lastSeen,
		...extra,
	});

	it("lists only audit events, newest first, and marks resolved ones", () => {
		render(
			<AuditEventList
				events={[
					ev("e1", "tmp_exec", at(5), { severity: "critical" }),
					ev("e2", "new_listener", at(1)),
					ev("e3", "mac_denial", at(2), { resolved_at: at(1) }),
					ev("e4", "privesc_anomaly", at(3)),
				]}
			/>,
		);
		const items = screen.getAllByRole("listitem");
		expect(items).toHaveLength(3);
		expect(items[0]).toHaveTextContent("Security module denial");
		expect(items[0]).toHaveTextContent("Resolved");
		expect(items[1]).toHaveTextContent("Unusual admin command use");
		expect(items[2]).toHaveTextContent("Program ran from a temp folder");
		expect(screen.queryByText("New open port")).toBeNull();
	});

	it("caps the list at ten", () => {
		const many = Array.from({ length: 12 }, (_, i) =>
			ev(`e${i}`, "audit_anomaly", at(i + 1)),
		);
		render(<AuditEventList events={many} />);
		expect(screen.getAllByRole("listitem")).toHaveLength(10);
		expect(
			screen.getByText(/Showing the 10 most recent of 12/),
		).toBeInTheDocument();
	});

	it("says when there are none", () => {
		render(<AuditEventList events={[]} />);
		expect(screen.getByText("None recorded.")).toBeInTheDocument();
	});
});

describe("AuditTimelineCard", () => {
	beforeEach(() => vi.clearAllMocks());

	it("loads 24 hours, shows totals, and switches period", async () => {
		adminHostsAPI.getSecurityAuditTimeline.mockResolvedValue({
			data: { hours: 24, points: POINTS, truncated: false },
		});
		renderCard();
		const totals = await screen.findByTestId("audit-timeline-totals");
		expect(adminHostsAPI.getSecurityAuditTimeline).toHaveBeenCalledWith(
			"host-1",
			24,
		);
		expect(screen.getByText("Admin commands").nextSibling).toHaveTextContent(
			"7",
		);
		expect(
			screen.getByText("Sensitive file changes").nextSibling,
		).toHaveTextContent("Not reported");
		expect(totals).toHaveTextContent("Programs run from temp folders3");
		expect(screen.getByRole("button", { name: "24 hours" })).toHaveAttribute(
			"aria-pressed",
			"true",
		);
		expect(
			screen.queryByText(/more reports than the chart can show/),
		).toBeNull();

		fireEvent.click(screen.getByRole("button", { name: "30 days" }));
		await waitFor(() =>
			expect(adminHostsAPI.getSecurityAuditTimeline).toHaveBeenCalledWith(
				"host-1",
				720,
			),
		);
		expect(screen.getByRole("button", { name: "30 days" })).toHaveAttribute(
			"aria-pressed",
			"true",
		);
	});

	it("says when the period was cut short", async () => {
		adminHostsAPI.getSecurityAuditTimeline.mockResolvedValue({
			data: { hours: 720, points: POINTS, truncated: true },
		});
		renderCard();
		expect(
			await screen.findByText(/more reports than the chart can show/),
		).toBeInTheDocument();
	});

	it("shows a load failure and still lists the events", async () => {
		adminHostsAPI.getSecurityAuditTimeline.mockRejectedValue(new Error("boom"));
		renderCard([
			{
				id: "e1",
				type: "tmp_exec",
				severity: "critical",
				evidence: { path: "/tmp/x" },
				first_seen: at(1),
				last_seen: at(1),
			},
		]);
		expect(
			await screen.findByText(/Could not load the audit activity/),
		).toBeInTheDocument();
		expect(
			screen.getByText("Program ran from a temp folder"),
		).toBeInTheDocument();
	});
});

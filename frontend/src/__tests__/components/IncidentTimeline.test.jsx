/**
 * Incident timeline: PatchMon's order, stages and patterns, with the AI story
 * kept apart and labelled.
 */

import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { fireEvent, render, screen, within } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { IncidentTimeline } from "../../components/security/IncidentTimeline";

vi.mock("../../utils/api", async (importOriginal) => ({
	...(await importOriginal()),
	securityAPI: {
		getIncidentTimeline: vi.fn(),
		askIncidentStory: vi.fn(),
	},
}));

import { securityAPI } from "../../utils/api";

const T0 = "2026-12-01T10:00:00Z";
const T1 = "2026-12-01T10:05:00Z";
const T2 = "2026-12-01T10:09:00Z";

function entry(over = {}) {
	return {
		event_id: "ev-1",
		host_id: "h1",
		host_name: "web01",
		type: "brute_force",
		severity: "warning",
		stage: "access",
		stage_label: "Trying to get in",
		member: true,
		evidence: { ip: "203.0.113.9", failures: 12 },
		at: T0,
		ongoing: false,
		first_seen: T0,
		last_seen: T0,
		count: 12,
		resolved_at: null,
		folded: 0,
		...over,
	};
}

function timeline(over = {}) {
	return {
		incident: { id: "inc-1", status: "open" },
		window_start: "2026-12-01T09:30:00Z",
		window_end: "2026-12-01T10:40:00Z",
		entries: [
			entry(),
			entry({
				event_id: "ev-2",
				type: "new_listener",
				stage: "foothold",
				stage_label: "Getting a foothold",
				evidence: { proto: "tcp", port: 4444, proc: "nc" },
				at: T1,
				first_seen: T1,
				member: false,
			}),
			entry({
				event_id: "ev-3",
				host_id: "h2",
				host_name: "db01",
				type: "tmp_exec",
				stage: "execution",
				stage_label: "Running something",
				evidence: { path: "/tmp/x.sh" },
				at: T2,
				first_seen: T2,
			}),
		],
		patterns: [
			{
				id: "pat:login_then_listener:h1",
				code: "login_then_listener",
				label: "Failed logins, then a new listening port",
				host_id: "h1",
				host_name: "web01",
				event_ids: ["ev-1", "ev-2"],
			},
		],
		stages: { access: 1, foothold: 1, execution: 1 },
		truncated: false,
		digest: "x",
		...over,
	};
}

function story(items, over = {}) {
	return {
		id: "run-s",
		feature: "incident_story",
		status: "ok",
		created_at: T2,
		output: { items },
		...over,
	};
}

function renderTL(data) {
	securityAPI.getIncidentTimeline.mockResolvedValue({ data });
	const queryClient = new QueryClient({
		defaultOptions: { queries: { retry: false }, mutations: { retry: false } },
	});
	return render(
		<QueryClientProvider client={queryClient}>
			<MemoryRouter>
				<IncidentTimeline incidentId="inc-1" />
			</MemoryRouter>
		</QueryClientProvider>,
	);
}

describe("IncidentTimeline", () => {
	beforeEach(() => vi.clearAllMocks());

	it("renders entries in order with stage badges", async () => {
		renderTL(timeline());
		const rows = await screen.findAllByTestId("timeline-entry");
		expect(rows).toHaveLength(3);
		expect(within(rows[0]).getByText("Trying to get in")).toBeInTheDocument();
		expect(within(rows[1]).getByText("Getting a foothold")).toBeInTheDocument();
		expect(within(rows[2]).getByText("Running something")).toBeInTheDocument();
		expect(within(rows[2]).getByText("db01").closest("a")).toHaveAttribute(
			"href",
			"/hosts/h2?tab=security",
		);
		expect(within(rows[0]).getByText("part of this incident")).toBeTruthy();
		expect(within(rows[1]).queryByText("part of this incident")).toBeNull();
		expect(screen.getByText(/^Window:/)).toBeInTheDocument();
		expect(screen.getByText("Trying to get in: 1")).toBeInTheDocument();
		expect(securityAPI.getIncidentTimeline).toHaveBeenCalledWith("inc-1");
	});

	it("shows ongoing since for clamped entries", async () => {
		renderTL(
			timeline({
				entries: [
					entry({
						ongoing: true,
						first_seen: "2026-11-30T10:00:00Z",
						at: "2026-12-01T09:30:00Z",
					}),
				],
			}),
		);
		expect(await screen.findByText(/^ongoing since /)).toBeInTheDocument();
	});

	it("renders folded brute force row", async () => {
		renderTL(
			timeline({
				entries: [entry({ event_id: "", folded: 3, count: 60, member: false })],
			}),
		);
		expect(
			await screen.findByText("3 failed-login events, 60 attempts"),
		).toBeInTheDocument();
	});

	it("shows pattern labels from server not AI", async () => {
		renderTL(timeline({ ai_story_available: false }));
		const pattern = await screen.findByTestId("timeline-pattern");
		expect(pattern).toHaveTextContent(
			"Failed logins, then a new listening port on web01",
		);
		expect(screen.getByText("Patterns PatchMon found")).toBeInTheDocument();
		fireEvent.mouseEnter(pattern);
		const rows = screen.getAllByTestId("timeline-entry");
		expect(rows[0]).toHaveAttribute("data-highlighted", "true");
		expect(rows[1]).toHaveAttribute("data-highlighted", "true");
		expect(rows[2]).not.toHaveAttribute("data-highlighted");
	});

	it("pattern highlight works from keyboard focus and click", async () => {
		renderTL(timeline({ ai_story_available: false }));
		const pattern = await screen.findByTestId("timeline-pattern");
		expect(pattern.tagName).toBe("BUTTON");
		const lit = () =>
			screen
				.getAllByTestId("timeline-entry")
				.map((r) => r.getAttribute("data-highlighted") === "true");
		fireEvent.focus(pattern);
		expect(lit()).toEqual([true, true, false]);
		fireEvent.blur(pattern);
		expect(lit()).toEqual([false, false, false]);
		// A click or tap keeps the highlight until clicked again.
		fireEvent.click(pattern);
		expect(pattern).toHaveAttribute("aria-pressed", "true");
		expect(lit()).toEqual([true, true, false]);
		fireEvent.click(pattern);
		expect(lit()).toEqual([false, false, false]);
	});

	it("shows truncated note", async () => {
		renderTL(timeline({ truncated: true }));
		expect(
			await screen.findByText("Showing the first 200 events in this window."),
		).toBeInTheDocument();
	});

	it("hides Ask AI when ai_story_available is false", async () => {
		renderTL(timeline({ ai_story_available: false }));
		await screen.findAllByTestId("timeline-entry");
		expect(screen.queryByText("Ask AI to tell the story")).toBeNull();
		expect(screen.queryByTestId("ai-story")).toBeNull();
	});

	it("story is labelled AI narrative unverified", async () => {
		renderTL(
			timeline({
				ai_story_available: true,
				ai_story_stale: true,
				ai_story: story([
					{ text: "Someone tried passwords on web01.", cited_ids: ["ev-1"] },
				]),
			}),
		);
		expect(
			await screen.findByText("AI narrative, unverified"),
		).toBeInTheDocument();
		expect(
			screen.getByText(
				"New events arrived since this story was written. Ask again.",
			),
		).toBeInTheDocument();
		expect(
			screen.getByText(
				"AI can be wrong. It never resolves or changes anything.",
			),
		).toBeInTheDocument();
		expect(screen.getByText("Ask AI to tell the story")).toBeInTheDocument();
	});

	it("story cites render as event chips", async () => {
		const scroll = vi.fn();
		Element.prototype.scrollIntoView = scroll;
		renderTL(
			timeline({
				ai_story_available: true,
				ai_story: story([
					{
						text: "Then a port opened.",
						cited_ids: ["ev-2", "pat:login_then_listener:h1"],
					},
				]),
			}),
		);
		const chip = await screen.findByTestId("story-cite");
		expect(chip).toHaveTextContent("New open port on web01");
		// The pattern cite shows PatchMon's own label.
		const story_ = screen.getByTestId("ai-story");
		expect(
			within(story_).getByText("Failed logins, then a new listening port"),
		).toBeInTheDocument();
		fireEvent.click(chip);
		expect(scroll).toHaveBeenCalled();
		const rows = screen.getAllByTestId("timeline-entry");
		expect(rows[1]).toHaveAttribute("data-highlighted", "true");
		expect(rows[0]).not.toHaveAttribute("data-highlighted");
		expect(document.activeElement).toBe(rows[1]);
	});

	it("a cite for an event not in the list is plain text", async () => {
		renderTL(
			timeline({
				ai_story_available: true,
				ai_story: story([{ text: "Something else.", cited_ids: ["ev-gone"] }]),
			}),
		);
		expect(await screen.findByTestId("story-cite-missing")).toHaveTextContent(
			"an event not in this list",
		);
		expect(screen.queryByTestId("story-cite")).toBeNull();
	});
});

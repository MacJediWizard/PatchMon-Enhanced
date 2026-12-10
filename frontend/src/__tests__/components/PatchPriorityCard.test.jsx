/**
 * "Patch these first": pending updates ordered by exposure, on a host and
 * across the fleet. The order comes from PatchMon, never from the AI.
 */

import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { beforeEach, describe, expect, it, vi } from "vitest";
import {
	FleetPatchPriorityCard,
	HostPatchPriorityCard,
	portLine,
} from "../../components/security/PatchPriorityCard";

vi.mock("../../utils/api", async (importOriginal) => ({
	...(await importOriginal()),
	adminHostsAPI: {
		getPatchPriority: vi.fn(),
		explainPatchPriority: vi.fn(),
	},
	securityAPI: { getPatchPriority: vi.fn() },
}));

import { adminHostsAPI, securityAPI } from "../../utils/api";

const now = new Date().toISOString();

function item(over) {
	return {
		rank: 1,
		package: "nginx",
		current_version: "1.0",
		available_version: "1.1",
		security: true,
		tier: "exposed_security",
		ports: ["tcp network:443 (nginx)"],
		...over,
	};
}

function hostData(over = {}) {
	return {
		host_id: "host-1",
		exposure_known: true,
		items: [
			item({}),
			item({
				rank: 2,
				package: "redis",
				tier: "exposed",
				security: false,
				ports: ["tcp network:6379 (redis-server)"],
			}),
			item({
				rank: 3,
				package: "postgresql",
				tier: "local_only",
				ports: ["tcp loopback:5432 (postgres)"],
			}),
			item({
				rank: 4,
				package: "vim",
				tier: "no_listener_linked",
				security: false,
				ports: [],
			}),
		],
		counts: {},
		digest: "d1",
		...over,
	};
}

function renderWith(node) {
	const queryClient = new QueryClient({
		defaultOptions: { queries: { retry: false }, mutations: { retry: false } },
	});
	return render(
		<QueryClientProvider client={queryClient}>
			<MemoryRouter>{node}</MemoryRouter>
		</QueryClientProvider>,
	);
}

describe("HostPatchPriorityCard", () => {
	beforeEach(() => vi.clearAllMocks());

	it("orders tiers and labels them", async () => {
		adminHostsAPI.getPatchPriority.mockResolvedValue({ data: hostData() });
		renderWith(<HostPatchPriorityCard hostId="host-1" />);
		expect(await screen.findByText("Patch these first")).toBeInTheDocument();
		expect(adminHostsAPI.getPatchPriority).toHaveBeenCalledWith("host-1");
		expect(
			screen.getByText(/Firewalls are not taken into account/),
		).toBeInTheDocument();
		const rows = [...screen.getAllByRole("listitem")].map(
			(li) => li.textContent,
		);
		expect(rows[0]).toMatch(
			/^nginx.*Security update, reachable from the network/,
		);
		expect(rows[1]).toMatch(/^redis.*Update, reachable from the network/);
		expect(rows[2]).toMatch(
			/^postgresql.*Update, only reachable from this host/,
		);
		expect(rows[3]).toMatch(/^vim.*No listening port linked to this package/);
		expect(
			screen.getByText("Security update, reachable from the network").className,
		).toMatch(/red/);
		// A loopback-only security update the risk score still counts.
		expect(rows[2]).toMatch(/Counted in the risk score/);
		expect(rows[0]).not.toMatch(/Counted in the risk score/);
		// No AI parts without the ai keys.
		expect(screen.queryByText("Explain")).not.toBeInTheDocument();
	});

	it("shows kernel and library tier", async () => {
		adminHostsAPI.getPatchPriority.mockResolvedValue({
			data: hostData({
				items: [
					item({
						package: "linux-image-6.1",
						tier: "kernel_or_library",
						via: "kernel",
						ports: [],
					}),
					item({
						package: "libssl3",
						tier: "exposed_security",
						via: "library",
						ports: ["tcp network:443 (nginx)"],
					}),
				],
			}),
		});
		renderWith(<HostPatchPriorityCard hostId="host-1" />);
		expect(
			await screen.findByText(
				"Security update to the kernel or a core library",
			),
		).toBeInTheDocument();
		expect(screen.getByText("Kernel")).toBeInTheDocument();
		expect(
			screen.getByText("tcp network:443 (used by nginx)"),
		).toBeInTheDocument();
		expect(portLine("tcp network:443 (nginx)", "")).toBe(
			"tcp network:443 (nginx)",
		);
	});

	it("explains unknown exposure notes", async () => {
		for (const [note, text] of [
			["no_listeners", /Turn on the security watchdog's listening ports check/],
			[
				"owners_unknown",
				/could not tell which package owns most listening ports/,
			],
			["windows", /Windows updates cannot be matched to programs/],
			["watchdog_off", /The security watchdog is off for this host/],
		]) {
			adminHostsAPI.getPatchPriority.mockResolvedValue({
				data: hostData({
					exposure_known: false,
					exposure_note: note,
					items: [item({ tier: "unknown", ports: [] })],
				}),
			});
			const { unmount } = renderWith(<HostPatchPriorityCard hostId="host-1" />);
			expect(await screen.findByText(text)).toBeInTheDocument();
			expect(screen.getByText("Exposure unknown")).toBeInTheDocument();
			unmount();
		}
	});

	it("is hidden when there are no pending updates", async () => {
		adminHostsAPI.getPatchPriority.mockResolvedValue({
			data: hostData({ items: [] }),
		});
		renderWith(<HostPatchPriorityCard hostId="host-1" />);
		await waitFor(() =>
			expect(adminHostsAPI.getPatchPriority).toHaveBeenCalled(),
		);
		expect(screen.queryByText("Patch these first")).not.toBeInTheDocument();
	});

	it("shows the AI note with the warning", async () => {
		const fresh = {
			id: "n2",
			feature: "patch_priority",
			status: "ok",
			created_at: now,
			output: {
				items: [{ text: "nginx faces the network.", cited_ids: [] }],
			},
		};
		adminHostsAPI.getPatchPriority
			.mockResolvedValueOnce({
				data: hostData({
					ai_note_available: true,
					ai_note_stale: true,
					ai_note: {
						id: "n1",
						feature: "patch_priority",
						status: "ok",
						created_at: now,
						output: { items: [{ text: "Old note.", cited_ids: [] }] },
					},
				}),
			})
			.mockResolvedValue({
				data: hostData({
					ai_note_available: true,
					ai_note_stale: false,
					ai_note: fresh,
				}),
			});
		adminHostsAPI.explainPatchPriority.mockResolvedValue({
			data: { run: fresh, cached: false },
		});
		renderWith(<HostPatchPriorityCard hostId="host-1" />);
		expect(await screen.findByText("Old note.")).toBeInTheDocument();
		expect(
			screen.getByText(/The updates have changed since this was written/),
		).toBeInTheDocument();
		expect(screen.getByText(/Written by AI/)).toBeInTheDocument();
		fireEvent.click(screen.getByText("Explain again (updates changed)"));
		expect(
			await screen.findByText("nginx faces the network."),
		).toBeInTheDocument();
		expect(adminHostsAPI.explainPatchPriority).toHaveBeenCalledWith("host-1");
		expect(screen.queryByText(/have changed since/)).not.toBeInTheDocument();
		// The list is refetched so it matches what the AI was given.
		await waitFor(() =>
			expect(adminHostsAPI.getPatchPriority).toHaveBeenCalledTimes(2),
		);
		// Nothing changed since: asking again would only return the same note.
		const again = screen.getByText("Explain").closest("button");
		expect(again).toBeDisabled();
		expect(again).toHaveAttribute(
			"title",
			"Nothing has changed since the last answer",
		);
		// The order is unchanged by the note.
		expect(screen.getAllByRole("listitem")[0].textContent).toMatch(/^nginx/);
	});

	it("shows a load failure instead of hiding the card", async () => {
		adminHostsAPI.getPatchPriority.mockRejectedValue({
			response: { status: 500, data: { error: "database down" } },
			message: "Request failed with status code 500",
		});
		renderWith(<HostPatchPriorityCard hostId="host-1" />);
		expect(await screen.findByText(/Could not load/)).toBeInTheDocument();
		expect(screen.getByText("Patch these first")).toBeInTheDocument();
	});

	it("stays hidden on a server without the endpoint", async () => {
		adminHostsAPI.getPatchPriority.mockRejectedValue({
			response: { status: 404 },
			message: "Request failed with status code 404",
		});
		renderWith(<HostPatchPriorityCard hostId="host-1" />);
		await waitFor(() =>
			expect(adminHostsAPI.getPatchPriority).toHaveBeenCalled(),
		);
		expect(screen.queryByText("Patch these first")).not.toBeInTheDocument();
		expect(screen.queryByText(/Could not load/)).not.toBeInTheDocument();
	});
});

describe("FleetPatchPriorityCard", () => {
	beforeEach(() => vi.clearAllMocks());

	it("fleet card links each row to its host", async () => {
		securityAPI.getPatchPriority.mockResolvedValue({
			data: {
				items: [
					{ ...item({}), host_id: "h-1", host_name: "web-1" },
					{
						...item({ package: "redis", tier: "exposed" }),
						host_id: "h-2",
						host_name: "",
					},
				],
				counts: {},
				hosts_without_listeners: 2,
			},
		});
		renderWith(<FleetPatchPriorityCard />);
		const web = await screen.findByText("web-1");
		expect(securityAPI.getPatchPriority).toHaveBeenCalledWith(50);
		expect(web.closest("a")).toHaveAttribute("href", "/hosts/h-1?tab=security");
		expect(screen.getByText("h-2").closest("a")).toHaveAttribute(
			"href",
			"/hosts/h-2?tab=security",
		);
		expect(
			screen.getByText(/2 hosts do not report their listening ports/),
		).toBeInTheDocument();
	});

	it("says when nothing is exposed", async () => {
		securityAPI.getPatchPriority.mockResolvedValue({
			data: { items: [], counts: {}, hosts_without_listeners: 0 },
		});
		renderWith(<FleetPatchPriorityCard />);
		expect(
			await screen.findByText("No pending updates reachable from the network."),
		).toBeInTheDocument();
	});
});

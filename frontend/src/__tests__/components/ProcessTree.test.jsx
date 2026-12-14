/**
 * The process explorer: building the tree from the agent's flat list,
 * search, sort, expand and collapse, and the card's loading rules.
 */

import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { fireEvent, render, screen, within } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import ProcessTreeCard, {
	buildTree,
	filterTree,
	formatAge,
	formatMemory,
	procFlags,
	sortTree,
	visibleRows,
} from "../../components/security/ProcessTree";

vi.mock("../../utils/api", async (importOriginal) => ({
	...(await importOriginal()),
	adminHostsAPI: { getSecurityProcesses: vi.fn() },
}));

import { adminHostsAPI } from "../../utils/api";

const p = (pid, ppid, comm, extra = {}) => ({
	pid,
	ppid,
	comm,
	rss_mb: 10,
	threads: 1,
	fds: 4,
	age_s: 120,
	state: "S",
	...extra,
});

const PROCS = [
	p(1, 0, "systemd", { exe: "/usr/lib/systemd/systemd" }),
	p(200, 1, "nginx", { rss_mb: 2048, exe: "/usr/sbin/nginx" }),
	p(201, 200, "nginx-worker", { rss_mb: 300, threads: 4 }),
	p(202, 200, "php-fpm", { rss_mb: 500, user: "user_0a1b2c3d" }),
	p(300, 1, "sshd", { rss_mb: 5, age_s: 9_000_000 }),
	p(400, 9999, "orphan", { rss_mb: 1 }),
];

const pidsOf = (roots) => roots.map((n) => n.proc.pid);
const flat = (roots) =>
	visibleRows(roots, new Set()).map((r) => r.node.proc.pid);

describe("buildTree", () => {
	it("nests each program under its parent and keeps orphans at the top", () => {
		const roots = buildTree(PROCS);
		expect(pidsOf(roots)).toEqual([1, 400]);
		expect(pidsOf(roots[0].children)).toEqual([200, 300]);
		expect(pidsOf(roots[0].children[0].children)).toEqual([201, 202]);
	});

	it("survives self-parents, loops, duplicates and junk", () => {
		const roots = buildTree([
			p(5, 5, "self"),
			p(10, 11, "a"),
			p(11, 12, "b"),
			p(12, 10, "c"),
			p(13, 12, "under-loop"),
			p(5, 0, "duplicate"),
			{ pid: -1, ppid: 0, comm: "bad" },
			null,
		]);
		// The loop 10 → 11 → 12 → 10 is broken at its lowest process ID.
		expect(pidsOf(roots)).toEqual([5, 10]);
		expect(roots[0].proc.comm).toBe("self");
		expect(flat(roots)).toEqual([5, 10, 12, 11, 13]);
		expect(buildTree(undefined)).toEqual([]);
	});

	it("gives the same tree whatever the order of the list", () => {
		const shuffled = [...PROCS].reverse();
		expect(flat(buildTree(shuffled))).toEqual(flat(buildTree(PROCS)));
	});
});

describe("filterTree", () => {
	const roots = buildTree(PROCS);

	it("keeps matches with the programs that started them", () => {
		expect(flat(filterTree(roots, "PHP"))).toEqual([1, 200, 202]);
		expect(flat(filterTree(roots, "/usr/sbin"))).toEqual([1, 200]);
		expect(flat(filterTree(roots, "user_0a1b"))).toEqual([1, 200, 202]);
		expect(flat(filterTree(roots, "300"))).toEqual([1, 300]);
	});

	it("matches process IDs exactly, not as part of a number", () => {
		expect(flat(filterTree(roots, "20"))).toEqual([]);
	});

	it("keeps everything for an empty search", () => {
		expect(filterTree(roots, "  ")).toBe(roots);
	});
});

describe("sortTree", () => {
	const roots = buildTree(PROCS);

	it("orders every level, largest first", () => {
		const sorted = sortTree(roots, "rss_mb", true);
		expect(pidsOf(sorted[0].children)).toEqual([200, 300]);
		expect(pidsOf(sorted[0].children[0].children)).toEqual([202, 201]);
	});

	it("sorts by name, age and threads both ways", () => {
		const byName = sortTree(roots, "comm", false);
		expect(pidsOf(byName)).toEqual([400, 1]); // "orphan" before "systemd"
		expect(pidsOf(byName[1].children)).toEqual([200, 300]);
		expect(pidsOf(sortTree(roots, "comm", true))).toEqual([1, 400]);
		expect(pidsOf(sortTree(roots, "age_s", true)[0].children)).toEqual([
			300, 200,
		]);
		const kids = sortTree(roots, "threads", false)[0].children[0].children;
		expect(pidsOf(kids)).toEqual([202, 201]);
		// Ties fall back to the process ID; the input is not changed.
		expect(pidsOf(sortTree(roots, "fds", true))).toEqual([1, 400]);
		expect(pidsOf(roots[0].children)).toEqual([200, 300]);
	});
});

describe("procFlags and formatting", () => {
	it("flags what stands out", () => {
		const labels = (x) => procFlags(x).map((f) => f.label);
		expect(labels(p(1, 0, "x", { state: "Z" }))).toEqual(["Zombie"]);
		expect(labels(p(1, 0, "x", { state: "D" }))).toEqual(["Waiting on disk"]);
		expect(labels(p(1, 0, "x", { rss_mb: 1024 }))).toEqual(["Over 1 GB"]);
		expect(labels(p(1, 0, "x", { threads: 1001 }))).toEqual([
			"Over 1000 threads",
		]);
		expect(labels(p(1, 0, "x", { fds: 100 }))).toEqual(["Many open files"]);
		// Windows sends no state, and counts handles: a higher bar.
		expect(labels(p(1, 0, "x", { fds: 500, state: "" }))).toEqual([]);
		expect(labels(p(1, 0, "x", { fds: 10000, state: "" }))).toEqual([
			"Many open files",
		]);
		expect(labels(p(1, 0, "x"))).toEqual([]);
	});

	it("formats memory and running time in plain words", () => {
		expect(formatMemory(40)).toBe("40 MB");
		expect(formatMemory(2048)).toBe("2.0 GB");
		expect(formatAge(30)).toBe("under a minute");
		expect(formatAge(60)).toBe("1 minute");
		expect(formatAge(7200)).toBe("2 hours");
		expect(formatAge(86400 * 3)).toBe("3 days");
		expect(formatAge(0)).toBe("");
	});
});

describe("ProcessTreeCard", () => {
	beforeEach(() => vi.clearAllMocks());

	const renderCard = () =>
		render(
			<QueryClientProvider
				client={
					new QueryClient({ defaultOptions: { queries: { retry: false } } })
				}
			>
				<ProcessTreeCard hostId="h1" />
			</QueryClientProvider>,
		);
	const open = () =>
		fireEvent.click(
			screen.getByRole("button", { name: "Show running programs" }),
		);
	const reply = (data) =>
		adminHostsAPI.getSecurityProcesses.mockResolvedValue({ data });
	const LIST = {
		available: true,
		collected_at: new Date().toISOString(),
		total: 180,
		truncated: true,
		dropped: 2,
		processes: PROCS,
	};
	const names = () =>
		screen
			.getAllByRole("row")
			.slice(1)
			.map((r) => within(r).getAllByRole("cell")[0].textContent);

	it("asks for nothing until it is opened", async () => {
		reply(LIST);
		renderCard();
		expect(adminHostsAPI.getSecurityProcesses).not.toHaveBeenCalled();
		expect(screen.queryByRole("table")).not.toBeInTheDocument();
		open();
		expect(await screen.findByText("systemd")).toBeInTheDocument();
		expect(adminHostsAPI.getSecurityProcesses).toHaveBeenCalledWith("h1");
	});

	it("shows the tree, flags, and the truncated and dropped notes", async () => {
		reply(LIST);
		renderCard();
		open();
		await screen.findByText("systemd");
		expect(names()[0]).toMatch(/^systemd/);
		expect(names()[1]).toMatch(/^nginxOver 1 GB/);
		expect(
			screen.getByText(/Showing 6 of 180 programs: the ones that stand out/),
		).toBeInTheDocument();
		expect(
			screen.getByText(/2 entries from the agent could not be read/),
		).toBeInTheDocument();
		expect(screen.getByText("user_0a1b2c3d")).toBeInTheDocument();
	});

	it("collapses and expands branches", async () => {
		reply(LIST);
		renderCard();
		open();
		await screen.findByText("php-fpm");
		fireEvent.click(
			screen.getByRole("button", { name: "Hide the programs nginx started" }),
		);
		expect(screen.queryByText("php-fpm")).not.toBeInTheDocument();
		fireEvent.click(
			screen.getByRole("button", { name: "Show the programs nginx started" }),
		);
		expect(screen.getByText("php-fpm")).toBeInTheDocument();
		fireEvent.click(screen.getByRole("button", { name: "Collapse all" }));
		expect(names()).toHaveLength(2); // systemd and the orphan
		fireEvent.click(screen.getByRole("button", { name: "Expand all" }));
		expect(names()).toHaveLength(6);
	});

	it("searches, keeping the matching branch, and sorts", async () => {
		reply(LIST);
		renderCard();
		open();
		await screen.findByText("systemd");
		fireEvent.click(screen.getByRole("button", { name: "Collapse all" }));
		const search = screen.getByLabelText("Search programs");
		fireEvent.change(search, { target: { value: "php" } });
		// A search opens collapsed branches to show the match.
		expect(names().map((n) => n.split(/[A-Z/]/)[0])).toEqual([
			"systemd",
			"nginx",
			"php-fpm",
		]);
		fireEvent.change(search, { target: { value: "nothing-here" } });
		expect(
			screen.getByText('No programs match "nothing-here".'),
		).toBeInTheDocument();
		fireEvent.change(search, { target: { value: "" } });
		fireEvent.click(screen.getByRole("button", { name: "Expand all" }));

		fireEvent.change(screen.getByLabelText("Sort by"), {
			target: { value: "age_s" },
		});
		expect(names()[1]).toMatch(/^sshd/);
		fireEvent.click(screen.getByRole("button", { name: "Largest first" }));
		expect(
			screen.getByRole("button", { name: "Smallest first" }),
		).toBeVisible();
		expect(names()[1]).toMatch(/^nginx/);
	});

	it("explains why there is no list", async () => {
		reply({
			available: false,
			reason: "update the PatchMon agent to use this check",
			processes: [],
		});
		renderCard();
		open();
		expect(
			await screen.findByText(
				"The list of running programs is not available: update the PatchMon agent to use this check.",
			),
		).toBeInTheDocument();
		expect(screen.queryByRole("table")).not.toBeInTheDocument();
	});

	it("shows a load error", async () => {
		adminHostsAPI.getSecurityProcesses.mockRejectedValue(new Error("boom"));
		renderCard();
		open();
		expect(
			await screen.findByText(/Could not load the running programs/),
		).toBeInTheDocument();
	});
});

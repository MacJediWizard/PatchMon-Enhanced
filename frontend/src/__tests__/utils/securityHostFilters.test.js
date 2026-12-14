import { describe, expect, it } from "vitest";
import {
	ATTENTION_FILTER,
	filterHosts,
	postureFilterOptions,
	SORT_COLUMNS,
	sortHosts,
} from "../../components/security/securityHostFilters";

const h = (over) => ({
	host_id: over.name,
	posture: "HEALTHY",
	risk_score: 0,
	coverage_ok: 4,
	coverage_total: 4,
	open_events: 0,
	critical_events: 0,
	last_report_at: "2026-12-14T10:00:00Z",
	...over,
});

const HOSTS = [
	h({ name: "web-1", posture: "HIGH", risk_score: 60, open_events: 3 }),
	h({ name: "db-1", posture: "STALE", risk_score: 90, last_report_at: null }),
	h({ name: "app-1", posture: "LOW", risk_score: 10, critical_events: 1 }),
	h({
		name: "Cache-1",
		posture: "CRITICAL",
		risk_score: 95,
		coverage_ok: 1,
		coverage_total: 4,
	}),
	h({ name: "new-1", posture: "WAITING", risk_score: null, coverage_ok: 0 }),
	h({ name: "edge-1", posture: "ELEVATED", risk_score: 30 }),
];

const names = (list) => list.map((x) => x.name);

describe("sortHosts", () => {
	it("sorts by risk, hosts with no current score last either way", () => {
		expect(names(sortHosts(HOSTS, { key: "risk", dir: "desc" }))).toEqual([
			"Cache-1",
			"web-1",
			"edge-1",
			"app-1",
			"db-1",
			"new-1",
		]);
		expect(names(sortHosts(HOSTS, { key: "risk", dir: "asc" }))).toEqual([
			"app-1",
			"edge-1",
			"web-1",
			"Cache-1",
			"db-1",
			"new-1",
		]);
	});

	it("sorts by status worst first", () => {
		expect(names(sortHosts(HOSTS, { key: "posture", dir: "desc" }))).toEqual([
			"Cache-1",
			"web-1",
			"edge-1",
			"db-1",
			"new-1",
			"app-1",
		]);
	});

	it("puts a status it does not know below the known ones", () => {
		const list = [...HOSTS, h({ name: "odd-1", posture: "SOMETHING_NEW" })];
		const sorted = names(sortHosts(list, { key: "posture", dir: "desc" }));
		expect(sorted.at(-1)).toBe("odd-1");
	});

	it("sorts names A to Z without caring about case", () => {
		expect(names(sortHosts(HOSTS, { key: "name", dir: "asc" }))).toEqual([
			"app-1",
			"Cache-1",
			"db-1",
			"edge-1",
			"new-1",
			"web-1",
		]);
	});

	it("puts critical events ahead of a larger count of other events", () => {
		expect(
			names(sortHosts(HOSTS, { key: "events", dir: "desc" })).slice(0, 2),
		).toEqual(["app-1", "web-1"]);
	});

	it("sorts by checks working and by last report, never-reported last", () => {
		expect(
			names(sortHosts(HOSTS, { key: "coverage", dir: "asc" })).slice(0, 2),
		).toEqual(["new-1", "Cache-1"]);
		expect(
			names(sortHosts(HOSTS, { key: "last_report", dir: "asc" })).at(-1),
		).toBe("db-1");
		expect(
			names(sortHosts(HOSTS, { key: "last_report", dir: "desc" })).at(-1),
		).toBe("db-1");
	});

	it("leaves the order alone for an unknown column and does not change the input", () => {
		const before = names(HOSTS);
		expect(names(sortHosts(HOSTS, { key: "evil", dir: "asc" }))).toEqual(
			before,
		);
		sortHosts(HOSTS, { key: "risk", dir: "desc" });
		expect(names(HOSTS)).toEqual(before);
	});

	it("gives every column a first-click direction", () => {
		for (const dir of Object.values(SORT_COLUMNS)) {
			expect(["asc", "desc"]).toContain(dir);
		}
	});
});

describe("filterHosts", () => {
	it("keeps every host with no filter", () => {
		expect(filterHosts(HOSTS)).toHaveLength(HOSTS.length);
	});

	it("filters by one status or by need a look", () => {
		expect(names(filterHosts(HOSTS, { posture: "STALE" }))).toEqual(["db-1"]);
		expect(
			names(filterHosts(HOSTS, { posture: ATTENTION_FILTER })).sort(),
		).toEqual(["Cache-1", "edge-1", "web-1"]);
	});

	it("matches text in the name, id or status label, any case", () => {
		expect(names(filterHosts(HOSTS, { text: "  CACHE " }))).toEqual([
			"Cache-1",
		]);
		expect(names(filterHosts(HOSTS, { text: "no recent" }))).toEqual(["db-1"]);
		expect(names(filterHosts(HOSTS, { posture: "HIGH", text: "db" }))).toEqual(
			[],
		);
	});
});

describe("postureFilterOptions", () => {
	it("lists statuses with hosts, worst first, unknown ones at the end", () => {
		expect(
			postureFilterOptions({ LOW: 2, CRITICAL: 1, STALE: 0, NEW_ONE: 1 }),
		).toEqual([
			{ value: "CRITICAL", label: "Critical", count: 1 },
			{ value: "LOW", label: "Low risk", count: 2 },
			{ value: "NEW_ONE", label: "NEW_ONE", count: 1 },
		]);
	});
});

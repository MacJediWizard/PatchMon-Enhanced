import { describe, expect, it } from "vitest";
import { checkNowSummary } from "../../components/security/CheckNowButton";

describe("checkNowSummary", () => {
	it("counts queued and already queued together", () => {
		expect(checkNowSummary({ queued: 2, already_queued: 1, offline: 0 })).toBe(
			"3 hosts asked to check now.",
		);
	});
	it("names offline and failed hosts", () => {
		expect(
			checkNowSummary({ queued: 1, already_queued: 0, offline: 2, failed: 1 }),
		).toBe("1 host asked to check now, 2 offline, 1 could not be asked.");
	});
	it("says so when there was nothing to check", () => {
		expect(checkNowSummary({ queued: 0, offline: 0 })).toBe(
			"No watched hosts to check.",
		);
	});
});

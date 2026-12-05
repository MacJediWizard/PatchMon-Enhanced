import { describe, expect, it } from "vitest";
import {
	hostComplianceStatus,
	scannerSetupSummary,
} from "../../utils/complianceStatus";

describe("hostComplianceStatus", () => {
	it("prefers the server-computed status", () => {
		expect(
			hostComplianceStatus({
				compliance_status: "warning",
				score: 10,
				failed: 5,
			}),
		).toBe("warning");
	});

	it.each([
		[{ score: 85, failed: 2 }, "compliant"],
		[{ score: 70, failed: 4 }, "warning"],
		[{ score: 30, failed: 0 }, "warning"],
		[{ score: 30, failed: 3 }, "critical"],
	])("falls back to score and failures for %o", (row, expected) => {
		expect(hostComplianceStatus(row)).toBe(expected);
	});
});

describe("scannerSetupSummary", () => {
	it("treats a missing scanner without install events as not installed", () => {
		expect(
			scannerSetupSummary({
				status: "error",
				message: "All compliance tools failed to install",
				components: {
					openscap: "failed",
					"docker-bench": "unavailable",
					"oscap-docker": "unavailable",
				},
				install_events: [],
			}),
		).toEqual({
			installFailed: false,
			missing: ["openscap"],
			missingText: "Not installed or not working: openscap.",
		});
	});

	it("reports an install failure only when an install event failed", () => {
		const s = scannerSetupSummary({
			status: "error",
			components: { openscap: "failed" },
			install_events: [
				{ step: "detect_os", status: "done" },
				{ step: "install_openscap", status: "failed" },
			],
		});
		expect(s.installFailed).toBe(true);
	});

	it("lists missing components in a stable order", () => {
		expect(
			scannerSetupSummary({
				components: {
					"oscap-docker": "failed",
					openscap: "failed",
					"docker-bench": "ready",
				},
			}).missing,
		).toEqual(["openscap", "oscap-docker"]);
	});

	it("handles a status with no components or events", () => {
		expect(scannerSetupSummary(undefined)).toEqual({
			installFailed: false,
			missing: [],
			missingText: "",
		});
	});
});

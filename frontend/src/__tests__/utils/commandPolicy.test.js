/**
 * AI command policy: the allow list checks mirror the server's
 * ValidatePolicyConfig, so a list that passes here is not refused on save.
 */
import { describe, expect, it } from "vitest";
import {
	checkAllowEntry,
	checkAllowlist,
	MAX_ALLOWLIST_ENTRIES,
	policyChangeNote,
	samePolicy,
} from "../../utils/commandPolicy";

describe("checkAllowEntry", () => {
	it("accepts one line up to 200 characters", () => {
		expect(checkAllowEntry("systemctl restart nginx")).toBe("");
		expect(checkAllowEntry("x".repeat(200))).toBe("");
		// Characters, not bytes: 200 accented letters are fine.
		expect(checkAllowEntry("é".repeat(200))).toBe("");
	});
	it.each([
		["", "Enter a command"],
		["   ", "Enter a command"],
		["x".repeat(201), "At most 200 characters"],
		["ls\nreboot", "Must be one line of plain text"],
		["ls\tx", "Must be one line of plain text"],
	])("refuses %j", (p, message) => {
		expect(checkAllowEntry(p)).toBe(message);
	});
});

describe("checkAllowlist", () => {
	it("trims patterns and reads an empty match as exact", () => {
		const r = checkAllowlist([
			{ pattern: "  systemctl status  ", match: "prefix" },
			{ pattern: "uptime", match: "" },
		]);
		expect(r.errors).toEqual({});
		expect(r.listError).toBe("");
		expect(r.allowlist).toEqual([
			{ pattern: "systemctl status", match: "prefix" },
			{ pattern: "uptime", match: "exact" },
		]);
	});

	it("flags duplicates after trimming, on the later row", () => {
		const r = checkAllowlist([
			{ pattern: "uptime", match: "exact" },
			{ pattern: " uptime ", match: "prefix" },
		]);
		expect(r.errors).toEqual({ 1: "This command is already on the list" });
	});

	it("flags a bad match and an empty row by index", () => {
		const r = checkAllowlist([
			{ pattern: "", match: "exact" },
			{ pattern: "ls", match: "glob" },
		]);
		expect(r.errors[0]).toBe("Enter a command");
		expect(r.errors[1]).toBe("Choose exact or starts with");
	});

	it("caps the list at 100 entries", () => {
		const rows = Array.from({ length: MAX_ALLOWLIST_ENTRIES + 1 }, (_, i) => ({
			pattern: `cmd${i}`,
			match: "exact",
		}));
		expect(checkAllowlist(rows).listError).toMatch(/At most 100/);
		expect(checkAllowlist(rows.slice(1)).listError).toBe("");
	});

	it("treats a missing list as empty", () => {
		expect(checkAllowlist(undefined)).toEqual({
			allowlist: [],
			errors: {},
			listError: "",
		});
	});
});

describe("samePolicy", () => {
	const a = { level: "normal", allowlist: [{ pattern: "ls", match: "exact" }] };
	it("compares level and list in order", () => {
		expect(samePolicy(a, structuredClone(a))).toBe(true);
		expect(samePolicy(a, { ...a, level: "strict" })).toBe(false);
		expect(
			samePolicy(a, { ...a, allowlist: [{ pattern: "ls", match: "prefix" }] }),
		).toBe(false);
		expect(samePolicy(a, { ...a, allowlist: [] })).toBe(false);
	});
});

describe("policyChangeNote", () => {
	it("says what the verdict was before the policy", () => {
		expect(policyChangeNote({ verdict: "safe", base_verdict: "warning" })).toBe(
			"Caution before the admin policy",
		);
		expect(
			policyChangeNote({ verdict: "blocked", base_verdict: "warning" }),
		).toBe("Caution before the admin policy");
	});
	it("is empty when nothing changed or the server is older", () => {
		expect(
			policyChangeNote({ verdict: "warning", base_verdict: "warning" }),
		).toBe("");
		expect(policyChangeNote({ verdict: "warning" })).toBe("");
		expect(policyChangeNote(null)).toBe("");
	});
});

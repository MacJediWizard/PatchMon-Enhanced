/**
 * Extra watched config paths: the client checks mirror the server's
 * ValidateExtraPaths, so a list that passes here is not refused on save.
 */
import { describe, expect, it } from "vitest";
import {
	checkExtraPath,
	MAX_EXTRA_PATHS,
	parseExtraPaths,
	samePaths,
	validGlob,
} from "../../components/security/extraPaths";

describe("checkExtraPath", () => {
	it.each([
		"/etc/myapp/app.conf",
		"/opt/app/config.yml",
		"/srv/site/.env.example",
		"/usr/local/etc/nginx/nginx.conf",
		"/var/www/html/wp-config.php",
		"/etc/myapp/*.conf",
		"/etc/myapp/[ab]?.conf",
	])("accepts %s", (p) => {
		expect(checkExtraPath(p)).toBe("");
	});

	it.each([
		["", "a path is empty"],
		["etc/passwd", "must be an absolute path"],
		["/etc/../root/x", "must not contain .."],
		["/etc//x", "is not a clean path"],
		["/etc/./x", "is not a clean path"],
		["/etc/x/", "is not a clean path"],
		["/home/user/.bashrc", "must be under /etc"],
		["/etcetera/x", "must be under /etc"],
		["/etc", "must be under /etc"],
		["/etc/*/app.conf", "only in the file name"],
		["/etc/app/[a", "bad wildcard pattern"],
		["/etc/app/[]", "bad wildcard pattern"],
		["/etc/a\\b", "not allowed"],
		["/etc/a\0b", "not allowed"],
		["/etc/a\tb", "not allowed"],
		["/etc/a\u001b[31mb", "not allowed"],
		["/etc/a\u007fb", "not allowed"],
		["/etc/app/**.conf", "** is not supported"],
		["/etc/app/**", "** is not supported"],
		[`/etc/${"a".repeat(1020)}`, "too long"],
	])("refuses %j", (p, message) => {
		expect(checkExtraPath(p)).toContain(message);
	});

	it("counts length in bytes, as the server does", () => {
		// 1018 two-byte characters plus "/etc/" is over 1024 bytes.
		expect(checkExtraPath(`/etc/${"é".repeat(510)}`)).toContain("too long");
		expect(checkExtraPath(`/etc/${"é".repeat(509)}`)).toBe("");
	});
});

describe("validGlob", () => {
	// Each answer was checked against Go's path.Match(pattern, "").
	it.each([
		["*.conf", true],
		["[^a]", true],
		["[!a]", true],
		["[[]", true],
		["[a]]", true],
		["x]y", true],
		["[a-é]", true],
		["[a", false],
		["[]", false],
		["[]a]", false],
		["[-a]", false],
		["[a-]", false],
		["[^]", false],
		["[a-b-c]", false],
		["*[", false],
	])("%s is %s", (pattern, ok) => {
		expect(validGlob(pattern)).toBe(ok);
	});
});

describe("parseExtraPaths", () => {
	it("skips blank lines, trims, sorts and drops duplicates", () => {
		const { paths, problems } = parseExtraPaths(
			"  /opt/b.conf \n\n/etc/a.conf\n/opt/b.conf\n",
		);
		expect(problems).toEqual([]);
		expect(paths).toEqual(["/etc/a.conf", "/opt/b.conf"]);
	});

	it("lists every bad line", () => {
		const { problems } = parseExtraPaths("/etc/ok\n/tmp/x\nrelative");
		expect(problems.map((p) => p.path)).toEqual(["/tmp/x", "relative"]);
	});

	it(`refuses more than ${MAX_EXTRA_PATHS} distinct paths`, () => {
		const lines = Array.from(
			{ length: MAX_EXTRA_PATHS + 1 },
			(_, i) => `/etc/f${i}`,
		);
		expect(parseExtraPaths(lines.join("\n")).problems).toHaveLength(1);
		expect(
			parseExtraPaths(lines.slice(0, MAX_EXTRA_PATHS).join("\n")).problems,
		).toEqual([]);
	});

	it("treats nothing as an empty list", () => {
		expect(parseExtraPaths("")).toEqual({ paths: [], problems: [] });
		expect(parseExtraPaths(undefined)).toEqual({ paths: [], problems: [] });
	});
});

describe("samePaths", () => {
	it("ignores order and duplicates", () => {
		expect(
			samePaths(["/etc/b", "/etc/a"], ["/etc/a", "/etc/b", "/etc/a"]),
		).toBe(true);
		expect(samePaths(["/etc/a"], [])).toBe(false);
		expect(samePaths(undefined, [])).toBe(true);
	});
});

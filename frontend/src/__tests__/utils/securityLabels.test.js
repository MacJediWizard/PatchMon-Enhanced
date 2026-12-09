import { describe, expect, it } from "vitest";
import {
	COLLECTORS,
	describeEvent,
	EVENT_TYPES,
	FACTOR_EVENT_TYPE,
	keyLabel,
	PROCESS_PATTERNS,
	processChain,
} from "../../components/security/securityLabels";
import { formatAlertType } from "../../utils/alertLabels";

describe("security labels for the new checks", () => {
	it("names every new check, event and factor", () => {
		const names = COLLECTORS.map((c) => c.name);
		expect(names).toEqual(
			expect.arrayContaining(["process_tree", "connections", "processes"]),
		);
		for (const t of [
			"suspicious_process",
			"config_world_writable",
			"attacker_contact",
			"new_outbound",
		]) {
			expect(EVENT_TYPES[t]).toBeTruthy();
		}
		expect(FACTOR_EVENT_TYPE.SUSPICIOUS_PROCESS).toBe("suspicious_process");
		expect(FACTOR_EVENT_TYPE.WORLD_WRITABLE_CONFIG).toBe(
			"config_world_writable",
		);
		expect(FACTOR_EVENT_TYPE.ATTACKER_CONTACT).toBe("attacker_contact");
	});

	it("says which platforms the audit checks and logins cover", () => {
		const help = Object.fromEntries(COLLECTORS.map((c) => [c.name, c.help]));
		expect(help.auth).toMatch(/Windows/);
		for (const n of ["privesc", "file_access", "tmp_exec"]) {
			expect(help[n]).toMatch(/FreeBSD/);
		}
		expect(help.process_tree).toMatch(/never command lines/);
	});

	it("labels every process pattern", () => {
		expect(Object.keys(PROCESS_PATTERNS).sort()).toEqual(
			[
				"cron_downloader",
				"db_shell",
				"deleted_exe",
				"miner_name",
				"running_from_tmp",
				"shell_surge",
				"web_shell",
			].sort(),
		);
	});

	it("labels every new alert type and its cleared form", () => {
		for (const t of [
			"security_suspicious_process",
			"security_config_world_writable",
			"security_attacker_contact",
			"security_new_outbound",
		]) {
			const label = formatAlertType(t);
			expect(label).not.toMatch(/^Security /);
			expect(formatAlertType(`${t}_resolved`)).toBe(`${label} cleared`);
		}
	});
});

describe("describeEvent for suspicious programs", () => {
	it("shows the program and what started it, child first", () => {
		expect(
			describeEvent("suspicious_process", {
				pattern: "web_shell",
				comm: "sh",
				exe: "/bin/sh",
				chain: ["sh", "php-fpm", "systemd"],
				user: "user_ab12cd34",
				pid: 4242,
			}),
		).toBe("Web server started a shell: sh <- php-fpm <- systemd");
	});

	it("falls back to the program path when there is no chain", () => {
		expect(
			describeEvent("suspicious_process", {
				pattern: "deleted_exe",
				comm: "xmr",
				exe: "/tmp/.x/xmr (deleted)",
				count: 3,
			}),
		).toBe("Running a deleted program: xmr (/tmp/.x/xmr (deleted)), 3 running");
	});

	it("describes a shell surge as a count against the usual", () => {
		expect(
			describeEvent("suspicious_process", {
				pattern: "shell_surge",
				key: "shell_surge:count",
				count: 40,
				baseline: 4.2,
			}),
		).toBe("Unusual number of shells: 40 shells running (usually about 4)");
	});

	it("survives unknown patterns and empty evidence", () => {
		expect(describeEvent("suspicious_process", { pattern: "new_thing" })).toBe(
			"Suspicious program: unknown program",
		);
		expect(processChain(null)).toEqual([]);
		expect(processChain({ chain: ["a", "", 3, "b"] })).toEqual(["a", "b"]);
		expect(processChain({ comm: "bash" })).toEqual(["bash"]);
	});
});

describe("describeEvent for files and connections", () => {
	it("shows the world-writable file and its mode in octal", () => {
		expect(
			describeEvent("config_world_writable", {
				key: "/etc/sudoers",
				path: "/etc/sudoers",
				mode: 0o666,
			}),
		).toBe("/etc/sudoers can be changed by any user (mode 0666)");
		expect(describeEvent("config_world_writable", { path: "/etc/hosts" })).toBe(
			"/etc/hosts can be changed by any user",
		);
	});

	it("names the program and the attacking address", () => {
		expect(
			describeEvent("attacker_contact", {
				raddr: "203.0.113.9",
				rport: 4444,
				comm: "curl",
			}),
		).toBe(
			"curl is connected to 203.0.113.9:4444, an address that attacked your hosts",
		);
		expect(
			describeEvent("attacker_contact", { raddr: "2001:db8::1", rport: 22 }),
		).toBe(
			"A program is connected to [2001:db8::1]:22, an address that attacked your hosts",
		);
	});

	it("describes a first-time outbound connection", () => {
		expect(
			describeEvent("new_outbound", {
				comm: "python3",
				rport: 6667,
				raddr: "198.51.100.7",
			}),
		).toBe(
			"python3 connected out to port 6667 for the first time (198.51.100.7:6667)",
		);
		expect(describeEvent("new_outbound", { comm: "nc", rport: 25 })).toBe(
			"nc connected out to port 25 for the first time",
		);
	});
});

describe("keyLabel", () => {
	it("names a program's random ports and leaves other keys as they are", () => {
		expect(keyLabel("listener", "udp:ephemeral:node-MainThread")).toBe(
			"UDP random ports · node-MainThread",
		);
		expect(keyLabel("listener", "tcp:22")).toBe("tcp:22");
		expect(keyLabel("config", "tcp:ephemeral:x")).toBe("tcp:ephemeral:x");
	});
});

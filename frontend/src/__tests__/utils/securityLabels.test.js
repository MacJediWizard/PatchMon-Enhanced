import { describe, expect, it } from "vitest";
import {
	COLLECTORS,
	describeEvent,
	EVENT_TYPES,
	FACTOR_EVENT_TYPE,
	FACTOR_LABELS,
	KEY_KINDS,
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

const SHA = "ab".repeat(32);
const FP = "SHA256:abcdefghijklmnopqrstuvwxyz0123456789ABCDEFG";

describe("persistence checks", () => {
	it("names the four checks after connections", () => {
		const names = COLLECTORS.map((c) => c.name);
		expect(names.slice(names.indexOf("connections") + 1)).toEqual([
			"ssh_keys",
			"systemd_units",
			"kernel_modules",
			"setuid",
		]);
		const help = Object.fromEntries(COLLECTORS.map((c) => [c.name, c.help]));
		expect(help.ssh_keys).toMatch(/AuthorizedKeysCommand/);
		expect(help.systemd_units).toMatch(/\/run are not checked/);
		expect(help.kernel_modules).toMatch(/FreeBSD loads are recorded only/);
		expect(help.setuid).toMatch(/swept in the background/);
	});

	it("labels the event types, factors and key kinds", () => {
		expect(EVENT_TYPES).toMatchObject({
			ssh_key_change: "New SSH key",
			unit_change: "systemd unit changed",
			new_kernel_module: "Out-of-tree kernel module",
			kernel_taint: "Hidden kernel module",
			setuid_change: "Privileged program added or changed",
			persistence_note: "Recorded change",
		});
		expect(FACTOR_EVENT_TYPE).toMatchObject({
			NEW_SSH_KEY: "ssh_key_change",
			UNIT_CHANGE: "unit_change",
			NEW_KERNEL_MODULE: "new_kernel_module",
			HIDDEN_KERNEL_TAINT: "kernel_taint",
			SETUID_CHANGE: "setuid_change",
		});
		for (const [code, type] of Object.entries(FACTOR_EVENT_TYPE).filter(([c]) =>
			[
				"NEW_SSH_KEY",
				"UNIT_CHANGE",
				"NEW_KERNEL_MODULE",
				"HIDDEN_KERNEL_TAINT",
				"SETUID_CHANGE",
			].includes(c),
		)) {
			expect(FACTOR_LABELS[code]).toBe(EVENT_TYPES[type]);
		}
		expect(FACTOR_LABELS.CHECK_TRUNCATED).toBe("Check hit a size limit");
		expect(
			Object.fromEntries(KEY_KINDS.map((k) => [k.kind, k.label])),
		).toMatchObject({
			outbound: "Outbound",
			ssh_key: "SSH keys",
			unit: "Services",
			module: "Kernel modules",
			setuid: "Privileged programs",
		});
	});

	it("labels the alert types and their cleared forms", () => {
		for (const t of [
			"security_ssh_key_change",
			"security_unit_change",
			"security_new_kernel_module",
			"security_kernel_taint",
			"security_setuid_change",
		]) {
			const label = formatAlertType(t);
			expect(label).not.toMatch(/^Security /);
			expect(formatAlertType(`${t}_resolved`)).toBe(`${label} cleared`);
		}
	});

	it("reads every ssh_key key form", () => {
		const u = "user_ab12cd34";
		expect(keyLabel("ssh_key", `${u}|${FP}|`)).toBe(`${u} ${FP}`);
		expect(keyLabel("ssh_key", `${u}|${FP}|0123456789abcdef`)).toBe(
			`${u} ${FP}`,
		);
		expect(keyLabel("ssh_key", `${u}|bad:0123456789abcdef`)).toBe(
			`${u} unreadable line`,
		);
		expect(keyLabel("ssh_key", `${u}|principal:0123456789abcdef`)).toBe(
			`${u} principal`,
		);
		expect(
			keyLabel("ssh_key", `${u}|big:/home/${u}/.ssh/authorized_keys`),
		).toBe(`${u} file too large`);
		expect(
			keyLabel(
				"ssh_key",
				`${u}|link:/home/${u}/.ssh/authorized_keys#0123456789abcdef`,
			),
		).toBe(`${u} symlink /home/${u}/.ssh/authorized_keys`);
		expect(keyLabel("ssh_key", `ca|${FP}`)).toBe(`trusted CA ${FP}`);
	});

	it("reads unit, setuid and module keys", () => {
		expect(keyLabel("unit", `/etc/systemd/system/x@.service@${SHA}`)).toBe(
			`/etc/systemd/system/x@.service · ${SHA.slice(0, 12)}`,
		);
		expect(keyLabel("setuid", `/usr/bin/ping@${SHA};caps=cap_net_raw+ep`)).toBe(
			`/usr/bin/ping · ${SHA.slice(0, 12)} · cap_net_raw+ep`,
		);
		expect(keyLabel("setuid", `/usr/bin/su@${SHA}`)).toBe(
			`/usr/bin/su · ${SHA.slice(0, 12)}`,
		);
		expect(keyLabel("module", "nvidia")).toBe("nvidia");
		expect(keyLabel("module", "taint:0123456789abcdef:1000")).toBe(
			"kernel taint 1000 (this boot)",
		);
	});
});

describe("describeEvent for persistence checks", () => {
	it("describes SSH key events and their variants", () => {
		const base = {
			path: "/root/.ssh/authorized_keys",
			user: "root",
			scope: "",
		};
		expect(
			describeEvent("ssh_key_change", {
				...base,
				keys: [{ fp: FP, type: "ssh-ed25519", opts: "" }],
			}),
		).toBe(
			`New ssh-ed25519 ${FP} added to root's login keys (/root/.ssh/authorized_keys)`,
		);
		expect(
			describeEvent("ssh_key_change", {
				...base,
				keys: [{}, {}],
				bad: 1,
				principals: 2,
			}),
		).toBe(
			"New 2 keys, 1 unreadable line, 2 principals added to root's login keys (/root/.ssh/authorized_keys)",
		);
		expect(
			describeEvent("ssh_key_change", { ...base, link_target: "/opt/keys" }),
		).toBe(
			"/root/.ssh/authorized_keys is a symlink to /opt/keys, so its keys cannot be checked",
		);
		expect(describeEvent("ssh_key_change", { ...base, big: true })).toBe(
			"/root/.ssh/authorized_keys is too large to check",
		);
		expect(
			describeEvent("ssh_key_change", {
				path: "/etc/ssh/ca.pub",
				scope: "ca",
				keys: [{ fp: FP, type: "ssh-rsa" }],
			}),
		).toMatch(
			/trusted certificate authorities .*can sign logins for any account/,
		);
		expect(describeEvent("ssh_key_change", {})).toMatch(
			/^New a new entry added/,
		);
	});

	it("describes unit, module, taint and setuid events", () => {
		expect(
			describeEvent("unit_change", {
				path: "/etc/systemd/system/x.service",
				sha256: SHA,
				pkg: "",
			}),
		).toBe(
			`/etc/systemd/system/x.service was added or changed outside a package update (sha256 ${SHA.slice(0, 12)}…)`,
		);
		expect(
			describeEvent("unit_change", {
				path: "/etc/systemd/system/multi-user.target.wants/x.service",
				link: "/opt/x.service",
			}),
		).toMatch(/\(enabled, links to \/opt\/x\.service\)/);
		expect(
			describeEvent("new_kernel_module", { module: "rk", taint: "OE" }),
		).toBe(
			"Kernel module rk loaded (taint OE: out-of-tree, unsigned or proprietary)",
		);
		expect(describeEvent("kernel_taint", { bits: "1000", flags: "O" })).toBe(
			"The kernel is tainted (O) by a module that is not listed, which can mean a hidden module",
		);
		expect(
			describeEvent("setuid_change", {
				path: "/tmp/.x/sh",
				sha256: SHA,
				owner: "root",
				new: true,
			}),
		).toBe(
			`Privileged program /tmp/.x/sh appeared, owned by root (sha256 ${SHA.slice(0, 12)}…)`,
		);
		expect(
			describeEvent("setuid_change", {
				path: "/usr/bin/ping",
				caps: "cap_net_raw+ep",
				new: false,
			}),
		).toBe(
			"Privileged program /usr/bin/ping changed with capabilities cap_net_raw+ep",
		);
	});

	it("describes each persistence_note reason", () => {
		expect(
			describeEvent("persistence_note", {
				reason: "module_loaded",
				module: "overlay",
			}),
		).toBe("Kernel module overlay loaded (in-tree and signed)");
		expect(
			describeEvent("persistence_note", {
				reason: "user_unit",
				path: "/home/user_ab12cd34/.config/systemd/user/x.service",
			}),
		).toMatch(/runs only as that user$/);
		expect(
			describeEvent("persistence_note", {
				reason: "setuid_explained",
				path: "/usr/bin/sudo",
				pkg: "sudo",
			}),
		).toBe("/usr/bin/sudo changed with an update of package sudo");
		expect(
			describeEvent("persistence_note", {
				reason: "setuid_unprivileged",
				path: "/opt/x/run",
				mode: "4755",
				owner: "user_ab12cd34",
			}),
		).toBe(
			"/opt/x/run runs as its owner user_ab12cd34 (mode 4755), which is not a system account",
		);
		expect(describeEvent("persistence_note", { reason: "other" })).toBe(
			"Recorded change",
		);
	});
});

describe("detection checks (listeners, denials, permissions)", () => {
	it("labels the new check, events, factors and key kind", () => {
		const macDenials = COLLECTORS.find((c) => c.name === "mac_denials");
		expect(macDenials?.label).toBe("Security module denials");
		expect(macDenials?.help).toMatch(/SELinux or AppArmor/);
		expect(COLLECTORS.find((c) => c.name === "privesc")?.help).toMatch(
			/su counted on its own/,
		);
		for (const t of [
			"listener_missing",
			"mac_denial",
			"config_perm_change",
			"sensitive_file_change",
		]) {
			expect(EVENT_TYPES[t]).toBeTruthy();
		}
		for (const code of [
			"LISTENER_MISSING",
			"MAC_DENIALS",
			"PERM_CHANGE",
			"SU_USE",
		]) {
			expect(FACTOR_LABELS[code]).toBeTruthy();
		}
		expect(FACTOR_EVENT_TYPE.LISTENER_MISSING).toBe("listener_missing");
		expect(FACTOR_EVENT_TYPE.MAC_DENIALS).toBe("mac_denial");
		expect(FACTOR_EVENT_TYPE.PERM_CHANGE).toBe("config_perm_change");
		// su has no event of its own: the factor is the whole story.
		expect(FACTOR_EVENT_TYPE.SU_USE).toBeUndefined();
		expect(KEY_KINDS.map((k) => k.kind)).toContain("mac_denial");
	});

	it("labels the new alert types and their cleared forms", () => {
		for (const [t, label] of [
			["security_listener_missing", "Expected port not listening"],
			["security_mac_denial", "Security module denial"],
			["security_config_perm_change", "File permissions changed"],
			["security_sensitive_file_change", "Sensitive file changed"],
		]) {
			expect(formatAlertType(t)).toBe(label);
			expect(formatAlertType(`${t}_resolved`)).toBe(`${label} cleared`);
		}
	});

	it("reads a denial key and leaves odd keys as sent", () => {
		expect(keyLabel("mac_denial", "apparmor|/usr/sbin/cupsd|open|cupsd")).toBe(
			"AppArmor · /usr/sbin/cupsd · open · cupsd",
		);
		expect(keyLabel("mac_denial", "selinux|httpd_t||httpd")).toBe(
			"SELinux · httpd_t · ? · httpd",
		);
		expect(keyLabel("mac_denial", "h:abcdef0123")).toBe("h:abcdef0123");
	});

	it("describes a port that stopped listening", () => {
		expect(
			describeEvent("listener_missing", {
				key: "tcp:22",
				proto: "tcp",
				port: 22,
				proc: "sshd",
				misses: 3,
			}),
		).toBe(
			"TCP 22 is no longer listening for 3 reports in a row, last opened by sshd",
		);
		expect(describeEvent("listener_missing", {})).toBe(
			"Port ? is no longer listening",
		);
	});

	it("describes a denial, noting permissive mode", () => {
		expect(
			describeEvent("mac_denial", {
				lsm: "selinux",
				mode: "enforcing",
				profile: "httpd_t",
				op: "write",
				denied: "write",
				comm: "httpd",
				target: "/etc/shadow",
				count: 4,
			}),
		).toBe(
			"SELinux denied httpd write (write) on /etc/shadow under profile httpd_t, 4 times",
		);
		expect(
			describeEvent("mac_denial", {
				lsm: "apparmor",
				mode: "complain",
				op: "open",
				comm: "cupsd",
				count: 1,
			}),
		).toBe("AppArmor denied cupsd open (complain mode: logged, not blocked)");
		expect(describeEvent("mac_denial", {})).toBe(
			"Security module denied a program",
		);
		// A summed group lists every file it covers.
		expect(
			describeEvent("mac_denial", {
				lsm: "apparmor",
				op: "open",
				comm: "nginx",
				target: "/etc/gshadow",
				targets: ["/etc/shadow", "/etc/gshadow"],
				count: 8,
			}),
		).toBe("AppArmor denied nginx open on /etc/shadow, /etc/gshadow, 8 times");
	});

	it("describes permission and owner changes", () => {
		expect(
			describeEvent("config_perm_change", {
				path: "/etc/shadow",
				kind: "config",
				mode_before: "0640",
				mode: "0666",
				owner_before: "root:shadow",
				owner: "root:shadow",
				world_writable: true,
			}),
		).toBe("/etc/shadow became writable by everyone (mode 0666, was 0640)");
		expect(
			describeEvent("config_perm_change", {
				path: "/etc/sudoers",
				mode_before: "0440",
				mode: "0640",
				owner_before: "root:root",
				owner: "user_ab12:root",
				world_writable: false,
			}),
		).toBe(
			"/etc/sudoers changed mode 0440 to 0640, owner root:root to user_ab12:root without a content change",
		);
	});

	it("describes a sensitive file write and an attribute change", () => {
		expect(
			describeEvent("sensitive_file_change", {
				path: "/etc/passwd",
				exe: "/usr/bin/vi",
				user: "user_ab12",
				op: "write",
				count: 2,
			}),
		).toBe(
			"/etc/passwd was written to by /usr/bin/vi (user user_ab12), 2 times",
		);
		expect(
			describeEvent("sensitive_file_change", {
				path: "/etc/sudoers",
				op: "attr",
			}),
		).toBe("/etc/sudoers had its permissions or owner changed");
	});
});

describe("security labels for surges and audit anomalies", () => {
	it("names the new factors, events and alert types", () => {
		for (const [code, type] of [
			["PROCESS_SURGE", "process_surge"],
			["CONNECTION_SURGE", "connection_surge"],
			["AUDIT_ANOMALY", "audit_anomaly"],
		]) {
			expect(FACTOR_LABELS[code]).toBeTruthy();
			expect(FACTOR_EVENT_TYPE[code]).toBe(type);
			expect(EVENT_TYPES[type]).toBe(FACTOR_LABELS[code]);
			expect(formatAlertType(`security_${type}`)).toBe(EVENT_TYPES[type]);
			expect(formatAlertType(`security_${type}_resolved`)).toBe(
				`${EVENT_TYPES[type]} cleared`,
			);
		}
	});

	it("describes surges with the learned normal", () => {
		expect(
			describeEvent("process_surge", { count: 412, baseline: 180.4 }),
		).toBe("412 processes running (normal is about 180)");
		expect(describeEvent("connection_surge", { value: 90, mean: 20 })).toBe(
			"90 connections open (normal is about 20)",
		);
		expect(describeEvent("process_surge", {})).toBe("Many processes running");
	});

	it("names the audit metric", () => {
		expect(
			describeEvent("audit_anomaly", {
				metric: "file_access_total",
				count: 40,
				baseline: 8,
			}),
		).toBe(
			"Sensitive file changes: 40 since the last report (normal is about 8)",
		);
		expect(describeEvent("audit_anomaly", { metric: "new_metric" })).toBe(
			"new_metric: Many since the last report",
		);
	});
});

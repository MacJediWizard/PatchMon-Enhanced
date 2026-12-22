// Plain-language labels for the host Security tab. Every name the server
// sends (check, posture, factor, event type) is explained here once.

export const COLLECTORS = [
	{
		name: "auth",
		label: "Login failures",
		help: "Counts failed and successful logins, and where they came from: SSH on Linux and FreeBSD, logon events (remote and network logons) on Windows.",
	},
	{
		name: "privesc",
		label: "Admin command use",
		help: "Counts how often sudo, su or pkexec is run, with su counted on its own. Needs the audit rules (Linux) or auditd (FreeBSD).",
	},
	{
		name: "file_access",
		label: "Sensitive file changes",
		help: "Reports changes to files such as /etc/shadow and sudoers, and permission or owner changes by logged-in users under /etc and the system program folders. On Debian and Ubuntu it also shows which PAM and sshd_config changes a package update made; with it off, such a change counts as the update only when its content matches what the package shipped, a check root can get past. Needs the audit rules (Linux) or auditd (FreeBSD).",
	},
	{
		name: "tmp_exec",
		label: "Programs run from temp folders",
		help: "Reports programs started from /tmp, /var/tmp or /dev/shm. Needs the audit rules (Linux) or auditd (FreeBSD).",
	},
	{
		name: "mac_denials",
		label: "Security module denials",
		help: "Reports what SELinux or AppArmor blocked (or, in permissive or complain mode, would have blocked), grouped by profile, action and program. Reads the audit log, or the kernel log when auditd is not running. Linux only. No user names are sent.",
	},
	{
		name: "listeners",
		label: "Listening ports",
		help: "Lists the network ports open on the host and which program opened them.",
	},
	{
		name: "configs",
		label: "Config file changes",
		help: "Notices when key config files (sshd_config, sudoers, passwd, PAM, web server and database configs and more) change, including their permissions or owner. You can add your own files below.",
	},
	{
		name: "processes",
		label: "Processes",
		help: "Looks for zombie and stuck processes, programs holding very many files open, programs using over 1 GB of memory or over 1000 threads, and programs running for over 30 days.",
	},
	{
		name: "process_tree",
		label: "Suspicious programs",
		help: "Looks at which program started which, for example a web server starting a shell. Program names only, never command lines.",
	},
	{
		name: "connections",
		label: "Outbound connections",
		help: "Lists the open network connections and which program made them, and flags contact with addresses that attacked your hosts. Never sends what was sent over them.",
	},
	{
		name: "ssh_keys",
		label: "SSH keys",
		help: "Alerts when a new key, certificate authority or unreadable line can grant login to any account. Only key fingerprints and salted hashes are sent. Fingerprints can be matched against public keys published elsewhere. Keys served by AuthorizedKeysCommand (for example from LDAP) are not checked.",
	},
	{
		name: "systemd_units",
		label: "Services and timers",
		help: "Alerts when a systemd unit or generator is added, changed or enabled outside a package or snap update. Units created at runtime in /run are not checked.",
	},
	{
		name: "kernel_modules",
		label: "Kernel modules",
		help: "Alerts when an out-of-tree or unsigned module loads, or the kernel is tainted by a module that is not listed. In-tree modules loaded on demand are recorded without alerting. FreeBSD loads are recorded only.",
	},
	{
		name: "setuid",
		label: "Privileged programs",
		help: "Alerts when a setuid, setgid or file-capability program appears or changes outside a package update. Known system folders are checked every report; the rest of the disk is swept in the background.",
	},
];

// The reason the server gives a check an old agent does not know yet.
export const AGENT_UPDATE_REASON = "update the PatchMon agent";

export const CHECK_STATUS = {
	ok: { label: "Working", tone: "good" },
	error: { label: "Error", tone: "bad" },
	unavailable: { label: "Not available", tone: "warn" },
	unsupported: { label: "Not on this OS", tone: "muted" },
	agent_update: { label: "Agent update needed", tone: "warn" },
};

export const POSTURES = {
	HEALTHY: {
		label: "Healthy",
		tone: "good",
		text: "Nothing unusual was found in the latest report.",
	},
	LOW: {
		label: "Low risk",
		tone: "good",
		text: "A few small things were noticed. Nothing needs action right now.",
	},
	ELEVATED: {
		label: "Elevated",
		tone: "warn",
		text: "Something unusual happened. Look at the reasons below.",
	},
	HIGH: {
		label: "High risk",
		tone: "bad",
		text: "Several warning signs were found. Check the events below soon.",
	},
	CRITICAL: {
		label: "Critical",
		tone: "bad",
		text: "Strong signs of an attack or break-in. Check this host now.",
	},
	LEARNING: {
		label: "Learning",
		tone: "info",
		text: "PatchMon is learning what is normal for this host. Scores start after the learning reports.",
	},
	CALIBRATING: {
		label: "Calibrating",
		tone: "info",
		text: "PatchMon has a first picture of normal and is still fine-tuning it. Scores may move around.",
	},
	STALE: {
		label: "No recent report",
		tone: "warn",
		text: "The agent has not sent a security report for over an hour, so this status is out of date.",
	},
	UNSUPPORTED: {
		label: "Not supported",
		tone: "muted",
		text: "None of the turned-on checks can run on this host's operating system.",
	},
	WAITING: {
		label: "Waiting for first report",
		tone: "info",
		text: "The watchdog is on but the agent has not sent a security report yet.",
	},
};

// Postures that come with a real risk score. The server sends no score for
// the others (or an out-of-date one), so none is shown.
export const SCORED_POSTURES = [
	"HEALTHY",
	"LOW",
	"ELEVATED",
	"HIGH",
	"CRITICAL",
];

// postureInfo is the label, tone and explanation for a posture, with a plain
// fallback for one this version does not know yet.
export function postureInfo(key) {
	return POSTURES[key] ?? { label: key, tone: "muted", text: "" };
}

// riskScoreText is "42 / 100" for a scored posture with a score, else null.
export function riskScoreText(posture, riskScore) {
	return SCORED_POSTURES.includes(posture) &&
		riskScore !== null &&
		riskScore !== undefined
		? `${riskScore} / 100`
		: null;
}

// Worst first: the order postures are listed in across all hosts.
export const POSTURE_ORDER = [
	"CRITICAL",
	"HIGH",
	"ELEVATED",
	"STALE",
	"WAITING",
	"LEARNING",
	"CALIBRATING",
	"LOW",
	"HEALTHY",
	"UNSUPPORTED",
];

// Postures that mean someone should look at the host.
export const NEEDS_ATTENTION = ["CRITICAL", "HIGH", "ELEVATED"];

// Factor code -> the event type that explains it, so a factor can show its events.
export const FACTOR_EVENT_TYPE = {
	BRUTE_FORCE: "brute_force",
	NEW_AUTH_SOURCE: "new_auth_source",
	TMP_EXEC: "tmp_exec",
	PASSWORD_CHANGE: "password_change",
	NEW_LISTENER: "new_listener",
	CONFIG_DRIFT: "config_drift",
	PRIVESC_ANOMALY: "privesc_anomaly",
	SUSPICIOUS_PROCESS: "suspicious_process",
	WORLD_WRITABLE_CONFIG: "config_world_writable",
	ATTACKER_CONTACT: "attacker_contact",
	NEW_SSH_KEY: "ssh_key_change",
	UNIT_CHANGE: "unit_change",
	NEW_KERNEL_MODULE: "new_kernel_module",
	HIDDEN_KERNEL_TAINT: "kernel_taint",
	SETUID_CHANGE: "setuid_change",
	LISTENER_MISSING: "listener_missing",
	MAC_DENIALS: "mac_denial",
	PERM_CHANGE: "config_perm_change",
	SENSITIVE_FILE_ACCESS: "sensitive_file_change",
	PROCESS_SURGE: "process_surge",
	CONNECTION_SURGE: "connection_surge",
	AUDIT_ANOMALY: "audit_anomaly",
};

// Fallback names for factor codes, used only when the server sends no label.
export const FACTOR_LABELS = {
	AUTH_FAILURES: "Failed logins",
	BRUTE_FORCE: "Password guessing",
	SENSITIVE_FILE_ACCESS: "Sensitive file changes",
	TMP_EXEC: "Program ran from a temp folder",
	NEW_AUTH_SOURCE: "Login from a new place",
	PASSWORD_CHANGE: "Password file changed",
	NEW_LISTENER: "New open port",
	CONFIG_DRIFT: "Config file changed",
	PRIVESC_ANOMALY: "Unusual admin command use",
	HIGH_FD: "Program holding many files open",
	ZOMBIES: "Zombie processes",
	SUSPICIOUS_PROCESS: "Suspicious program",
	STUCK_PROCESSES: "Stuck processes",
	HIGH_MEMORY: "Programs using a lot of memory",
	WORLD_WRITABLE_CONFIG: "Config file anyone can change",
	ATTACKER_CONTACT: "Contact with an attacking address",
	COVERAGE_GAP: "Checks not working",
	LIKELY_COMPROMISE: "Likely break-in",
	FLEET_ATTACKER: "Address attacking several hosts",
	VULN_EXPOSED: "Open port with known vulnerabilities",
	NEW_SSH_KEY: "New SSH key",
	UNIT_CHANGE: "systemd unit changed",
	NEW_KERNEL_MODULE: "Out-of-tree kernel module",
	HIDDEN_KERNEL_TAINT: "Hidden kernel module",
	SETUID_CHANGE: "Privileged program added or changed",
	CHECK_TRUNCATED: "Check hit a size limit",
	LISTENER_MISSING: "Expected port not listening",
	MAC_DENIALS: "Security module denial",
	PERM_CHANGE: "File permissions changed",
	SU_USE: "su used",
	PROCESS_SURGE: "Unusual number of processes",
	CONNECTION_SURGE: "Unusual number of connections",
	AUDIT_ANOMALY: "Unusual audit activity",
};

// Labels for the suspicious_process patterns the agent (and server) report.
export const PROCESS_PATTERNS = {
	web_shell: "Web server started a shell",
	db_shell: "Database started a shell",
	cron_downloader: "Scheduled job downloading",
	miner_name: "Known crypto-miner",
	running_from_tmp: "Running from a temp folder",
	deleted_exe: "Running a deleted program",
	shell_surge: "Unusual number of shells",
};

export const EVENT_TYPES = {
	brute_force: "Password guessing",
	new_auth_source: "Login from a new place",
	tmp_exec: "Program ran from a temp folder",
	new_listener: "New open port",
	config_drift: "Config file changed",
	password_change: "Password file changed",
	privesc_anomaly: "Unusual admin command use",
	salt_rotated: "User code key changed",
	suspicious_process: "Suspicious program",
	config_world_writable: "Config file anyone can change",
	attacker_contact: "Contact with an attacking address",
	new_outbound: "New outbound connection",
	ssh_key_change: "New SSH key",
	unit_change: "systemd unit changed",
	new_kernel_module: "Out-of-tree kernel module",
	kernel_taint: "Hidden kernel module",
	setuid_change: "Privileged program added or changed",
	persistence_note: "Recorded change",
	listener_missing: "Expected port not listening",
	mac_denial: "Security module denial",
	config_perm_change: "File permissions changed",
	sensitive_file_change: "Sensitive file changed",
	process_surge: "Unusual number of processes",
	connection_surge: "Unusual number of connections",
	audit_anomaly: "Unusual audit activity",
};

export const KEY_KINDS = [
	{ kind: "listener", label: "Ports" },
	{ kind: "config", label: "Config files" },
	{ kind: "process", label: "Programs" },
	{ kind: "ip", label: "Login sources" },
	{ kind: "user", label: "Users" },
	{ kind: "outbound", label: "Outbound" },
	{ kind: "ssh_key", label: "SSH keys" },
	{ kind: "unit", label: "Services" },
	{ kind: "module", label: "Kernel modules" },
	{ kind: "setuid", label: "Privileged programs" },
	{ kind: "mac_denial", label: "Security module denials" },
];

// Display names for the security modules the mac_denials check reports.
const LSM_NAMES = { selinux: "SELinux", apparmor: "AppArmor" };

// lsmName is "SELinux" or "AppArmor", or the raw value.
export function lsmName(lsm) {
	return LSM_NAMES[lsm] ?? (lsm || "Security module");
}

// A port in the random range is learned by program, as
// "<proto>:ephemeral:<program>", since it changes on every restart.
const EPHEMERAL_KEY = /^(tcp|udp):ephemeral:(.+)$/;

// sshKeyLabel reads an ssh_key baseline key: "<user>|<fp>|<opts>",
// "<user>|bad:<h>", "<user>|principal:<h>", "<user>|big:<path>",
// "<user>|link:<path>#<id>" or "ca|<fp>".
function sshKeyLabel(key) {
	const bar = key.indexOf("|");
	if (bar < 0) return key;
	const user = key.slice(0, bar);
	const rest = key.slice(bar + 1);
	if (user === "ca") return `trusted CA ${rest}`;
	if (rest.startsWith("bad:")) return `${user} unreadable line`;
	if (rest.startsWith("principal:")) return `${user} principal`;
	if (rest.startsWith("big:")) return `${user} file too large`;
	if (rest.startsWith("link:")) {
		const target = rest.slice(5);
		const hash = target.lastIndexOf("#");
		return `${user} symlink ${hash > 0 ? target.slice(0, hash) : target}`;
	}
	return `${user} ${rest.split("|")[0]}`;
}

// pathKeyLabel reads a unit or setuid key, "<path>@<sha256>[;caps=<caps>]".
function pathKeyLabel(key) {
	const at = key.lastIndexOf("@");
	if (at <= 0) return key;
	const [sha, ...extra] = key.slice(at + 1).split(";caps=");
	const caps = extra.join(";caps=");
	return `${key.slice(0, at)} · ${sha.slice(0, 12)}${caps ? ` · ${caps}` : ""}`;
}

// keyLabel is how a baseline key reads in the UI.
export function keyLabel(kind, key) {
	switch (kind) {
		case "listener": {
			const m = EPHEMERAL_KEY.exec(key);
			return m ? `${m[1].toUpperCase()} random ports · ${m[2]}` : key;
		}
		case "ssh_key":
			return sshKeyLabel(key);
		case "unit":
		case "setuid":
			return pathKeyLabel(key);
		case "module": {
			const m = /^taint:[^:]*:(.+)$/.exec(key);
			return m ? `kernel taint ${m[1]} (this boot)` : key;
		}
		case "mac_denial": {
			// "<lsm>|<profile>|<op>|<comm>"; a long key is shortened by the
			// server and then shown as sent.
			const parts = key.split("|");
			if (parts.length !== 4) return key;
			const [lsm, profile, op, comm] = parts;
			return `${lsmName(lsm)} · ${profile || "?"} · ${op || "?"} · ${comm || "?"}`;
		}
		default:
			return key;
	}
}

export const KEY_SOURCES = {
	learned: {
		label: "Learned",
		help: "Seen while PatchMon was learning this host.",
	},
	accepted: { label: "Accepted", help: "Someone marked it as normal." },
	pinned: {
		label: "Pinned",
		help: "Always treated as normal, and kept even if it goes away for a while.",
	},
};

// Where each watched file stands, most urgent first (the server's
// FileState values).
export const FILE_STATES = {
	world_writable: {
		label: "Anyone can edit",
		tone: "bad",
		help: "Every user on the host can change this file. Tighten its permissions.",
	},
	changed: {
		label: "Changed",
		tone: "warn",
		help: "Its content changed and nobody has reviewed it yet.",
	},
	perm_changed: {
		label: "Permissions changed",
		tone: "warn",
		help: "Its permissions or owner changed and nobody has reviewed it yet.",
	},
	pinned: {
		label: "Pinned",
		tone: "info",
		help: "This content is pinned as normal.",
	},
	accepted: {
		label: "Accepted",
		tone: "good",
		help: "Someone marked this content as normal.",
	},
	learned: {
		label: "Learned",
		tone: "good",
		help: "This content was seen while PatchMon was learning the host.",
	},
	new: {
		label: "Not in baseline yet",
		tone: "muted",
		help: "PatchMon has not recorded this content as normal yet.",
	},
};

// Where each listening port stands (the server's ListenerState values).
export const LISTENER_STATES = {
	new: {
		label: "New",
		tone: "warn",
		help: "Not on this host's known-good list.",
	},
	expected: {
		label: "Expected",
		tone: "good",
		help: "On the known-good list. If it stops listening, PatchMon tells you.",
	},
	known: {
		label: "Known",
		tone: "muted",
		help: "On the known-good list. A random port, or the host is still learning, so it is fine if it goes away.",
	},
	pending: {
		label: "Not seen lately",
		tone: "warn",
		help: "An expected port missing from the latest reports. PatchMon raises an event if it stays away.",
	},
	missing: {
		label: "Missing",
		tone: "bad",
		help: "An expected port that has stopped listening.",
	},
};

export const TONE_CLASSES = {
	good: "bg-green-50 text-green-800 border-green-200 dark:bg-green-900/20 dark:text-green-200 dark:border-green-700",
	info: "bg-blue-50 text-blue-800 border-blue-200 dark:bg-blue-900/20 dark:text-blue-200 dark:border-blue-700",
	warn: "bg-warning-50 text-warning-800 border-warning-200 dark:bg-warning-900/20 dark:text-warning-200 dark:border-warning-700",
	bad: "bg-red-50 text-red-800 border-red-200 dark:bg-red-900/20 dark:text-red-200 dark:border-red-700",
	muted:
		"bg-secondary-50 text-secondary-700 border-secondary-200 dark:bg-secondary-800 dark:text-secondary-200 dark:border-secondary-600",
};

const str = (v) => (v === undefined || v === null || v === "" ? null : v);

// processChain is the child-first list of program names for a
// suspicious_process event (the child itself first), or [].
export function processChain(evidence) {
	const e = evidence && typeof evidence === "object" ? evidence : {};
	const chain = Array.isArray(e.chain)
		? e.chain.filter((c) => typeof c === "string" && c !== "")
		: [];
	if (chain.length > 0) return chain;
	return str(e.comm) ? [e.comm] : [];
}

// fileMode shows a numeric mode as octal (0666); strings pass through.
function fileMode(mode) {
	if (typeof mode === "number" && Number.isFinite(mode)) {
		return `0${(mode & 0o7777).toString(8)}`;
	}
	return str(mode);
}

// A peer address kept redacted (Settings > Security): its network and a
// keyed hash, "203.0.113.0/24#0123456789ab", or "unknown#…" for a value
// that was not an address.
const REDACTED_PEER = /^(.+\/\d{1,3}|unknown)#[0-9a-f]{12}$/;

// redactedPeer returns the network of a redacted peer address ("" when it
// has none), or null when addr is not redacted.
export function redactedPeer(addr) {
	const m = REDACTED_PEER.exec(String(addr ?? ""));
	if (!m) return null;
	return m[1] === "unknown" ? "" : m[1];
}

// remote joins an address and port as 203.0.113.9:443 ([::1]:443 for IPv6).
// A redacted address reads "203.0.113.0/24 (redacted) port 443".
function remote(ip, port) {
	if (!str(ip)) return null;
	const net = redactedPeer(ip);
	if (net !== null) {
		const p = str(port) !== null ? ` port ${port}` : "";
		return `${net || "an address"} (redacted)${p}`;
	}
	const host = String(ip).includes(":") ? `[${ip}]` : ip;
	return str(port) !== null ? `${host}:${port}` : host;
}

// shortSha is the first 12 characters of a sha256, or "".
function shortSha(sha) {
	return str(sha) ? String(sha).slice(0, 12) : "";
}

function describeSSHKey(e) {
	const who =
		e.scope === "ca"
			? "trusted certificate authorities"
			: `${str(e.user) ?? "a user"}'s login keys`;
	const path = str(e.path) ?? "an SSH key file";
	if (str(e.link_target)) {
		return `${path} is a symlink to ${e.link_target}, so its keys cannot be checked`;
	}
	if (e.big) return `${path} is too large to check`;
	const keys = Array.isArray(e.keys) ? e.keys : [];
	const parts = [];
	if (keys.length === 1) {
		const k = keys[0] ?? {};
		parts.push(`${str(k.type) ?? "key"} ${str(k.fp) ?? ""}`.trim());
	} else if (keys.length > 1) {
		parts.push(`${keys.length} keys`);
	}
	if (e.bad > 0)
		parts.push(`${e.bad} unreadable line${e.bad === 1 ? "" : "s"}`);
	if (e.principals > 0)
		parts.push(`${e.principals} principal${e.principals === 1 ? "" : "s"}`);
	const what = parts.length ? parts.join(", ") : "a new entry";
	if (e.scope === "ca") {
		return `New ${what} added to ${who} (${path}): it can sign logins for any account`;
	}
	return `New ${what} added to ${who} (${path})`;
}

function describeNote(e) {
	switch (e.reason) {
		case "module_loaded":
			return `Kernel module ${e.module ?? "?"} loaded (in-tree and signed)`;
		case "user_unit":
			return `${e.path ?? "A user unit"} added or changed${str(e.link) ? ` (links to ${e.link})` : ""}; it runs only as that user`;
		case "setuid_explained":
			return `${e.path ?? "A privileged program"} changed with an update of package ${e.pkg ?? "?"}`;
		case "setuid_unprivileged": {
			const mode = fileMode(e.mode);
			return `${e.path ?? "A program"} runs as its owner ${e.owner ?? "?"}${mode ? ` (mode ${mode})` : ""}, which is not a system account`;
		}
		default:
			return EVENT_TYPES.persistence_note;
	}
}

function describeProcess(e) {
	const label = PROCESS_PATTERNS[e.pattern] ?? "Suspicious program";
	if (e.pattern === "shell_surge") {
		const usual =
			typeof e.baseline === "number"
				? ` (usually about ${Math.round(e.baseline)})`
				: "";
		return `${label}: ${e.count ?? "many"} shells running${usual}`;
	}
	const [child, ...parents] = processChain(e);
	let text = `${label}: ${child ?? str(e.exe) ?? "unknown program"}`;
	if (parents.length > 0) text += ` <- ${parents.join(" <- ")}`;
	else if (str(e.exe) && e.exe !== child) text += ` (${e.exe})`;
	if (typeof e.count === "number" && e.count > 1) {
		text += `, ${e.count} running`;
	}
	return text;
}

function describeMacDenial(e) {
	const what = [str(e.op), str(e.denied) ? `(${e.denied})` : null]
		.filter(Boolean)
		.join(" ");
	// Rows with the same profile, action and program are summed into one
	// event; targets then lists every file involved (up to 10).
	const targets = Array.isArray(e.targets)
		? e.targets.filter((t) => str(t))
		: [];
	const target =
		targets.length > 1
			? ` on ${targets.join(", ")}`
			: str(e.target)
				? ` on ${e.target}`
				: "";
	const profile = str(e.profile) ? ` under profile ${e.profile}` : "";
	const times =
		typeof e.count === "number" && e.count > 1 ? `, ${e.count} times` : "";
	const soft =
		e.mode === "permissive" || e.mode === "complain"
			? ` (${e.mode} mode: logged, not blocked)`
			: "";
	return `${lsmName(e.lsm)} denied ${str(e.comm) ?? "a program"}${what ? ` ${what}` : ""}${target}${profile}${times}${soft}`;
}

function describePermChange(e) {
	const path = e.path ?? "A watched file";
	if (e.world_writable) {
		return `${path} became writable by everyone (mode ${str(e.mode) ?? "?"}${str(e.mode_before) ? `, was ${e.mode_before}` : ""})`;
	}
	const changes = [];
	if (str(e.mode) && e.mode !== e.mode_before) {
		changes.push(`mode ${str(e.mode_before) ?? "?"} to ${e.mode}`);
	}
	if (str(e.owner) && e.owner !== e.owner_before) {
		changes.push(`owner ${str(e.owner_before) ?? "?"} to ${e.owner}`);
	}
	return `${path} changed ${changes.length ? changes.join(", ") : "permissions or owner"} without a content change`;
}

// Names for the audit metrics an audit_anomaly event can be about.
export const AUDIT_METRICS = {
	file_access_total: "Sensitive file changes",
	privesc_su_total: "Admin command use",
	mac_denials_total: "Security module denials",
};

const num = (v) => (typeof v === "number" && Number.isFinite(v) ? v : null);

// surgeText reads a surge or audit anomaly event: the count now and the
// learned normal, e.g. "120 processes (normal is about 80)".
function surgeText(e, noun) {
	const n = num(e.count) ?? num(e.value);
	const usual = num(e.baseline) ?? num(e.mean);
	const what = `${n ?? "Many"} ${noun}`;
	return usual === null
		? what
		: `${what} (normal is about ${Math.round(usual)})`;
}

// describeEvent turns an event's evidence into one plain sentence.
export function describeEvent(type, evidence) {
	const e = evidence && typeof evidence === "object" ? evidence : {};
	switch (type) {
		case "brute_force":
			return `${e.failures ?? "Many"} failed logins from ${e.ip ?? "one address"}`;
		case "new_auth_source":
			return `First successful login from ${e.ip ?? "a new address"}`;
		case "tmp_exec":
			return `${e.path ?? "A program"} was run${e.sha256 ? ` (sha256 ${String(e.sha256).slice(0, 12)}…)` : ""}`;
		case "new_listener": {
			const what = str(e.proc) ? `opened by ${e.proc}` : "program unknown";
			const pkg = str(e.pkg) ? `, from package ${e.pkg}` : "";
			return `${String(e.proto ?? "").toUpperCase() || "Port"} ${e.port ?? "?"} is open, ${what}${pkg}`;
		}
		case "config_drift": {
			const pkg = str(e.pkg) ? `, owned by package ${e.pkg}` : "";
			return `${e.path ?? "A config file"} changed${pkg}`;
		}
		case "password_change":
			return `${e.path ?? "The password file"} changed (a password or account was changed)`;
		case "privesc_anomaly": {
			const usual =
				typeof e.baseline === "number"
					? ` (usually about ${Math.round(e.baseline)})`
					: "";
			return `Admin commands were run ${e.count ?? "many"} times since the last report${usual}`;
		}
		case "salt_rotated":
			return "The key used to code user names was replaced, so user codes start fresh";
		case "suspicious_process":
			return describeProcess(e);
		case "config_world_writable": {
			const mode = fileMode(e.mode);
			return `${e.path ?? "A config file"} can be changed by any user${mode ? ` (mode ${mode})` : ""}`;
		}
		case "attacker_contact": {
			const to = remote(e.raddr ?? e.ip, e.rport ?? e.port) ?? "an address";
			const who = str(e.comm) ?? str(e.proc) ?? "A program";
			return `${who} is connected to ${to}, an address that attacked your hosts`;
		}
		case "new_outbound": {
			const who = str(e.comm) ?? str(e.proc) ?? "A program";
			const port = e.rport ?? e.port;
			const to = str(e.raddr ?? e.ip)
				? ` (${remote(e.raddr ?? e.ip, port)})`
				: "";
			return `${who} connected out to port ${port ?? "?"} for the first time${to}`;
		}
		case "ssh_key_change":
			return describeSSHKey(e);
		case "unit_change": {
			const sha = shortSha(e.sha256);
			const pkg = str(e.pkg) ? `, owned by package ${e.pkg}` : "";
			const link = str(e.link) ? ` (enabled, links to ${e.link})` : "";
			return `${e.path ?? "A systemd unit"} was added or changed outside a package update${link}${pkg}${sha ? ` (sha256 ${sha}…)` : ""}`;
		}
		case "new_kernel_module":
			return `Kernel module ${e.module ?? "?"} loaded${str(e.taint) ? ` (taint ${e.taint}: out-of-tree, unsigned or proprietary)` : ""}`;
		case "kernel_taint":
			return `The kernel is tainted (${str(e.flags) ?? e.bits ?? "?"}) by a module that is not listed, which can mean a hidden module`;
		case "setuid_change": {
			const sha = shortSha(e.sha256);
			const caps = str(e.caps) ? ` with capabilities ${e.caps}` : "";
			const how = e.new ? "appeared" : "changed";
			const owner = str(e.owner) ? `, owned by ${e.owner}` : "";
			return `Privileged program ${e.path ?? "?"} ${how}${caps}${owner}${sha ? ` (sha256 ${sha}…)` : ""}`;
		}
		case "persistence_note":
			return describeNote(e);
		case "listener_missing": {
			const port = `${String(e.proto ?? "").toUpperCase() || "Port"} ${e.port ?? "?"}`;
			const who = str(e.proc) ? `, last opened by ${e.proc}` : "";
			const misses =
				typeof e.misses === "number" ? ` for ${e.misses} reports in a row` : "";
			return `${port} is no longer listening${misses}${who}`;
		}
		case "mac_denial":
			return describeMacDenial(e);
		case "config_perm_change":
			return describePermChange(e);
		case "sensitive_file_change": {
			const what =
				e.op === "attr"
					? "had its permissions or owner changed"
					: "was written to";
			const by = str(e.exe) ? ` by ${e.exe}` : "";
			const user = str(e.user) ? ` (user ${e.user})` : "";
			const times =
				typeof e.count === "number" && e.count > 1 ? `, ${e.count} times` : "";
			return `${e.path ?? "A sensitive file"} ${what}${by}${user}${times}`;
		}
		case "process_surge":
			return surgeText(e, "processes running");
		case "connection_surge":
			return surgeText(e, "connections open");
		case "audit_anomaly": {
			const metric = str(e.metric);
			const name = AUDIT_METRICS[metric] ?? metric ?? "Audit activity";
			return `${name}: ${surgeText(e, "since the last report")}`;
		}
		default:
			return EVENT_TYPES[type] ?? type;
	}
}

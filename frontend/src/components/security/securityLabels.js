// Plain-language labels for the host Security tab. Every name the server
// sends (check, posture, factor, event type) is explained here once.

export const COLLECTORS = [
	{
		name: "auth",
		label: "SSH login failures",
		help: "Counts failed and successful SSH logins, and where they came from.",
	},
	{
		name: "privesc",
		label: "Admin command use",
		help: "Counts how often sudo, su or pkexec is run. Needs the audit rules.",
	},
	{
		name: "file_access",
		label: "Sensitive file changes",
		help: "Reports changes to files such as /etc/shadow and sudoers. Needs the audit rules.",
	},
	{
		name: "tmp_exec",
		label: "Programs run from temp folders",
		help: "Reports programs started from /tmp, /var/tmp or /dev/shm. Needs the audit rules.",
	},
	{
		name: "listeners",
		label: "Listening ports",
		help: "Lists the network ports open on the host and which program opened them.",
	},
	{
		name: "configs",
		label: "Config file changes",
		help: "Notices when key config files (sshd_config, sudoers, passwd and more) change.",
	},
	{
		name: "processes",
		label: "Processes",
		help: "Looks for stuck (zombie) processes and programs holding very many files open.",
	},
];

export const CHECK_STATUS = {
	ok: { label: "Working", tone: "good" },
	error: { label: "Error", tone: "bad" },
	unavailable: { label: "Not available", tone: "warn" },
	unsupported: { label: "Not on this OS", tone: "muted" },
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
};

export const KEY_KINDS = [
	{ kind: "listener", label: "Ports" },
	{ kind: "config", label: "Config files" },
	{ kind: "process", label: "Programs" },
	{ kind: "ip", label: "Login sources" },
	{ kind: "user", label: "Users" },
];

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

export const TONE_CLASSES = {
	good: "bg-green-50 text-green-800 border-green-200 dark:bg-green-900/20 dark:text-green-200 dark:border-green-700",
	info: "bg-blue-50 text-blue-800 border-blue-200 dark:bg-blue-900/20 dark:text-blue-200 dark:border-blue-700",
	warn: "bg-warning-50 text-warning-800 border-warning-200 dark:bg-warning-900/20 dark:text-warning-200 dark:border-warning-700",
	bad: "bg-red-50 text-red-800 border-red-200 dark:bg-red-900/20 dark:text-red-200 dark:border-red-700",
	muted:
		"bg-secondary-50 text-secondary-700 border-secondary-200 dark:bg-secondary-800 dark:text-secondary-200 dark:border-secondary-600",
};

const str = (v) => (v === undefined || v === null || v === "" ? null : v);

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
		default:
			return EVENT_TYPES[type] ?? type;
	}
}

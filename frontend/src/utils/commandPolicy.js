// The admin's policy for commands the AI suggests in the terminal. The
// checks mirror ValidatePolicyConfig on the server (ai/policy_config.go),
// which checks them again on save.

export const MAX_ALLOWLIST_ENTRIES = 100;
export const MAX_ALLOWLIST_PATTERN_LEN = 200;

export const POLICY_LEVELS = [
	{
		value: "strict",
		label: "Strict",
		text: "Only read-only commands can be sent. Anything that needs care is blocked.",
	},
	{
		value: "normal",
		label: "Normal",
		text: "Commands that need care are marked Caution, with the reason.",
	},
	{
		value: "permissive",
		label: "Permissive",
		text: "Commands that need care can be sent without a Caution mark. The reason is still shown.",
	},
];

export const ALLOW_MATCHES = [
	{ value: "exact", label: "Exact command" },
	{ value: "prefix", label: "Starts with" },
];

// Verdict names as the terminal shows them.
export const VERDICT_LABELS = {
	safe: "Read-only",
	warning: "Caution",
	blocked: "Blocked",
};

// Control characters (below 0x20 and DEL), as the server refuses them.
// biome-ignore lint/suspicious/noControlCharactersInRegex: matching them is the point
const CONTROL_CHARS = /[\u0000-\u001f\u007f]/;

// checkAllowEntry returns why one allow list pattern is refused, or "".
export function checkAllowEntry(pattern) {
	const p = String(pattern ?? "").trim();
	if (p === "") return "Enter a command";
	// The server counts characters (runes), not bytes or UTF-16 units.
	if ([...p].length > MAX_ALLOWLIST_PATTERN_LEN) {
		return `At most ${MAX_ALLOWLIST_PATTERN_LEN} characters`;
	}
	if (CONTROL_CHARS.test(p)) return "Must be one line of plain text";
	return "";
}

// checkAllowlist reads the editor rows ({ pattern, match }). It returns the
// cleaned list to send, problems by row index, and a problem with the whole
// list; allowlist is only safe to send when both are empty.
export function checkAllowlist(entries) {
	const rows = Array.isArray(entries) ? entries : [];
	const allowlist = [];
	const errors = {};
	const seen = new Set();
	rows.forEach((row, i) => {
		const pattern = String(row?.pattern ?? "").trim();
		const match = row?.match || "exact";
		const problem = checkAllowEntry(pattern);
		if (problem) {
			errors[i] = problem;
			return;
		}
		if (match !== "exact" && match !== "prefix") {
			errors[i] = "Choose exact or starts with";
			return;
		}
		if (seen.has(pattern)) {
			errors[i] = "This command is already on the list";
			return;
		}
		seen.add(pattern);
		allowlist.push({ pattern, match });
	});
	const listError =
		rows.length > MAX_ALLOWLIST_ENTRIES
			? `At most ${MAX_ALLOWLIST_ENTRIES} entries (${rows.length} given)`
			: "";
	return { allowlist, errors, listError };
}

// samePolicy says whether two policies have the same level and list.
export function samePolicy(a, b) {
	const x = a?.allowlist ?? [];
	const y = b?.allowlist ?? [];
	return (
		a?.level === b?.level &&
		x.length === y.length &&
		x.every((e, i) => e.pattern === y[i].pattern && e.match === y[i].match)
	);
}

// policyChangeNote says how the admin policy changed a command's verdict,
// e.g. "Caution before the admin policy", or "" when it did not.
export function policyChangeNote(policy) {
	const base = policy?.base_verdict;
	if (!base || base === policy?.verdict) return "";
	return `${VERDICT_LABELS[base] ?? base} before the admin policy`;
}

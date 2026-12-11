// Extra config paths the security watchdog hashes, on top of its built-in
// list. These rules mirror ValidateExtraPaths on the server
// (store/host_security_detect.go), which checks them again on save.

export const EXTRA_PATH_ROOTS = [
	"/etc/",
	"/opt/",
	"/srv/",
	"/usr/local/etc/",
	"/var/www/",
];
export const MAX_EXTRA_PATHS = 50;
export const MAX_EXTRA_PATH_BYTES = 1024;

const GLOB_CHARS = /[*?[\]]/;
// Control characters (below 0x20 and DEL) and backslashes, as the server
// and the agent refuse them.
// biome-ignore lint/suspicious/noControlCharactersInRegex: matching them is the point
const BAD_CHARS = /[\u0000-\u001f\u007f\\]/;

// cleanPath is Go's path.Clean for an absolute path without "..": no empty
// or "." parts, no trailing slash.
function cleanPath(p) {
	const parts = p.split("/").filter((s) => s !== "" && s !== ".");
	return `/${parts.join("/")}`;
}

// validGlob says whether a file-name pattern is one Go's path.Match accepts:
// every "[" class is closed, not empty, and its ranges are complete.
export function validGlob(text) {
	// Go walks runes; spreading a string walks code points the same way.
	const pattern = [...text];
	let i = 0;
	const n = pattern.length;
	const endOfClassItem = (j) =>
		j >= n || pattern[j] === "-" || pattern[j] === "]";
	while (i < n) {
		if (pattern[i] !== "[") {
			i++;
			continue;
		}
		i++;
		if (pattern[i] === "^") i++;
		let ranges = 0;
		for (;;) {
			if (i < n && pattern[i] === "]" && ranges > 0) {
				i++;
				break;
			}
			if (endOfClassItem(i)) return false;
			i++;
			if (i >= n) return false;
			if (pattern[i] === "-") {
				i++;
				if (endOfClassItem(i)) return false;
				i++;
				if (i >= n) return false;
			}
			ranges++;
		}
	}
	return true;
}

// checkExtraPath returns why one trimmed path is refused, or "".
export function checkExtraPath(p) {
	if (p === "") return "a path is empty";
	if (
		new TextEncoder().encode(p).length > MAX_EXTRA_PATH_BYTES ||
		BAD_CHARS.test(p)
	) {
		return "too long or has a character that is not allowed";
	}
	if (!p.startsWith("/")) return "must be an absolute path";
	if (p.split("/").includes("..")) return "must not contain ..";
	if (cleanPath(p) !== p) {
		return "is not a clean path (no //, /./ or trailing /)";
	}
	if (!EXTRA_PATH_ROOTS.some((r) => p.startsWith(r))) {
		return "must be under /etc, /opt, /srv, /usr/local/etc or /var/www";
	}
	const slash = p.lastIndexOf("/");
	const dir = p.slice(0, slash + 1);
	const base = p.slice(slash + 1);
	if (GLOB_CHARS.test(dir)) {
		return "a wildcard is allowed only in the file name";
	}
	if (GLOB_CHARS.test(base)) {
		if (base.includes("**")) {
			return "** is not supported; use one * per file name";
		}
		if (!validGlob(base)) return "bad wildcard pattern";
	}
	return "";
}

// parseExtraPaths reads one path per line. Blank lines are skipped. It
// returns the paths sorted without duplicates, as the server stores them,
// and a list of problems ({ path, message }); paths is only safe to send
// when problems is empty.
export function parseExtraPaths(text) {
	const problems = [];
	const seen = new Set();
	for (const line of String(text ?? "").split("\n")) {
		const p = line.trim();
		if (p === "") continue;
		const message = checkExtraPath(p);
		if (message) problems.push({ path: p, message });
		else seen.add(p);
	}
	const paths = [...seen].sort();
	if (paths.length > MAX_EXTRA_PATHS) {
		problems.push({
			path: "",
			message: `at most ${MAX_EXTRA_PATHS} paths (${paths.length} given)`,
		});
	}
	return { paths, problems };
}

// samePaths says whether two path lists hold the same paths.
export function samePaths(a, b) {
	const x = [...new Set(a ?? [])].sort();
	const y = [...new Set(b ?? [])].sort();
	return x.length === y.length && x.every((v, i) => v === y[i]);
}

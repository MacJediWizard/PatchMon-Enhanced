// Sorting and filtering for the per-host security table on the Security page.
// Hosts are the rows of /security/summary.

import {
	NEEDS_ATTENTION,
	POSTURE_ORDER,
	postureInfo,
	SCORED_POSTURES,
} from "./securityLabels";

// The status filter: every host, the ones that need a look, or one status.
export const ATTENTION_FILTER = "attention";

// Columns the table can sort by, with the direction a first click sorts in:
// the most worrying hosts first, names A to Z.
export const SORT_COLUMNS = {
	name: "asc",
	posture: "desc",
	risk: "desc",
	coverage: "asc",
	events: "desc",
	last_report: "desc",
};

// Worse statuses rank higher. A status this version does not know ranks
// lowest, below UNSUPPORTED.
const postureRank = (p) => {
	const i = POSTURE_ORDER.indexOf(p);
	return i === -1 ? 0 : POSTURE_ORDER.length - i;
};

// sortValue is the value a column compares, or null for "nothing to show",
// which always sorts last whatever the direction (as the Hosts list does).
function sortValue(h, key) {
	switch (key) {
		case "name":
			return (h.name || h.host_id || "").toLowerCase();
		case "posture":
			return postureRank(h.posture);
		case "risk":
			return SCORED_POSTURES.includes(h.posture) &&
				h.risk_score !== null &&
				h.risk_score !== undefined
				? h.risk_score
				: null;
		case "coverage":
			return h.coverage_total > 0 ? h.coverage_ok / h.coverage_total : null;
		case "events":
			// Critical events count first, then the rest.
			return (h.critical_events ?? 0) * 1_000_000 + (h.open_events ?? 0);
		case "last_report": {
			const t = h.last_report_at ? Date.parse(h.last_report_at) : Number.NaN;
			return Number.isNaN(t) ? null : t;
		}
		default:
			return null;
	}
}

const byName = (a, b) =>
	(a.name || a.host_id || "").localeCompare(b.name || b.host_id || "");

// sortHosts returns a sorted copy. Ties fall back to the host name, so the
// order is stable between refreshes.
export function sortHosts(hosts, { key, dir } = {}) {
	const list = [...(hosts ?? [])];
	if (!key || !(key in SORT_COLUMNS)) return list;
	const sign = dir === "asc" ? 1 : -1;
	return list.sort((a, b) => {
		const av = sortValue(a, key);
		const bv = sortValue(b, key);
		if (av === null && bv === null) return byName(a, b);
		if (av === null) return 1;
		if (bv === null) return -1;
		if (av < bv) return -sign;
		if (av > bv) return sign;
		return byName(a, b);
	});
}

// filterHosts keeps hosts with the chosen status ("" for all, "attention" for
// elevated, high or critical) whose name or id contains the text.
export function filterHosts(hosts, { posture = "", text = "" } = {}) {
	const needle = text.trim().toLowerCase();
	return (hosts ?? []).filter((h) => {
		if (posture === ATTENTION_FILTER) {
			if (!NEEDS_ATTENTION.includes(h.posture)) return false;
		} else if (posture && h.posture !== posture) {
			return false;
		}
		if (!needle) return true;
		return (
			(h.name ?? "").toLowerCase().includes(needle) ||
			(h.host_id ?? "").toLowerCase().includes(needle) ||
			postureInfo(h.posture).label.toLowerCase().includes(needle)
		);
	});
}

// postureFilterOptions lists the statuses present among the hosts, worst first,
// for the status filter. Statuses with no hosts are left out.
export function postureFilterOptions(postures = {}) {
	const keys = POSTURE_ORDER.filter((k) => postures[k] > 0);
	for (const k of Object.keys(postures)) {
		if (!keys.includes(k) && postures[k] > 0) keys.push(k);
	}
	return keys.map((k) => ({
		value: k,
		label: postureInfo(k).label,
		count: postures[k],
	}));
}

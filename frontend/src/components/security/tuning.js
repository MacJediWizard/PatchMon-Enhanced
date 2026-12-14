// Scoring and baseline tuning (Settings > Security) and the per-host check
// interval. The checks mirror ValidateSecurityTuning and
// ValidateSecurityInterval on the server (store/host_security_tuning.go),
// which checks them again on save.

export const MIN_INTERVAL_S = 60;
export const MAX_INTERVAL_S = 3600;

// The server's defaults: what PatchMon did before these were settings.
export const DEFAULT_TUNING = {
	ewma_alpha: 0.02,
	anomaly_sigmas: 3,
	band_elevated: 16,
	band_high: 40,
	band_critical: 70,
	risk_fire: 16,
	risk_clear: 12,
	interval_s: 300,
};

// The fields in the order the card shows them. whole: only whole numbers.
export const TUNING_FIELDS = [
	{
		key: "interval_s",
		label: "Check interval (seconds)",
		help: `How often agents send a security report, ${MIN_INTERVAL_S} to ${MAX_INTERVAL_S}. A host can use its own value on its Security tab.`,
		whole: true,
		step: 60,
	},
	{
		key: "ewma_alpha",
		label: "Learning speed",
		help: "How fast what is normal follows new reports, 0.005 to 0.5. Higher learns faster but also gets used to an attack sooner.",
		whole: false,
		step: 0.005,
	},
	{
		key: "anomaly_sigmas",
		label: "Unusual after (standard deviations)",
		help: "How far above normal a count must be to count as unusual, 2 to 6. Lower flags more.",
		whole: false,
		step: 0.5,
	},
	{
		key: "band_elevated",
		label: "Elevated from score",
		help: "Risk score where a host shows as Elevated.",
		whole: true,
		step: 1,
	},
	{
		key: "band_high",
		label: "High risk from score",
		help: "Must be above Elevated.",
		whole: true,
		step: 1,
	},
	{
		key: "band_critical",
		label: "Critical from score",
		help: "Must be above High risk, and 100 or less.",
		whole: true,
		step: 1,
	},
	{
		key: "risk_fire",
		label: "Alert at score",
		help: "A high risk alert is sent when the score reaches this, 1 to 100.",
		whole: true,
		step: 1,
	},
	{
		key: "risk_clear",
		label: "Clear alert below score",
		help: "The alert clears when the score drops below this. Must be lower than the alert score, so the alert does not flap.",
		whole: true,
		step: 1,
	},
];

// toTuningForm turns the server's values into text for the inputs.
export function toTuningForm(t) {
	const src = { ...DEFAULT_TUNING, ...(t ?? {}) };
	return Object.fromEntries(
		TUNING_FIELDS.map((f) => [f.key, String(src[f.key])]),
	);
}

// readNumber parses one input. It returns { value } or { error }.
function readNumber(text, whole) {
	const s = String(text ?? "").trim();
	if (s === "") return { error: "Enter a value" };
	const n = Number(s);
	if (!Number.isFinite(n)) return { error: "Enter a number" };
	if (whole && !Number.isInteger(n)) return { error: "Enter a whole number" };
	return { value: n };
}

// checkInterval checks a check interval typed as text. It returns
// { value } or { error }.
export function checkInterval(text) {
	const r = readNumber(text, true);
	if (r.error) return r;
	if (r.value < MIN_INTERVAL_S || r.value > MAX_INTERVAL_S) {
		return {
			error: `Between ${MIN_INTERVAL_S} and ${MAX_INTERVAL_S} seconds`,
		};
	}
	return r;
}

// checkTuning reads the form. It returns the numbers to send and the
// problems by field; values is only safe to send when errors is empty.
export function checkTuning(form) {
	const values = {};
	const errors = {};
	for (const f of TUNING_FIELDS) {
		const r = readNumber(form?.[f.key], f.whole);
		if (r.error) errors[f.key] = r.error;
		else values[f.key] = r.value;
	}
	const ok = (k) => !(k in errors);
	const between = (k, lo, hi) => {
		if (ok(k) && !(values[k] >= lo && values[k] <= hi)) {
			errors[k] = `Between ${lo} and ${hi}`;
		}
	};
	between("ewma_alpha", 0.005, 0.5);
	between("anomaly_sigmas", 2, 6);
	between("band_elevated", 1, 100);
	between("band_critical", 1, 100);
	between("risk_fire", 1, 100);
	if (ok("interval_s")) {
		const r = checkInterval(form.interval_s);
		if (r.error) errors.interval_s = r.error;
	}
	if (ok("band_high") && ok("band_elevated")) {
		if (values.band_high <= values.band_elevated) {
			errors.band_high = "Must be above the Elevated score";
		}
	}
	if (ok("band_critical") && ok("band_high")) {
		if (values.band_critical <= values.band_high) {
			errors.band_critical = "Must be above the High risk score";
		}
	}
	if (ok("risk_clear")) {
		if (values.risk_clear < 1) errors.risk_clear = "At least 1";
		else if (ok("risk_fire") && values.risk_clear >= values.risk_fire) {
			errors.risk_clear = "Must be below the alert score";
		}
	}
	return { values, errors };
}

// sameTuning says whether two tunings hold the same values.
export function sameTuning(a, b) {
	return TUNING_FIELDS.every((f) => Number(a?.[f.key]) === Number(b?.[f.key]));
}

// intervalText shows seconds the way people say them: "5 minutes",
// "90 seconds", "1 hour".
export function intervalText(seconds) {
	const s = Number(seconds);
	if (!Number.isFinite(s) || s <= 0) return "";
	if (s % 3600 === 0) return s === 3600 ? "1 hour" : `${s / 3600} hours`;
	if (s % 60 === 0) return s === 60 ? "1 minute" : `${s / 60} minutes`;
	return `${s} seconds`;
}

/**
 * Scoring tuning and check interval: the client checks mirror the server's
 * ValidateSecurityTuning, so a form that passes here is not refused on save.
 */
import { describe, expect, it } from "vitest";
import {
	checkInterval,
	checkTuning,
	DEFAULT_TUNING,
	intervalText,
	sameTuning,
	TUNING_FIELDS,
	toTuningForm,
} from "../../components/security/tuning";

const form = (change = {}) => ({ ...toTuningForm(DEFAULT_TUNING), ...change });

describe("checkTuning", () => {
	it("accepts the defaults and returns numbers", () => {
		const { values, errors } = checkTuning(form());
		expect(errors).toEqual({});
		expect(values).toEqual(DEFAULT_TUNING);
	});

	it("has a field for every tuning value", () => {
		expect(TUNING_FIELDS.map((f) => f.key).sort()).toEqual(
			Object.keys(DEFAULT_TUNING).sort(),
		);
	});

	it.each([
		[{ ewma_alpha: "0.004" }, "ewma_alpha", "Between 0.005 and 0.5"],
		[{ ewma_alpha: "0.6" }, "ewma_alpha", "Between 0.005 and 0.5"],
		[{ anomaly_sigmas: "1.5" }, "anomaly_sigmas", "Between 2 and 6"],
		[{ anomaly_sigmas: "7" }, "anomaly_sigmas", "Between 2 and 6"],
		[{ band_elevated: "0" }, "band_elevated", "Between 1 and 100"],
		[{ band_high: "16" }, "band_high", "Must be above the Elevated score"],
		[
			{ band_critical: "40" },
			"band_critical",
			"Must be above the High risk score",
		],
		[{ band_critical: "101" }, "band_critical", "Between 1 and 100"],
		[{ risk_fire: "0" }, "risk_fire", "Between 1 and 100"],
		[{ risk_clear: "0" }, "risk_clear", "At least 1"],
		[{ risk_clear: "16" }, "risk_clear", "Must be below the alert score"],
		[{ interval_s: "59" }, "interval_s", "Between 60 and 3600 seconds"],
		[{ interval_s: "3601" }, "interval_s", "Between 60 and 3600 seconds"],
		[{ interval_s: "90.5" }, "interval_s", "Enter a whole number"],
		[{ band_high: "40.5" }, "band_high", "Enter a whole number"],
		[{ ewma_alpha: "" }, "ewma_alpha", "Enter a value"],
		[{ ewma_alpha: "abc" }, "ewma_alpha", "Enter a number"],
		[{ history_days: "0" }, "history_days", "Between 1 and 30"],
		[{ history_days: "31" }, "history_days", "Between 1 and 30"],
		[{ history_max: "9" }, "history_max", "Between 10 and 2000"],
		[{ history_max: "2001" }, "history_max", "Between 10 and 2000"],
		[{ history_max: "50.5" }, "history_max", "Enter a whole number"],
		[{ peer_ip_storage: "hashed" }, "peer_ip_storage", "Choose one"],
		[{ peer_ip_storage: undefined }, "peer_ip_storage", "Choose one"],
	])("refuses %o", (change, field, message) => {
		const { errors } = checkTuning(form(change));
		expect(errors[field]).toBe(message);
	});

	it("accepts the edges of each range", () => {
		const { errors } = checkTuning(
			form({
				ewma_alpha: "0.005",
				anomaly_sigmas: "6",
				band_elevated: "1",
				band_high: "2",
				band_critical: "100",
				risk_fire: "100",
				risk_clear: "99",
				interval_s: "3600",
				history_days: "30",
				history_max: "2000",
				peer_ip_storage: "redacted",
			}),
		);
		expect(errors).toEqual({});
	});

	it("allows a fractional sigma", () => {
		const { values, errors } = checkTuning(form({ anomaly_sigmas: "2.5" }));
		expect(errors).toEqual({});
		expect(values.anomaly_sigmas).toBe(2.5);
	});
});

describe("checkInterval", () => {
	it("accepts 60 to 3600", () => {
		expect(checkInterval("60")).toEqual({ value: 60 });
		expect(checkInterval(" 3600 ")).toEqual({ value: 3600 });
	});
	it.each(["", "59", "3601", "1e9", "x", "120.5"])("refuses %j", (t) => {
		expect(checkInterval(t).error).toBeTruthy();
	});
});

describe("toTuningForm and sameTuning", () => {
	it("fills missing values with the defaults", () => {
		expect(toTuningForm({ risk_fire: 20 }).risk_fire).toBe("20");
		expect(toTuningForm(undefined).interval_s).toBe("300");
		expect(toTuningForm(undefined).peer_ip_storage).toBe("full");
	});
	it("compares by value", () => {
		expect(sameTuning(DEFAULT_TUNING, { ...DEFAULT_TUNING })).toBe(true);
		expect(
			sameTuning(DEFAULT_TUNING, { ...DEFAULT_TUNING, risk_fire: 17 }),
		).toBe(false);
		expect(
			sameTuning(DEFAULT_TUNING, {
				...DEFAULT_TUNING,
				peer_ip_storage: "redacted",
			}),
		).toBe(false);
		expect(sameTuning(DEFAULT_TUNING, undefined)).toBe(false);
	});
});

describe("intervalText", () => {
	it.each([
		[60, "1 minute"],
		[300, "5 minutes"],
		[90, "90 seconds"],
		[3600, "1 hour"],
		[0, ""],
		[undefined, ""],
	])("%j reads %j", (s, text) => {
		expect(intervalText(s)).toBe(text);
	});
});

export const summary = {
	failing: 12,
	review: 3,
	passing: 20,
	not_assessed: 9,
	no_automated_check: 66,
};

export const cmmcL2 = {
	id: "cmmc_l2",
	name: "CMMC 2.0 Level 2",
	source: "NIST SP 800-171 Rev 2",
	basis: "nist_800_171",
	controls_total: 110,
	summary,
	automated_coverage_pct: 31.8,
	hosts_in_scope: 14,
	hosts_assessed: 11,
	unmapped_rules: 4,
};

export const cisDocker = {
	id: "cis_docker",
	name: "CIS Docker Benchmark (Docker Bench)",
	source: "Docker Bench",
	basis: "",
	controls_total: 5,
	summary: {
		failing: 0,
		review: 2,
		passing: 3,
		not_assessed: 0,
		no_automated_check: 0,
	},
	automated_coverage_pct: 100,
	hosts_in_scope: 2,
	hosts_assessed: 2,
	unmapped_rules: 0,
};

export const frameworkList = (status = "ready") => ({
	index: {
		status,
		ssg_version: "0.1.81",
		rules_indexed: 2400,
		built_at: "2026-12-08T00:00:00Z",
	},
	scope: { host_id: null },
	disclaimer:
		"Automated checks cover only part of each control. Passing checks are evidence, not certification.",
	frameworks: [cmmcL2, cisDocker],
});

export const frameworkDetail = {
	framework: cmmcL2,
	families: [
		{ id: "AC", name: "Access Control", summary },
		{ id: "IA", name: "Identification and Authentication", summary },
	],
	controls: [
		{
			id: "AC.L2-3.1.1",
			ref_ids: ["3.1.1"],
			title: "Limit system access to authorized users",
			family: "AC",
			status: "failing",
			rules_mapped: 12,
			rules_with_results: 9,
			hosts_failing: 3,
			hosts_review: 0,
			hosts_passing: 8,
			hosts_assessed: 11,
			hosts_in_scope: 14,
		},
		{
			id: "IA.L2-3.5.6",
			ref_ids: ["3.5.6"],
			title: "Disable identifiers after a period of inactivity",
			family: "IA",
			status: "passing",
			rules_mapped: 2,
			rules_with_results: 2,
			hosts_failing: 0,
			hosts_review: 0,
			hosts_passing: 9,
			hosts_assessed: 9,
			hosts_in_scope: 14,
			host_coverage: "partial",
		},
	],
};

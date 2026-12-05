// Mirrors classifyComplianceScan in server-source-code/internal/store/compliance_dashboard.go.
export const hostComplianceStatus = (row) => {
	if (row?.compliance_status) return row.compliance_status;
	const score = Number(row?.score);
	if (score >= 80) return "compliant";
	if (score >= 60 || !(Number(row?.failed) > 0)) return "warning";
	return "critical";
};

// The agent's startup report says "error"/"partial" when a scanner is simply
// missing, and older agents word that as "failed to install" though no install
// ran. Only a failed install event means an install was actually attempted.
export const scannerSetupSummary = (status) => {
	const installFailed = (status?.install_events ?? []).some(
		(e) => e?.status === "failed",
	);
	const missing = Object.entries(status?.components ?? {})
		.filter(([, s]) => s === "failed")
		.map(([name]) => name)
		.sort();
	return {
		installFailed,
		missing,
		missingText: missing.length
			? `Not installed or not working: ${missing.join(", ")}.`
			: "",
	};
};

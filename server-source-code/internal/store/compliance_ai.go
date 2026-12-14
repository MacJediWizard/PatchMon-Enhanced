package store

import (
	"context"

	"github.com/PatchMon/PatchMon/server-source-code/internal/ai/insights"
	"github.com/PatchMon/PatchMon/server-source-code/internal/db"
)

// complianceRulesForAI is how many failed rules of a scan the AI is shown.
const complianceRulesForAI = 10

// ComplianceForAI returns the latest completed OpenSCAP scan of each of the
// given hosts, keyed by host id. Hosts that never finished a scan are left out.
func ComplianceForAI(ctx context.Context, q *db.Queries, hostIDs []string) (map[string]insights.Compliance, error) {
	out := map[string]insights.Compliance{}
	if len(hostIDs) == 0 {
		return out, nil
	}
	scans, err := q.ListLatestOpenSCAPScansForHosts(ctx, hostIDs)
	if err != nil {
		return nil, err
	}
	if len(scans) == 0 {
		return out, nil
	}
	scanIDs := make([]string, 0, len(scans))
	for _, sc := range scans {
		scanIDs = append(scanIDs, sc.ID)
		c := insights.Compliance{
			HostID: sc.HostID, ScanID: sc.ID, Profile: sc.ProfileName, Score: sc.Score,
			Passed: int(sc.Passed), Failed: int(sc.Failed),
		}
		if sc.CompletedAt.Valid {
			c.ScannedAt = sc.CompletedAt.Time
		}
		out[sc.HostID] = c
	}
	rules, err := q.ListFailedRulesForScans(ctx, db.ListFailedRulesForScansParams{
		ScanIds: scanIDs, PerScan: complianceRulesForAI,
	})
	if err != nil {
		return nil, err
	}
	byScan := make(map[string]string, len(scans))
	for _, sc := range scans {
		byScan[sc.ID] = sc.HostID
	}
	for _, r := range rules {
		hostID := byScan[r.ScanID]
		c := out[hostID]
		sev := ""
		if r.Severity != nil {
			sev = *r.Severity
		}
		c.FailedRules = append(c.FailedRules, insights.ComplianceRule{Ref: r.RuleRef, Title: r.Title, Severity: sev})
		out[hostID] = c
	}
	return out, nil
}

// ComplianceList is ComplianceForAI as a slice, in the order of hostIDs.
func ComplianceList(ctx context.Context, q *db.Queries, hostIDs []string) ([]insights.Compliance, error) {
	m, err := ComplianceForAI(ctx, q, hostIDs)
	if err != nil {
		return nil, err
	}
	out := make([]insights.Compliance, 0, len(m))
	for _, id := range hostIDs {
		if c, ok := m[id]; ok {
			out = append(out, c)
			delete(m, id) // a repeated id is shown once
		}
	}
	return out, nil
}

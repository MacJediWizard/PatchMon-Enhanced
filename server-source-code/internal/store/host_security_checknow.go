package store

import (
	"context"

	"github.com/PatchMon/PatchMon/server-source-code/internal/db"
	"github.com/PatchMon/PatchMon/server-source-code/internal/util"
)

// MinSecurityCheckNowAgentVersion is the oldest agent that runs a check-now
// request. Older agents drop the message without a word, so they are refused
// instead of being told the check was queued.
const MinSecurityCheckNowAgentVersion = "2.1.21"

// Lowest semver pre-release of the minimum, so 2.1.21-rc.N builds pass the gate.
const minSecurityCheckNowAgentFloor = MinSecurityCheckNowAgentVersion + "-0"

// SecurityCheckNowSupported reports whether an agent of this version runs
// check-now requests. An unknown version is not supported. The version is
// what the agent last reported, so it can lag an upgrade by one report.
func SecurityCheckNowSupported(agentVersion *string) bool {
	return agentVersion != nil && *agentVersion != "" &&
		util.CompareVersions(*agentVersion, minSecurityCheckNowAgentFloor) >= 0
}

// SecurityCheckTarget is a host a check-now request can reach.
type SecurityCheckTarget struct {
	HostID       string
	ApiID        string
	HostName     string
	AgentVersion *string
}

// CheckTargets returns the hosts with the watchdog on among hostIDs, or every
// such host when all is set. Hosts that are unknown or have it off are left out.
func (s *SecurityStore) CheckTargets(ctx context.Context, hostIDs []string, all bool) ([]SecurityCheckTarget, error) {
	if hostIDs == nil {
		hostIDs = []string{}
	}
	rows, err := s.db.DB(ctx).Queries.ListSecurityCheckTargets(ctx, db.ListSecurityCheckTargetsParams{AllHosts: all, HostIds: hostIDs})
	if err != nil {
		return nil, err
	}
	out := make([]SecurityCheckTarget, 0, len(rows))
	for _, r := range rows {
		out = append(out, SecurityCheckTarget{HostID: r.ID, ApiID: r.ApiID, HostName: r.FriendlyName, AgentVersion: r.AgentVersion})
	}
	return out, nil
}

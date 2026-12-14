package store

import (
	"context"

	"github.com/PatchMon/PatchMon/server-source-code/internal/db"
)

// SecurityCheckTarget is a host a check-now request can reach.
type SecurityCheckTarget struct {
	HostID   string
	ApiID    string
	HostName string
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
		out = append(out, SecurityCheckTarget{HostID: r.ID, ApiID: r.ApiID, HostName: r.FriendlyName})
	}
	return out, nil
}

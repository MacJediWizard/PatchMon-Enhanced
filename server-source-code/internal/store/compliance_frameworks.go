package store

import (
	"context"
	"strings"
	"sync"
	"time"

	hostctx "github.com/PatchMon/PatchMon/server-source-code/internal/context"
	"github.com/PatchMon/PatchMon/server-source-code/internal/db"
)

// frameworkInputsTTL bounds how stale the framework pages can be. Scan
// submission and cancellation clear the cache through invalidateDashboardCache.
const frameworkInputsTTL = 60 * time.Second

// FrameworkHostRow is a host as the framework rollup sees it.
type FrameworkHostRow struct {
	HostID       string
	Hostname     *string
	FriendlyName string
	// InScope is true when the framework applies to the host: its compliance
	// scanner of this type is enabled, or it has a latest scan of this type.
	InScope bool
	// LastScanAt is the newest completed_at among the host's latest scans of
	// this profile type, nil when it has none.
	LastScanAt *time.Time
}

// FrameworkInputs is everything a framework rollup reads from the database.
// The slices are shared through the cache and must not be modified.
type FrameworkInputs struct {
	Results []db.GetFrameworkResultsFromScansRow
	Hosts   []FrameworkHostRow
}

type frameworkInputsEntry struct {
	data *FrameworkInputs
	exp  time.Time
}

var (
	frameworkInputsMu    sync.Mutex
	frameworkInputsCache = map[string]frameworkInputsEntry{}
)

func frameworkInputsKey(ctx context.Context, profileType string, hostID *string) string {
	h := ""
	if hostID != nil {
		h = *hostID
	}
	return hostctx.TenantHostKey(ctx) + "|" + profileType + "|" + h
}

// invalidateFrameworkInputs drops every cached framework input for the
// request's tenant. Called from invalidateDashboardCache.
func invalidateFrameworkInputs(ctx context.Context) {
	prefix := hostctx.TenantHostKey(ctx) + "|"
	frameworkInputsMu.Lock()
	for k := range frameworkInputsCache {
		if strings.HasPrefix(k, prefix) {
			delete(frameworkInputsCache, k)
		}
	}
	frameworkInputsMu.Unlock()
}

// LoadFrameworkInputs returns the latest results of one profile type
// ("openscap" or "docker-bench") and the hosts they apply to.
//
// Unscoped, Hosts lists only in-scope hosts. Scoped to hostID, Results cover
// that host alone and Hosts holds it whether or not it is in scope, or is
// empty when the host does not exist.
//
// A host is in scope when compliance and the matching scanner are enabled, or
// when it has a latest scan of the type anyway (the scanner may have been
// turned off since). The second arm keeps hosts_assessed <= hosts_in_scope.
func (s *ComplianceStore) LoadFrameworkInputs(ctx context.Context, profileType string, hostID *string) (*FrameworkInputs, error) {
	key := frameworkInputsKey(ctx, profileType, hostID)
	now := time.Now()
	frameworkInputsMu.Lock()
	if e, ok := frameworkInputsCache[key]; ok && now.Before(e.exp) {
		frameworkInputsMu.Unlock()
		return e.data, nil
	}
	frameworkInputsMu.Unlock()

	d := s.db.DB(ctx)
	latest, err := d.Queries.GetLatestCompletedScans(ctx)
	if err != nil {
		return nil, err
	}
	var scanIDs []string
	lastScan := map[string]time.Time{}
	for _, sc := range latest {
		if sc.ProfileType != profileType || (hostID != nil && sc.HostID != *hostID) {
			continue
		}
		scanIDs = append(scanIDs, sc.ID)
		var t time.Time
		if sc.CompletedAt.Valid {
			t = sc.CompletedAt.Time
		}
		if prev, seen := lastScan[sc.HostID]; !seen || t.After(prev) {
			lastScan[sc.HostID] = t
		}
	}

	out := &FrameworkInputs{}
	if len(scanIDs) > 0 {
		out.Results, err = d.Queries.GetFrameworkResultsFromScans(ctx, scanIDs)
		if err != nil {
			return nil, err
		}
	}

	hosts, err := d.Queries.ListHostsForComplianceDashboard(ctx)
	if err != nil {
		return nil, err
	}
	for _, h := range hosts {
		if hostID != nil && h.ID != *hostID {
			continue
		}
		scannerOn := h.ComplianceOpenscapEnabled
		if profileType == "docker-bench" {
			scannerOn = h.ComplianceDockerBenchEnabled
		}
		last, scanned := lastScan[h.ID]
		row := FrameworkHostRow{
			HostID:       h.ID,
			Hostname:     h.Hostname,
			FriendlyName: h.FriendlyName,
			InScope:      (h.ComplianceEnabled && scannerOn) || scanned,
		}
		if scanned && !last.IsZero() {
			t := last
			row.LastScanAt = &t
		}
		if row.InScope || hostID != nil {
			out.Hosts = append(out.Hosts, row)
		}
	}

	frameworkInputsMu.Lock()
	frameworkInputsCache[key] = frameworkInputsEntry{data: out, exp: now.Add(frameworkInputsTTL)}
	frameworkInputsMu.Unlock()
	return out, nil
}

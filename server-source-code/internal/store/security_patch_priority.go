package store

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"slices"
	"time"

	"github.com/PatchMon/PatchMon/server-source-code/internal/db"
	"github.com/PatchMon/PatchMon/server-source-code/internal/security"
	"github.com/jackc/pgx/v5/pgtype"
)

// Exposure notes say why a host's ranking is not by exposure.
const (
	ExposureNoListeners   = "no_listeners"
	ExposureOwnersUnknown = "owners_unknown"
	ExposureWindows       = "windows"
	ExposureWatchdogOff   = "watchdog_off"
)

// Fleet patch list limits.
const (
	FleetPatchDefaultLimit = 50
	FleetPatchMaxLimit     = 200
)

// HostPatchPriority is one host's pending updates, ranked by exposure.
type HostPatchPriority struct {
	HostID        string               `json:"host_id"`
	ExposureKnown bool                 `json:"exposure_known"`
	ExposureNote  string               `json:"exposure_note,omitempty"`
	Items         []security.PatchItem `json:"items"`
	Counts        map[string]int       `json:"counts"`
	Digest        string               `json:"digest"`
}

// FleetPatchItem is a ranked update on one host.
type FleetPatchItem struct {
	security.PatchItem
	HostID   string `json:"host_id"`
	HostName string `json:"host_name"`
}

// FleetPatchPriority is the most exposed pending updates across the fleet.
type FleetPatchPriority struct {
	Items                 []FleetPatchItem `json:"items"`
	Counts                map[string]int   `json:"counts"`
	HostsWithoutListeners int              `json:"hosts_without_listeners"`
}

// fleetTiers are the tiers the fleet list shows, in order.
var fleetTiers = map[security.Exposure]int{
	security.TierExposedSecurity: 0,
	security.TierExposed:         1,
	security.TierKernelOrLibrary: 2,
	security.TierLocalOnly:       3,
}

func pendingPackage(name string, sec bool, cur string, avail *string, since pgtype.Timestamp) security.PendingPackage {
	p := security.PendingPackage{Name: name, Security: sec, Current: cur, PendingSince: pgTimePtr(since)}
	if avail != nil {
		p.Available = *avail
	}
	return p
}

// exposureKnown says whether a host's listener rows can rank its updates.
func exposureKnown(watchdog bool, osType string, ls []security.Listener) (bool, string) {
	switch {
	case !watchdog:
		return false, ExposureWatchdogOff
	case IsWindowsOSType(osType):
		return false, ExposureWindows
	case len(ls) == 0:
		return false, ExposureNoListeners
	}
	unknown := 0
	for _, l := range ls {
		if l.Pkg == "" {
			unknown++
		}
	}
	if unknown*2 > len(ls) {
		return false, ExposureOwnersUnknown
	}
	return true, ""
}

func patchCounts(items []security.PatchItem) map[string]int {
	out := map[string]int{}
	for _, it := range items {
		out[string(it.Tier)]++
	}
	return out
}

// patchDigest is a hash of the ranked list the AI would see: each line's
// package, tier, versions, ports and path, and the day it became pending.
func patchDigest(items []security.PatchItem) string {
	rows := make([][8]any, 0, len(items))
	for _, it := range items {
		since := ""
		if it.PendingSince != nil {
			since = it.PendingSince.UTC().Format(time.DateOnly)
		}
		rows = append(rows, [8]any{it.Package, it.Tier, it.Security, it.Current, it.Available, it.Via, it.Ports, since})
	}
	b, _ := json.Marshal(rows)
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// HostPatchPriority ranks a host's pending updates. It returns pgx.ErrNoRows
// when the host does not exist.
func (s *SecurityStore) HostPatchPriority(ctx context.Context, hostID string) (*HostPatchPriority, error) {
	return hostPatchPriority(ctx, s.db.DB(ctx).Queries, hostID)
}

// hostPatchPriority is HostPatchPriority on a given querier.
func hostPatchPriority(ctx context.Context, q *db.Queries, hostID string) (*HostPatchPriority, error) {
	host, err := q.ListHostAddresses(ctx, hostID)
	if err != nil {
		return nil, err
	}
	rows, err := q.ListHostPendingPackagesForPriority(ctx, hostID)
	if err != nil {
		return nil, err
	}
	lrows, err := q.ListHostSecurityListeners(ctx, hostID)
	if err != nil {
		return nil, err
	}
	pkgs := make([]security.PendingPackage, 0, len(rows))
	for _, r := range rows {
		pkgs = append(pkgs, pendingPackage(r.Name, r.IsSecurityUpdate, r.CurrentVersion, r.AvailableVersion, r.FirstSeenPending))
	}
	ls := listenerRows(lrows)
	known, note := exposureKnown(host.SecurityEnabled, host.OsType, ls)
	items := security.RankPatches(pkgs, ls, known)
	return &HostPatchPriority{
		HostID: hostID, ExposureKnown: known, ExposureNote: note,
		Items: items, Counts: patchCounts(items), Digest: patchDigest(items),
	}, nil
}

// FleetPatchPriority lists the most exposed pending updates on watchdog
// hosts. limit is clamped to 1..200; 0 means the default.
func (s *SecurityStore) FleetPatchPriority(ctx context.Context, limit int) (*FleetPatchPriority, error) {
	if limit <= 0 {
		limit = FleetPatchDefaultLimit
	}
	limit = min(limit, FleetPatchMaxLimit)
	all, counts, withoutListeners, err := fleetPatchItems(ctx, s.db.DB(ctx).Queries)
	if err != nil {
		return nil, err
	}
	out := &FleetPatchPriority{Items: []FleetPatchItem{}, Counts: counts, HostsWithoutListeners: withoutListeners}
	if len(all) > limit {
		all = all[:limit]
	}
	for i := range all {
		all[i].Rank = i + 1
	}
	if all != nil {
		out.Items = all
	}
	return out, nil
}

// fleetPatchItems is every fleet-tier item across watchdog hosts, sorted
// most urgent first and not truncated, with per-tier counts and the number
// of hosts without listener rows.
func fleetPatchItems(ctx context.Context, q *db.Queries) ([]FleetPatchItem, map[string]int, int, error) {
	lrows, err := q.ListFleetListeningPendingPackages(ctx)
	if err != nil {
		return nil, nil, 0, err
	}
	krows, err := q.ListFleetKernelPending(ctx)
	if err != nil {
		return nil, nil, 0, err
	}
	counts, err := q.CountFleetPendingByExposure(ctx)
	if err != nil {
		return nil, nil, 0, err
	}

	type hostRows struct {
		name      string
		pkgs      map[string]security.PendingPackage
		listeners []security.Listener
		seenL     map[string]bool
	}
	hosts := map[string]*hostRows{}
	get := func(id, friendly string, hostname *string) *hostRows {
		h := hosts[id]
		if h == nil {
			h = &hostRows{name: hostLabel(friendly, hostname), pkgs: map[string]security.PendingPackage{}, seenL: map[string]bool{}}
			hosts[id] = h
		}
		return h
	}
	for _, r := range lrows {
		h := get(r.HostID, r.FriendlyName, r.Hostname)
		h.pkgs[r.Name] = pendingPackage(r.Name, r.IsSecurityUpdate, r.CurrentVersion, r.AvailableVersion, r.FirstSeenPending)
		l := security.Listener{Proto: r.Proto, Addr: r.Addr, Port: int(r.Port), Proc: r.Proc, Pkg: r.Pkg, LibPkgs: r.LibPkgs}
		if id := l.Key() + "|" + l.Addr; !h.seenL[id] {
			h.seenL[id] = true
			h.listeners = append(h.listeners, l)
		}
	}
	for _, r := range krows {
		h := get(r.HostID, r.FriendlyName, r.Hostname)
		if _, ok := h.pkgs[r.Name]; !ok {
			h.pkgs[r.Name] = pendingPackage(r.Name, r.IsSecurityUpdate, r.CurrentVersion, r.AvailableVersion, r.FirstSeenPending)
		}
	}

	tierCounts := map[string]int{}
	var all []FleetPatchItem
	for id, h := range hosts {
		pkgs := make([]security.PendingPackage, 0, len(h.pkgs))
		for _, p := range h.pkgs {
			pkgs = append(pkgs, p)
		}
		for _, it := range security.RankPatches(pkgs, h.listeners, true) {
			if _, ok := fleetTiers[it.Tier]; !ok {
				continue
			}
			tierCounts[string(it.Tier)]++
			all = append(all, FleetPatchItem{PatchItem: it, HostID: id, HostName: h.name})
		}
	}
	slices.SortFunc(all, func(a, b FleetPatchItem) int {
		if c := cmp.Compare(fleetTiers[a.Tier], fleetTiers[b.Tier]); c != 0 {
			return c
		}
		if a.Security != b.Security {
			if a.Security {
				return -1
			}
			return 1
		}
		switch {
		case a.PendingSince != nil && b.PendingSince == nil:
			return -1
		case a.PendingSince == nil && b.PendingSince != nil:
			return 1
		case a.PendingSince != nil && b.PendingSince != nil:
			if c := a.PendingSince.Compare(*b.PendingSince); c != 0 {
				return c
			}
		}
		return cmp.Or(cmp.Compare(a.HostName, b.HostName), cmp.Compare(a.HostID, b.HostID), cmp.Compare(a.Package, b.Package))
	})
	return all, tierCounts, int(counts.HostsWithoutListeners), nil
}

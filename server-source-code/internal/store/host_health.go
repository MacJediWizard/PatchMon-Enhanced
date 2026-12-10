package store

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"net/netip"
	"strconv"
	"strings"

	"github.com/PatchMon/PatchMon/server-source-code/internal/db"
	"github.com/PatchMon/PatchMon/server-source-code/internal/models"
)

// Data the host health checks need that agents already send: disk use per
// mount, when updates first became pending, compliance scores over time and
// the version of each config file the security watchdog reads.

// diskSample is one row of InsertHostDiskSamples' samples JSON.
type diskSample struct {
	Mountpoint string `json:"mountpoint"`
	TotalBytes int64  `json:"total_bytes"`
	UsedBytes  int64  `json:"used_bytes"`
}

const gib = 1024 * 1024 * 1024

// diskSamplesFromDetails turns an agent's diskDetails JSON into samples. It
// uses totalBytes/usedBytes when the agent sends them and otherwise reads the
// Size text older agents send, "12.34GB (5.67GB used, ...)". Disks it cannot
// read are left out, and the first entry for a mount wins.
func diskSamplesFromDetails(raw []byte) []diskSample {
	if len(raw) == 0 {
		return nil
	}
	var disks []models.DiskInfo
	if json.Unmarshal(raw, &disks) != nil {
		return nil
	}
	seen := map[string]bool{}
	var out []diskSample
	for _, dk := range disks {
		if dk.MountPoint == "" || seen[dk.MountPoint] {
			continue
		}
		total, used := dk.TotalBytes, dk.UsedBytes
		if total == 0 {
			var t, u float64
			if n, _ := fmt.Sscanf(strings.TrimSpace(dk.Size), "%fGB (%fGB used", &t, &u); n != 2 {
				continue
			}
			if t <= 0 || u < 0 || math.IsInf(t, 0) || math.IsNaN(t) || math.IsNaN(u) {
				continue
			}
			total, used = uint64(t*gib), uint64(u*gib)
		}
		if total == 0 || total > math.MaxInt64 || used > total {
			continue
		}
		seen[dk.MountPoint] = true
		out = append(out, diskSample{Mountpoint: dk.MountPoint, TotalBytes: int64(total), UsedBytes: int64(used)})
	}
	return out
}

// recordDiskSamples stores the disk use in an agent's diskDetails JSON, at
// most one sample per mount an hour.
func recordDiskSamples(ctx context.Context, q *db.Queries, hostID string, raw []byte) error {
	samples := diskSamplesFromDetails(raw)
	if len(samples) == 0 {
		return nil
	}
	b, err := json.Marshal(samples)
	if err != nil {
		return err
	}
	return q.InsertHostDiskSamples(ctx, db.InsertHostDiskSamplesParams{HostID: hostID, Samples: b})
}

// syncPendingSince keeps host_package_pending_since in step with the host's
// pending updates after its package list was replaced: updates no longer
// pending are dropped and new ones start their clock now.
func syncPendingSince(ctx context.Context, q *db.Queries, hostID string) error {
	if err := q.DeleteClearedPendingSince(ctx, hostID); err != nil {
		return fmt.Errorf("DeleteClearedPendingSince: %w", err)
	}
	if err := q.UpsertPendingSince(ctx, hostID); err != nil {
		return fmt.Errorf("UpsertPendingSince: %w", err)
	}
	return nil
}

// isComparableConfig reports whether a config file should match across hosts
// in a group, for the group drift check. Files that differ by design, such as
// passwd or hosts, are left out.
func isComparableConfig(path string) bool {
	switch path {
	case "/etc/ssh/sshd_config", "/etc/sudoers", "/etc/ld.so.preload", "/etc/crontab", "/etc/resolv.conf":
		return true
	}
	for _, dir := range []string{"/etc/ssh/sshd_config.d/", "/etc/sudoers.d/", "/etc/pam.d/", "/etc/cron.d/"} {
		if rest, ok := strings.CutPrefix(path, dir); ok && rest != "" && !strings.Contains(rest, "/") {
			return true
		}
	}
	return false
}

type configVersion struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
}

// syncHostSecurityConfigs replaces the host's stored config versions with the
// comparable files in a full configs report. A nil list clears them.
func syncHostSecurityConfigs(ctx context.Context, q *db.Queries, hostID string, cs []secConfig) error {
	keep := []string{}
	var rows []configVersion
	seen := map[string]bool{}
	for _, c := range cs {
		if !isComparableConfig(c.Path) || seen[c.Path] {
			continue
		}
		seen[c.Path] = true
		keep = append(keep, c.Path)
		rows = append(rows, configVersion{Path: c.Path, SHA256: strings.ToLower(c.SHA256)})
	}
	if err := q.DeleteHostSecurityConfigsNotIn(ctx, db.DeleteHostSecurityConfigsNotInParams{HostID: hostID, Paths: keep}); err != nil {
		return fmt.Errorf("DeleteHostSecurityConfigsNotIn: %w", err)
	}
	if len(rows) == 0 {
		return nil
	}
	b, err := json.Marshal(rows)
	if err != nil {
		return err
	}
	if err := q.UpsertHostSecurityConfigs(ctx, db.UpsertHostSecurityConfigsParams{HostID: hostID, Configs: b}); err != nil {
		return fmt.Errorf("UpsertHostSecurityConfigs: %w", err)
	}
	return nil
}

// maxListenerLibPkgs caps the library packages stored per listener.
const maxListenerLibPkgs = 32

// listenerRow is one stored listening socket.
type listenerRow struct {
	Proto   string   `json:"proto"`
	Addr    string   `json:"addr"`
	Port    int      `json:"port"`
	Proc    string   `json:"proc"`
	Pkg     string   `json:"pkg"`
	LibPkgs []string `json:"lib_pkgs"`
}

func (l listenerRow) id() string { return l.Proto + "|" + l.Addr + "|" + strconv.Itoa(l.Port) }

// normListenerAddr turns the agent's bound address into the stored form.
// "*" (all interfaces, as some agents print it) and anything that does not
// parse become "", which patch priority treats as unknown scope, so free
// text never counts as reachable.
func normListenerAddr(addr string) string {
	a, err := netip.ParseAddr(addr)
	if err != nil {
		return ""
	}
	return a.Unmap().String()
}

// newListenerRow builds the stored row from a validated listener.
func newListenerRow(l secListener, libs []string) listenerRow {
	if libs == nil {
		libs = []string{}
	}
	return listenerRow{Proto: l.Proto, Addr: normListenerAddr(l.Addr), Port: l.Port, Proc: l.Proc, Pkg: l.Pkg, LibPkgs: libs}
}

// cleanLibPkgs dedupes the agent's library packages, drops values that fail
// checkStr and caps the list.
func cleanLibPkgs(in []string) []string {
	var out []string
	seen := map[string]bool{}
	for _, p := range in {
		if p == "" || seen[p] || len(p) > maxPeerPkg || checkStr("listener lib pkg", p) != nil {
			continue
		}
		seen[p] = true
		out = append(out, p)
		if len(out) == maxListenerLibPkgs {
			break
		}
	}
	return out
}

// syncHostSecurityListeners replaces the host's stored listening set with a
// full listeners report. An empty list clears it.
func syncHostSecurityListeners(ctx context.Context, q *db.Queries, hostID string, ls []listenerRow) error {
	ids := []string{}
	var rows []listenerRow
	seen := map[string]bool{}
	for _, l := range ls {
		if seen[l.id()] {
			continue
		}
		seen[l.id()] = true
		ids = append(ids, l.id())
		rows = append(rows, l)
	}
	if err := q.DeleteHostSecurityListenersNotIn(ctx, db.DeleteHostSecurityListenersNotInParams{HostID: hostID, Ids: ids}); err != nil {
		return fmt.Errorf("DeleteHostSecurityListenersNotIn: %w", err)
	}
	if len(rows) == 0 {
		return nil
	}
	b, err := json.Marshal(rows)
	if err != nil {
		return err
	}
	if err := q.UpsertHostSecurityListeners(ctx, db.UpsertHostSecurityListenersParams{HostID: hostID, Listeners: b}); err != nil {
		return fmt.Errorf("UpsertHostSecurityListeners: %w", err)
	}
	return nil
}

// maxPeerRowsPerReport caps the destinations one report records.
const maxPeerRowsPerReport = 500

type peerRow struct {
	Exe   string `json:"exe"`
	Comm  string `json:"comm"`
	RAddr string `json:"raddr"`
	RPort int    `json:"rport"`
}

// upsertHostSecurityPeers records which program reached which address and
// port. Peers without an exe are skipped: same-program facts match on exe.
func upsertHostSecurityPeers(ctx context.Context, q *db.Queries, hostID string, peers []secPeer) error {
	var rows []peerRow
	seen := map[peerRow]bool{}
	for _, p := range peers {
		if p.Exe == "" {
			continue
		}
		r := peerRow{Exe: p.Exe, RAddr: p.RAddr, RPort: p.RPort}
		if seen[r] {
			continue
		}
		seen[r] = true
		r.Comm = p.Comm
		rows = append(rows, r)
		if len(rows) == maxPeerRowsPerReport {
			break
		}
	}
	if len(rows) == 0 {
		return nil
	}
	b, err := json.Marshal(rows)
	if err != nil {
		return err
	}
	if err := q.UpsertHostSecurityPeers(ctx, db.UpsertHostSecurityPeersParams{HostID: hostID, Peers: b}); err != nil {
		return fmt.Errorf("UpsertHostSecurityPeers: %w", err)
	}
	return nil
}

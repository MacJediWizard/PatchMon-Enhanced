package security

import (
	"cmp"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"
)

// PendingPackage is one update waiting on a host.
type PendingPackage struct {
	Name, Current, Available string
	Security                 bool
	PendingSince             *time.Time
}

// PublishedPort is a port a running container publishes on the host.
type PublishedPort struct {
	Port             int
	Container, Image string
}

// Exposure is how reachable the program a package belongs to is.
type Exposure string

// Exposure tiers, most urgent first.
const (
	TierExposedSecurity  Exposure = "exposed_security"   // security update, reachable from the network
	TierExposed          Exposure = "exposed"            // update, reachable from the network
	TierKernelOrLibrary  Exposure = "kernel_or_library"  // security update to the kernel or a core library, no listener link
	TierLocalOnly        Exposure = "local_only"         // only reachable from this host
	TierNoListenerLinked Exposure = "no_listener_linked" // no listening port linked to the package
	TierUnknown          Exposure = "unknown"            // listener data missing or unusable
)

var tierOrder = map[Exposure]int{
	TierExposedSecurity:  0,
	TierExposed:          1,
	TierKernelOrLibrary:  2,
	TierLocalOnly:        3,
	TierNoListenerLinked: 4,
	TierUnknown:          4,
}

// maxPatchPorts caps the port strings on one item.
const maxPatchPorts = 5

// PatchItem is one ranked pending update.
type PatchItem struct {
	Package      string     `json:"package"`
	Current      string     `json:"current_version"`
	Available    string     `json:"available_version"`
	Security     bool       `json:"security"`
	Tier         Exposure   `json:"tier"`
	Via          string     `json:"via,omitempty"` // "library" when linked through lib_pkgs, "kernel"
	Rank         int        `json:"rank"`
	Ports        []string   `json:"ports"` // "tcp network:443 (nginx)", at most 5
	PendingSince *time.Time `json:"pending_since,omitempty"`
}

// ListenerReachable reports whether a socket bound to addr can be reached
// from other machines. Loopback is not; an address that did not parse ("")
// is unknown and so not counted as reachable here.
func ListenerReachable(addr string) bool {
	if addr == "" || Loopback(addr) {
		return false
	}
	_, err := netip.ParseAddr(addr)
	return err == nil
}

// listenerScope is the scope word a port string carries instead of the address.
func listenerScope(addr string) string {
	switch {
	case addr == "":
		return "unknown-scope"
	case ListenerReachable(addr):
		return "network"
	case Loopback(addr):
		return "loopback"
	}
	return "unknown-scope"
}

// kernelNames and kernelPrefixes must match the kernel-names block of
// ListFleetKernelPending (TestIsKernelPackageSQLMatches checks).
var (
	kernelNames    = []string{"kernel", "kernel-core", "linux"}
	kernelPrefixes = []string{"linux-image-", "linux-modules-", "kernel-modules"}
	coreLibNames   = []string{"openssl", "glibc", "libc6", "libnss3", "systemd-libs"}
	coreLibPrefix  = []string{"libssl", "zlib", "libcurl", "libgnutls"}
)

func nameMatches(name string, exact, prefixes []string) bool {
	if slices.Contains(exact, name) {
		return true
	}
	for _, p := range prefixes {
		if strings.HasPrefix(name, p) {
			return true
		}
	}
	return false
}

// IsKernelPackage reports whether name is a kernel package.
func IsKernelPackage(name string) bool { return nameMatches(name, kernelNames, kernelPrefixes) }

// IsCoreLibrary reports whether name is a library nearly every program uses,
// so a security update to it matters even though it owns no port. The list
// is short on purpose.
func IsCoreLibrary(name string) bool { return nameMatches(name, coreLibNames, coreLibPrefix) }

// RankPatches orders pending updates by how exposed the program they belong
// to is. known is false when the listener data cannot be trusted; every item
// is then unknown, except kernel and core library security updates, whose
// tier does not depend on listeners. Pure; the order never comes from AI.
func RankPatches(pkgs []PendingPackage, listeners []Listener, known bool) []PatchItem {
	items := make([]PatchItem, 0, len(pkgs))
	for _, p := range pkgs {
		var direct, lib []Listener
		for _, l := range listeners {
			switch {
			case l.Pkg != "" && l.Pkg == p.Name:
				direct = append(direct, l)
			case slices.Contains(l.LibPkgs, p.Name):
				lib = append(lib, l)
			}
		}
		linked := slices.Concat(direct, lib)
		it := PatchItem{
			Package: p.Name, Current: p.Current, Available: p.Available,
			Security: p.Security, PendingSince: p.PendingSince, Ports: []string{},
		}
		if len(direct) == 0 && len(lib) > 0 {
			it.Via = "library"
		}
		reachable := false
		for _, l := range linked {
			// An address that did not parse cannot be shown to be local.
			if ListenerReachable(l.Addr) || l.Addr == "" {
				reachable = true
			}
		}
		coreUpdate := p.Security && (IsKernelPackage(p.Name) || IsCoreLibrary(p.Name))
		switch {
		case !known:
			it.Tier = TierUnknown
			if coreUpdate {
				it.Tier = TierKernelOrLibrary
			}
		case reachable && p.Security:
			it.Tier = TierExposedSecurity
		case reachable:
			it.Tier = TierExposed
		case len(linked) == 0 && coreUpdate:
			it.Tier = TierKernelOrLibrary
		case len(linked) > 0:
			it.Tier = TierLocalOnly
		default:
			it.Tier = TierNoListenerLinked
		}
		if it.Tier == TierKernelOrLibrary && it.Via == "" && IsKernelPackage(p.Name) {
			it.Via = "kernel"
		}
		if it.Tier != TierUnknown && it.Tier != TierKernelOrLibrary {
			seen := map[string]bool{}
			for _, l := range linked {
				s := fmt.Sprintf("%s %s:%d", l.Proto, listenerScope(l.Addr), l.Port)
				if l.Proc != "" {
					s += " (" + l.Proc + ")"
				}
				if seen[s] || len(it.Ports) >= maxPatchPorts {
					continue
				}
				seen[s] = true
				it.Ports = append(it.Ports, s)
			}
		}
		items = append(items, it)
	}
	slices.SortStableFunc(items, func(a, b PatchItem) int {
		if c := cmp.Compare(tierOrder[a.Tier], tierOrder[b.Tier]); c != 0 {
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
		return cmp.Compare(a.Package, b.Package)
	})
	for i := range items {
		items[i].Rank = i + 1
	}
	return items
}

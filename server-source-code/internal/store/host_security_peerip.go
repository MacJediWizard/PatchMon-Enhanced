package store

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/PatchMon/PatchMon/server-source-code/internal/db"
	"github.com/PatchMon/PatchMon/server-source-code/internal/pgtime"
	"github.com/jackc/pgx/v5"
)

// How the connections check stores peer addresses (settings
// security_peer_ip_storage).
const (
	// PeerIPStorageFull keeps every address as the agent sent it.
	PeerIPStorageFull = "full"
	// PeerIPStorageRedacted keeps the /24 (IPv4) or /48 (IPv6) network and a
	// keyed hash of the address, so the same address still matches itself
	// without being readable. Addresses on the attack list and addresses of
	// hosts PatchMon monitors are kept in full.
	PeerIPStorageRedacted = "redacted"
)

// redactedHashLen is how many hex characters of the HMAC a redacted address
// keeps: 48 bits, enough that two addresses in one network do not collide.
const redactedHashLen = 12

// RedactPeerAddr turns ip into "<network>#<hash>": the /24 or /48 network and
// the first 12 hex characters of HMAC-SHA256(key, ip). A value that is not an
// address hashes whole under the network "unknown".
func RedactPeerAddr(key []byte, ip string) string {
	mac := hmac.New(sha256.New, key)
	a, err := netip.ParseAddr(ip)
	if err != nil {
		mac.Write([]byte(ip))
		return "unknown#" + hex.EncodeToString(mac.Sum(nil))[:redactedHashLen]
	}
	a = a.Unmap().WithZone("")
	bits := 24
	if a.Is6() {
		bits = 48
	}
	p, _ := a.Prefix(bits)
	mac.Write([]byte(a.String()))
	return p.String() + "#" + hex.EncodeToString(mac.Sum(nil))[:redactedHashLen]
}

// IsRedactedPeer reports whether a stored peer address is redacted. A real
// address never contains '#'.
func IsRedactedPeer(s string) bool { return strings.Contains(s, "#") }

// ParseRedactedPeer returns the network of a redacted peer address.
func ParseRedactedPeer(s string) (netip.Prefix, bool) {
	network, _, ok := strings.Cut(s, "#")
	if !ok {
		return netip.Prefix{}, false
	}
	p, err := netip.ParsePrefix(network)
	return p, err == nil
}

// peerIPKey returns the server-only redaction key, creating it on first use.
// It is never sent to an agent or returned by an API.
func peerIPKey(ctx context.Context, q *db.Queries) ([]byte, error) {
	k, err := q.GetSecurityPeerIPKey(ctx)
	if err == nil {
		return k, nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return nil, err
	}
	k = make([]byte, 32)
	if _, err := rand.Read(k); err != nil {
		return nil, err
	}
	// A concurrent first use may win; everyone then reads the stored key.
	if err := q.InsertSecurityPeerIPKey(ctx, k); err != nil {
		return nil, err
	}
	return q.GetSecurityPeerIPKey(ctx)
}

// peerRedactor redacts peer addresses for redacted storage. A nil
// *peerRedactor keeps every address in full.
type peerRedactor struct {
	key  []byte
	keep map[string]bool // attacker and monitored-host addresses
}

// newPeerRedactor loads the key and finds which of addrs stay in full: the
// attacker addresses given, and any a monitored host has.
func newPeerRedactor(ctx context.Context, q *db.Queries, addrs []string, attacker map[string]bool) (*peerRedactor, error) {
	key, err := peerIPKey(ctx, q)
	if err != nil {
		return nil, err
	}
	r := &peerRedactor{key: key, keep: map[string]bool{}}
	for ip, ok := range attacker {
		if ok {
			r.keep[ip] = true
		}
	}
	var look []string
	for _, a := range addrs {
		if !r.keep[a] && !IsRedactedPeer(a) {
			look = append(look, a)
		}
	}
	if len(look) > 0 {
		slices.Sort(look)
		known, err := q.ListMonitoredAddressesAmong(ctx, slices.Compact(look))
		if err != nil {
			return nil, err
		}
		for _, a := range known {
			r.keep[a] = true
		}
	}
	return r, nil
}

func (r *peerRedactor) addr(ip string) string {
	if r == nil || r.keep[ip] || IsRedactedPeer(ip) {
		return ip
	}
	return RedactPeerAddr(r.key, ip)
}

// peerRewriteBatch is how many stored peers one pass of the rewrite reads.
const peerRewriteBatch = 1000

// redactStoredPeers rewrites the stored peers that still hold a full address,
// leaving attacker and monitored-host addresses alone. Rows that land on the
// same redacted address merge, keeping the latest last_seen. It returns how
// many rows were rewritten.
func redactStoredPeers(ctx context.Context, q *db.Queries, now time.Time) (int64, error) {
	key, err := peerIPKey(ctx, q)
	if err != nil {
		return 0, err
	}
	type moveRow struct {
		HostID   string `json:"host_id"`
		Exe      string `json:"exe"`
		RAddr    string `json:"raddr"`
		RPort    int32  `json:"rport"`
		NewRAddr string `json:"new_raddr"`
	}
	var total int64
	after := db.ListFullHostSecurityPeersParams{RowLimit: peerRewriteBatch}
	for {
		rows, err := q.ListFullHostSecurityPeers(ctx, after)
		if err != nil {
			return total, err
		}
		if len(rows) == 0 {
			return total, nil
		}
		last := rows[len(rows)-1]
		after.AfterHost, after.AfterExe, after.AfterRaddr, after.AfterRport = last.HostID, last.Exe, last.Raddr, last.Rport
		addrs := make([]string, 0, len(rows))
		for _, r := range rows {
			addrs = append(addrs, r.Raddr)
		}
		slices.Sort(addrs)
		addrs = slices.Compact(addrs)
		hits, err := q.ListFleetAttackerIPsAmong(ctx, db.ListFleetAttackerIPsAmongParams{
			Ips: addrs, Since: pgtime.From(now.Add(-attackContactWindow)), MinHosts: 1,
		})
		if err != nil {
			return total, err
		}
		attacker := map[string]bool{}
		for _, ip := range hits {
			attacker[ip] = true
		}
		red := &peerRedactor{key: key, keep: attacker}
		known, err := q.ListMonitoredAddressesAmong(ctx, addrs)
		if err != nil {
			return total, err
		}
		for _, a := range known {
			red.keep[a] = true
		}
		var moves []moveRow
		for _, r := range rows {
			if n := red.addr(r.Raddr); n != r.Raddr {
				moves = append(moves, moveRow{HostID: r.HostID, Exe: r.Exe, RAddr: r.Raddr, RPort: r.Rport, NewRAddr: n})
			}
		}
		if len(moves) > 0 {
			b, err := json.Marshal(moves)
			if err != nil {
				return total, err
			}
			if _, err := q.RedactHostSecurityPeers(ctx, b); err != nil {
				return total, fmt.Errorf("RedactHostSecurityPeers: %w", err)
			}
			total += int64(len(moves))
		}
		if len(rows) < peerRewriteBatch {
			return total, nil
		}
	}
}

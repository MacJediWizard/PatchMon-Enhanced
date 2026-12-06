//go:build linux || freebsd || windows

package security

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"slices"
	"strconv"
)

// Limits that keep a report inside the server's bounds.
const (
	maxListeners = 2000
	maxConfigs   = 1000
	maxConfigLen = 16 << 20 // skip hashing files larger than 16 MiB
	maxHighFD    = 50
)

func fileSHA256(p string) (string, error) {
	f, err := os.Open(p)
	if err != nil {
		return "", err
	}
	defer func() { _ = f.Close() }()
	h := sha256.New()
	if _, err := io.Copy(h, io.LimitReader(f, maxConfigLen)); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// finishListeners drops duplicate sockets (one per address family or
// process), sorts the rest and caps the list.
func finishListeners(ls []Listener) []Listener {
	seen := make(map[string]bool, len(ls))
	out := ls[:0]
	for _, l := range ls {
		k := l.Proto + "|" + l.Addr + "|" + strconv.Itoa(l.Port) + "|" + l.Proc
		if seen[k] {
			continue
		}
		seen[k] = true
		out = append(out, l)
	}
	slices.SortFunc(out, func(a, b Listener) int {
		return cmp.Or(cmp.Compare(a.Proto, b.Proto), cmp.Compare(a.Port, b.Port),
			cmp.Compare(a.Addr, b.Addr), cmp.Compare(a.Proc, b.Proc), cmp.Compare(a.Pkg, b.Pkg))
	})
	if len(out) > maxListeners {
		out = out[:maxListeners]
	}
	return out
}

// finishHighFD sorts processes by open files, most first, and caps the list.
func finishHighFD(hs []HighFD) []HighFD {
	slices.SortFunc(hs, func(a, b HighFD) int {
		return cmp.Or(cmp.Compare(b.FDs, a.FDs), cmp.Compare(a.Name, b.Name))
	})
	if len(hs) > maxHighFD {
		hs = hs[:maxHighFD]
	}
	return hs
}

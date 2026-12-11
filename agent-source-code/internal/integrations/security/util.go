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
	"time"
)

// Limits that keep a report inside the server's bounds.
const (
	maxListeners = 2000
	maxConfigs   = 1000
	maxConfigLen = 16 << 20 // skip hashing files larger than 16 MiB
	maxHighFD    = 50

	// maxHighMem caps the processes check's high_mem list, and
	// highMemFloor is the resident size that puts a process on it.
	maxHighMem   = 20
	highMemFloor = 1 << 30
	// maxHighThreads caps the processes check's high_threads list, and
	// highThreadFloor is the thread count over which a process is on it.
	maxHighThreads  = 50
	highThreadFloor = 1000
	// longRunningAge is how old a process must be to count as long-running.
	longRunningAge = 30 * 24 * time.Hour

	// maxProcMatches caps the process_tree matches, maxChain the names in a
	// match's chain (the process plus its parents), and maxExeHash the
	// size of a program file the agent will hash.
	maxProcMatches = 100
	maxChain       = 8
	maxExeHash     = 64 << 20
)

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
		return cmp.Or(cmp.Compare(b.FDs, a.FDs), cmp.Compare(a.Name, b.Name), cmp.Compare(a.Exe, b.Exe))
	})
	if len(hs) > maxHighFD {
		hs = hs[:maxHighFD]
	}
	return hs
}

// fileSHA256Max hashes the regular file at p, or returns "" when it cannot
// be opened, is not a regular file or is larger than limit. p may be a
// /proc/<pid>/exe link, which still opens after the file was deleted.
func fileSHA256Max(p string, limit int64) string {
	f, err := os.Open(p)
	if err != nil {
		return ""
	}
	defer func() { _ = f.Close() }()
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() || fi.Size() > limit {
		return ""
	}
	h := sha256.New()
	if _, err := io.Copy(h, io.LimitReader(f, limit)); err != nil {
		return ""
	}
	return hex.EncodeToString(h.Sum(nil))
}

// finishHighThreads sorts processes by thread count, most first, and caps
// the list.
func finishHighThreads(hs []HighThread) []HighThread {
	slices.SortFunc(hs, func(a, b HighThread) int {
		return cmp.Or(cmp.Compare(b.Threads, a.Threads), cmp.Compare(a.Comm, b.Comm), cmp.Compare(a.Exe, b.Exe))
	})
	if len(hs) > maxHighThreads {
		hs = hs[:maxHighThreads]
	}
	return hs
}

// finishHighMem sorts processes by resident size, largest first, and caps
// the list.
func finishHighMem(hs []HighMem) []HighMem {
	slices.SortFunc(hs, func(a, b HighMem) int {
		return cmp.Or(cmp.Compare(b.RSSMB, a.RSSMB), cmp.Compare(a.Comm, b.Comm), cmp.Compare(a.Exe, b.Exe))
	})
	if len(hs) > maxHighMem {
		hs = hs[:maxHighMem]
	}
	return hs
}

// rssMB converts a resident size in bytes to whole MiB.
func rssMB(b uint64) int { return int(b >> 20) }

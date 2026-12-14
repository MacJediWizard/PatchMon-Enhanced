//go:build linux || freebsd || windows

package security

import (
	"cmp"
	"path"
	"slices"
	"strings"
)

// The process list (ProcessStats.List) feeds the process explorer. Every
// collector reads a few cheap fields for every process, selectProcList picks
// at most maxProcList of them, and only those have their name, executable and
// user read.
const (
	// maxProcList caps the list. The server rejects a longer one, so the two
	// must change together.
	maxProcList = 300
	// maxProcComm and maxProcExe are the longest name and executable the
	// server keeps; a longer name is cut, a longer path left out.
	maxProcComm = 256
	maxProcExe  = 1024
)

// procCand is one process as the list selection sees it.
type procCand struct {
	pid, ppid int32
	// start orders processes for the PID-reuse guard, in the platform's
	// units (as procNode.Start); 0 means unknown.
	start   int64
	ageS    int64  // seconds since start; 0 when unknown
	rss     uint64 // resident bytes
	fds     int
	threads int
	state   string
	// flagged marks a process the other lists would point at: a zombie, one
	// in disk wait, or one over the open-file, memory or thread floor.
	flagged bool
}

// entry is c as sent, before the per-process name, executable and user.
func (c procCand) entry() ProcEntry {
	return ProcEntry{PID: c.pid, PPID: c.ppid, RSSMB: rssMB(c.rss), Threads: c.threads, FDs: c.fds, AgeS: c.ageS, State: c.state}
}

// selectProcList picks at most limit processes. Flagged processes come first,
// then the largest by resident size, then the most open files, then the
// lowest PID, so the same host gives the same list from tick to tick. Each
// pick brings every parent not already chosen, and is skipped whole when it
// and those parents do not fit, so every chosen process's parent chain is in
// the list. A parent that started after its child is a reused PID: the link
// is not followed and the child's ppid is sent as 0. The result is sorted by
// PID; truncated is set when any process was left out.
func selectProcList(cands []procCand, limit int) (out []procCand, truncated bool) {
	byPID := make(map[int32]int, len(cands))
	uniq := make([]procCand, 0, len(cands))
	for _, c := range cands {
		if c.pid <= 0 {
			continue
		}
		if _, dup := byPID[c.pid]; dup {
			continue
		}
		byPID[c.pid] = len(uniq)
		uniq = append(uniq, c)
	}
	// parent returns the index of c's parent, or -1 when it has none in the
	// list. reused is set when the parent PID now belongs to a younger process.
	parent := func(c procCand) (i int, reused bool) {
		if c.ppid <= 0 || c.ppid == c.pid {
			return -1, false
		}
		i, ok := byPID[c.ppid]
		if !ok {
			return -1, false
		}
		if p := uniq[i]; p.start != 0 && c.start != 0 && p.start > c.start {
			return -1, true
		}
		return i, false
	}
	order := make([]int, len(uniq))
	for i := range order {
		order[i] = i
	}
	slices.SortFunc(order, func(a, b int) int {
		x, y := uniq[a], uniq[b]
		return cmp.Or(boolDesc(x.flagged, y.flagged), cmp.Compare(y.rss, x.rss), cmp.Compare(y.fds, x.fds), cmp.Compare(x.pid, y.pid))
	})
	chosen := make(map[int]bool, min(limit, len(uniq)))
	var chain []int
	for _, i := range order {
		if chosen[i] {
			continue
		}
		if len(chosen) >= limit {
			truncated = true
			break
		}
		chain = append(chain[:0], i)
		for p, _ := parent(uniq[i]); p >= 0 && !chosen[p] && !slices.Contains(chain, p); p, _ = parent(uniq[p]) {
			chain = append(chain, p)
		}
		if len(chosen)+len(chain) > limit {
			truncated = true
			continue
		}
		for _, j := range chain {
			chosen[j] = true
		}
	}
	out = make([]procCand, 0, len(chosen))
	for i := range chosen {
		c := uniq[i]
		if _, reused := parent(c); reused {
			c.ppid = 0
		}
		out = append(out, c)
	}
	slices.SortFunc(out, func(a, b procCand) int { return cmp.Compare(a.pid, b.pid) })
	return out, truncated
}

// boolDesc orders true before false.
func boolDesc(a, b bool) int {
	switch {
	case a == b:
		return 0
	case a:
		return -1
	}
	return 1
}

// listComm is a process name as the list sends it, cut to maxProcComm bytes.
func listComm(s string) string {
	s = cleanString(s)
	if len(s) > maxProcComm {
		s = strings.ToValidUTF8(s[:maxProcComm], "")
	}
	return s
}

// listExe is an executable path as the list sends it: home folders aliased,
// or "" when it is not absolute or longer than maxProcExe. Windows paths must
// already use forward slashes.
func listExe(exe string, salt []byte) string {
	exe = cleanString(aliasHome(exe, salt))
	if len(exe) > maxProcExe || (!path.IsAbs(exe) && !isDrivePath(exe)) {
		return ""
	}
	return exe
}

// listUser is the HashUser pseudonym of name, or "" without a salt or name.
func listUser(salt []byte, name string) string {
	if len(salt) == 0 || name == "" {
		return ""
	}
	return HashUser(salt, name)
}

// isDrivePath reports a Windows drive path with forward slashes ("C:/x").
func isDrivePath(p string) bool {
	return len(p) >= 3 && p[1] == ':' && p[2] == '/' && (p[0]|0x20) >= 'a' && (p[0]|0x20) <= 'z'
}

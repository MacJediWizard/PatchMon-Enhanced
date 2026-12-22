//go:build linux

package security

import (
	"cmp"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// Package-update attribution, for Debian. A write to a watched file is
// marked pkgOp when a dpkg maintainer script, or a program one started,
// made it. The pm_pkg rules log each run of dpkg, of each maintainer
// script it runs from /var/lib/dpkg, and of pam-auth-update and ucf, with
// pid, ppid and audit session, so the chain dpkg -> postinst ->
// pam-auth-update can be rebuilt after the fact.
//
// Only that chain counts. A program dpkg starts that is not a maintainer
// script, such as a --pre-invoke or --post-invoke hook, runs whatever
// command it was given, so it starts no chain. (A hook that runs a
// maintainer script by its path is taken as one: root can set such a hook,
// and can as well edit the scripts; docs/security-audit-rules.md lists
// this under Limits.) Nothing other package
// managers run counts either: rpm, dnf, zypper and pacman run scriptlets
// and hooks through a shell the log cannot tell apart, and rpm --eval runs
// Lua inside rpm itself. Those writes alert. Timing is never enough.
const (
	// pkgProcTTL: a process not seen for this long is forgotten, so a
	// reused pid does not inherit a finished package run.
	pkgProcTTL = 30 * 60
	pkgProcMax = 4096 // processes kept between reads
	pkgDepth   = 32   // ancestors walked in /proc
)

// pkgProc is a run of dpkg, or of a maintainer script or a program one
// started (Script).
type pkgProc struct {
	Since  int64  `json:"since"`            // when it was seen starting (unix seconds)
	Seen   int64  `json:"seen"`             // when it was last seen
	PPid   int    `json:"ppid,omitempty"`   // its parent when it started
	Ses    string `json:"ses,omitempty"`    // its audit session
	Script bool   `json:"script,omitempty"` // a maintainer script or a program one started
	// Pkg is the package whose maintainer script (in /var/lib/dpkg/info)
	// started the chain, "" for dpkg itself.
	Pkg string `json:"pkg,omitempty"`
	// Root is when the dpkg run the chain belongs to started.
	Root int64 `json:"root,omitempty"`
}

// dpkgPaths are the dpkg program. A run of it starts a chain.
var dpkgPaths = map[string]bool{"/usr/bin/dpkg": true, "/bin/dpkg": true}

// maintScriptRe matches an installed package's maintainer script in
// /var/lib/dpkg/info. A new package's preinst runs from the control files
// unpacked to /var/lib/dpkg/tmp.ci, but the tar dpkg-deb runs to unpack
// them is not logged as dpkg's, so a write there by root cannot be told
// from dpkg's: those scripts start no chain, and what they write alerts.
var maintScriptRe = regexp.MustCompile(`^/var/lib/dpkg/info/([^/]+)\.(preinst|postinst|prerm|postrm|config)$`)

// maintScript reports whether e runs a maintainer script, and the package
// it belongs to. The architecture is left off (libpam0g:amd64.postinst).
func (e *auditEvent) maintScript() (string, bool) {
	for _, p := range e.paths {
		if m := maintScriptRe.FindStringSubmatch(p); m != nil {
			pkg, _, _ := strings.Cut(m[1], ":")
			return pkg, true
		}
	}
	return "", false
}

// procStart is a running process's start time (unix seconds) and parent.
type procStart struct {
	at   int64
	ppid int
	ok   bool // false: not running, or /proc could not be read
}

// attribute walks the finished events in time order, tracking dpkg runs
// and the scripts they started, and marking the file writes those made.
func (t *auditTally) attribute() {
	evs := slices.Clone(t.done)
	slices.SortStableFunc(evs, func(a, b *auditEvent) int { return cmp.Compare(a.at, b.at) })
	procs := map[int]procStart{} // /proc answers, per pid, for this read
	for _, e := range evs {
		t.noteEdit(e)
		if e.pid <= 0 {
			continue
		}
		if e.success && slices.Contains(e.keys, AuditKeyPkg) {
			t.markExec(procs, e)
		}
		if slices.Contains(e.keys, AuditKeyFile) {
			if p, ok := t.scriptWrite(procs, e); ok {
				e.pkgOp, e.pkgName, e.pkgRoot = true, p.Pkg, p.root()
			}
		}
	}
}

// markExec records what the program e started means for its pid.
func (t *auditTally) markExec(procs map[int]procStart, e *auditEvent) {
	mark := pkgProc{Since: e.at, Seen: e.at, PPid: e.ppid, Ses: e.ses}
	parent, ok := t.live(procs, e.ppid, e)
	pkg, script := e.maintScript()
	switch {
	case script && t.editedScript(e):
		// A script something other than dpkg rewrote runs what that wrote:
		// no package update, so nothing it does is marked.
		delete(t.pkg, e.pid)
	case dpkgPaths[e.exe]:
		mark.Root = e.at
		t.pkg[e.pid] = mark
	case ok && !parent.Script && script:
		// A maintainer script dpkg ran.
		mark.Script, mark.Pkg, mark.Root = true, pkg, parent.root()
		t.pkg[e.pid] = mark
	case ok && parent.Script:
		// A program a script ran: it acts for the script's package, even
		// if it is another package's script.
		mark.Script, mark.Pkg, mark.Root = true, parent.Pkg, parent.root()
		t.pkg[e.pid] = mark
	default:
		// The pid now runs a program no maintainer script started.
		delete(t.pkg, e.pid)
	}
	if ok {
		t.seen(e.ppid, e.at)
	}
}

// dpkgInfoDir holds dpkg's maintainer scripts and file lists. The
// pm_pkginfo rule watches the folder above it, which also logs apt's lock
// files and dpkg's status: only writes under this one count.
const dpkgInfoDir = "/var/lib/dpkg/info"

// editedMax bounds the edited scripts kept between reads. Past it the
// oldest are dropped and every maintainer script counts as edited from
// then on (auditPos.EditedOverflow): writing to that many scripts would
// otherwise push the one that matters out.
const editedMax = 1024

// noteEdit records a write e made to a maintainer script: one by anything
// other than dpkg marks the script edited, one by dpkg (an install, an
// update, a removal) clears the mark.
func (t *auditTally) noteEdit(e *auditEvent) {
	if !e.success || !slices.Contains(e.keys, AuditKeyPkgInfo) {
		return
	}
	for _, p := range e.paths {
		if p = e.abs(p); !maintScriptRe.MatchString(p) {
			continue
		}
		if dpkgPaths[e.exe] {
			delete(t.edited, p)
		} else {
			t.edited[p] = e.at
		}
	}
}

// noteEdits records the reads' script writes when attribute does not run.
func (t *auditTally) noteEdits() {
	evs := slices.Clone(t.done)
	slices.SortStableFunc(evs, func(a, b *auditEvent) int { return cmp.Compare(a.at, b.at) })
	for _, e := range evs {
		t.noteEdit(e)
	}
}

// editedScript reports whether e runs a maintainer script marked edited.
func (t *auditTally) editedScript(e *auditEvent) bool {
	if t.editedOver {
		return true
	}
	for _, p := range e.paths {
		if _, ok := t.edited[e.abs(p)]; ok {
			return true
		}
	}
	return false
}

// infoWritten reports whether something other than dpkg wrote to
// /var/lib/dpkg/info in this read: a package update in the same read
// proves nothing then, as the scripts or file lists it used may be the
// ones written.
func (t *auditTally) infoWritten() bool {
	for _, e := range t.done {
		if e.success && slices.Contains(e.keys, AuditKeyPkgInfo) && !dpkgPaths[e.exe] && e.watchedPathStrict([]string{dpkgInfoDir}) != "" {
			return true
		}
	}
	return false
}

// saveEdited carries the edited set to the next read: the newest
// editedMax, and whether any were ever dropped.
func (t *auditTally) saveEdited(next *auditPos) {
	next.EditedScripts, next.EditedOverflow = nil, t.editedOver
	if len(t.edited) == 0 {
		return
	}
	if len(t.edited) <= editedMax {
		next.EditedScripts = maps.Clone(t.edited)
		return
	}
	keys := slices.Collect(maps.Keys(t.edited))
	slices.SortFunc(keys, func(a, b string) int { return cmp.Or(cmp.Compare(t.edited[b], t.edited[a]), cmp.Compare(a, b)) })
	next.EditedScripts = make(map[string]int64, editedMax)
	for _, k := range keys[:editedMax] {
		next.EditedScripts[k] = t.edited[k]
	}
	next.EditedOverflow = true
}

// root is when the dpkg run p belongs to started: Since for marks saved
// before Root was kept.
func (p pkgProc) root() int64 {
	if p.Root != 0 {
		return p.Root
	}
	return p.Since
}

// scriptWrite returns the mark of the maintainer script, or program one
// started, that made the write e: the writer is such a process and has the
// parent it started with, or its parent is one, or it still runs below one.
func (t *auditTally) scriptWrite(procs map[int]procStart, e *auditEvent) (pkgProc, bool) {
	if p, ok := t.live(procs, e.pid, e); ok && p.Script && p.PPid == e.ppid {
		t.seen(e.pid, e.at)
		return p, true
	}
	if p, ok := t.live(procs, e.ppid, e); ok && p.Script {
		t.seen(e.ppid, e.at)
		return p, true
	}
	if p, ok := t.procScriptChild(procs, e.pid, e.at); ok {
		return p, true
	}
	return t.procScriptChild(procs, e.ppid, e.at)
}

// live returns pid's mark when it can be the process that took part in
// event e: marked before e, seen within pkgProcTTL, in e's audit session,
// and not a later process that reused the pid.
func (t *auditTally) live(procs map[int]procStart, pid int, e *auditEvent) (pkgProc, bool) {
	p, ok := t.pkg[pid]
	if !ok || pid <= 0 || p.Since > e.at || e.at-p.Seen > pkgProcTTL || p.Ses != e.ses {
		return pkgProc{}, false
	}
	// A process now holding the pid that started after the mark and no
	// later than e is the one in e, so the marked one had ended. One that
	// started after e says nothing about e. A reusing process that has
	// ended by now is not caught: that needs root and e's audit session.
	if st := t.procStart(procs, pid); st.ok && st.at > p.Since+1 && st.at <= e.at+1 {
		return pkgProc{}, false
	}
	return p, true
}

// seen marks pid as seen at time at.
func (t *auditTally) seen(pid int, at int64) {
	if p, ok := t.pkg[pid]; ok {
		p.Seen = max(p.Seen, at)
		t.pkg[pid] = p
	}
}

// procScriptChild returns the mark of the still-running script pid is or
// descends from, when pid is still running and started no later than at.
// It covers writers the log does not link to a script: a grandchild of
// one, run by a program the rules do not watch.
func (t *auditTally) procScriptChild(procs map[int]procStart, pid int, at int64) (pkgProc, bool) {
	for range pkgDepth {
		if pid <= 1 {
			return pkgProc{}, false
		}
		st := t.procStart(procs, pid)
		if !st.ok || st.at > at+1 {
			// Ended, or a later process that reused the pid.
			return pkgProc{}, false
		}
		if p, ok := t.pkg[pid]; ok && p.Script && st.at <= p.Since+1 && at-p.Seen <= pkgProcTTL {
			return p, true
		}
		pid = st.ppid
	}
	return pkgProc{}, false
}

// procStart reads when pid started and its parent from /proc, once per read.
func (t *auditTally) procStart(procs map[int]procStart, pid int) procStart {
	if st, ok := procs[pid]; ok {
		return st
	}
	var st procStart
	if t.h != nil && pid > 0 {
		st = t.h.procStart(pid)
	}
	procs[pid] = st
	return st
}

// procStart reads a running process's start time and parent from /proc.
func (h *procHost) procStart(pid int) procStart {
	up, ok := h.uptime()
	if !ok {
		return procStart{}
	}
	st, ok := h.statOf(strconv.Itoa(pid))
	if !ok || !st.full {
		return procStart{}
	}
	boot := float64(h.now().Unix()) - up
	return procStart{at: int64(boot + float64(st.start)/clockTicks), ppid: int(st.ppid), ok: true}
}

// pkgProcs is the set to carry to the next read: processes seen within
// pkgProcTTL of the newest, at most pkgProcMax of them.
func (t *auditTally) pkgProcs() map[int]pkgProc {
	var newest int64
	for _, p := range t.pkg {
		newest = max(newest, p.Seen)
	}
	if t.h != nil {
		newest = max(newest, t.h.now().Unix())
	}
	type entry struct {
		pid int
		p   pkgProc
	}
	var keep []entry
	for pid, p := range t.pkg {
		if newest-p.Seen <= pkgProcTTL {
			keep = append(keep, entry{pid, p})
		}
	}
	if len(keep) == 0 {
		return nil
	}
	slices.SortFunc(keep, func(a, b entry) int { return cmp.Or(cmp.Compare(b.p.Seen, a.p.Seen), cmp.Compare(a.pid, b.pid)) })
	if len(keep) > pkgProcMax {
		keep = keep[:pkgProcMax]
	}
	out := make(map[int]pkgProc, len(keep))
	for _, e := range keep {
		out[e.pid] = e.p
	}
	return out
}

// atoiOr0 parses a decimal audit field, 0 when it does not parse.
func atoiOr0(s string) int {
	n, err := strconv.Atoi(s)
	if err != nil {
		return 0
	}
	return n
}

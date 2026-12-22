//go:build linux

package security

import (
	"bufio"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"math"
	"os"
	"os/exec"
	"os/user"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/unix"
)

// The privesc, file_access and tmp_exec checks read auditd's log for events
// tagged with the AuditRules keys. One read serves all three checks in a
// report. Command arguments are never read: EXECVE and PROCTITLE records
// are skipped without parsing.
const (
	auditStateFile  = "security-audit.json"
	auditConfFile   = "/etc/audit/auditd.conf"
	auditDefaultLog = "/var/log/audit/audit.log"
	auditMaxBytes   = 32 << 20
	auditMaxHits    = 1000 // the server's file_access limit
	auditMaxExecs   = 500  // the server's tmp_exec limit
	auditMaxPerm    = 500  // perm_changes groups per report
	// auditMaxHash: larger programs are reported without a sha256.
	auditMaxHash   = 256 << 20
	auditctlLimit  = 10 * time.Second
	auditUnsetAUID = "4294967295"
)

// auditCheckKeys maps each audit check to its watch key.
var auditCheckKeys = map[string]string{
	Privesc:    AuditKeyPrivesc,
	FileAccess: AuditKeyFile,
	TmpExec:    AuditKeyTmpExec,
}

// tmpDirs are where tmp_exec looks for executed programs.
var tmpDirs = []string{"/tmp", "/var/tmp", "/dev/shm"}

// auditState is the procHost's auditd read state.
type auditState struct {
	auditctl   func(context.Context) (string, error) // lists loaded audit rules; nil = unknown
	auditMu    sync.Mutex
	auditPos   *auditPos   // nil until loaded from stateDir
	auditBatch *auditBatch // this report's shared read of the audit log

	// mac_denials: kernel messages from journald (nil = none) and the
	// check's own read position.
	kernelJournal kernelJournal
	macMu         sync.Mutex
	macPos        *macPos // nil until loaded from stateDir
}

// auditPos is where the audit checks resume reading.
type auditPos struct {
	logPos
	// Held means Offset is the start of an event that was still incomplete
	// at the last read. The next read counts it even if it is still
	// incomplete, so one broken event cannot stall the reader.
	Held    bool      `json:"held,omitempty"`
	SavedAt time.Time `json:"saved_at"`
	// PkgProcs are the dpkg runs and the maintainer scripts they started,
	// by pid, carried over so a script started in one read is known in the
	// next.
	PkgProcs map[int]pkgProc `json:"pkg_procs,omitempty"`
	// EditedScripts are the maintainer scripts in /var/lib/dpkg/info that
	// something other than dpkg wrote, with when, kept until dpkg writes
	// them again: a run of one is not taken as a package update.
	EditedScripts map[string]int64 `json:"edited_scripts,omitempty"`
	// EditedOverflow: more scripts were edited than EditedScripts keeps,
	// so every run of one is taken as edited. It stays set until this
	// file is removed.
	EditedOverflow bool `json:"edited_overflow,omitempty"`
	// Boot is when the host booted by the wall clock (now less uptime) at
	// the last read. PkgProcs times are wall clock times, checked against
	// process start times from /proc: when Boot moves (the clock was set,
	// or the host rebooted), they no longer compare and are dropped.
	Boot float64 `json:"boot,omitempty"`
}

// auditBatch is one read of the audit log, shared by the checks of a report.
type auditBatch struct {
	from  logPos // the saved position it was read from
	next  auditPos
	tally *auditTally
	taken map[string]bool // checks that already used it
	err   error
	// loaded lists the watch keys of the loaded rules; known is false when
	// they could not be listed.
	loaded map[string]bool
	known  bool
}

func (h *procHost) audit(ctx context.Context, check string, env Env) Result {
	key := auditCheckKeys[check]
	logPath := h.auditLogPath()
	running := h.auditdRunning()

	b := h.auditRead(ctx, check, logPath, env.Salt)
	missing := errors.Is(b.err, fs.ErrNotExist)
	if b.err != nil && !missing {
		return Result{Status: StatusError, Reason: b.err.Error()}
	}
	var res Result
	if !missing {
		res.Data, res.Status = b.tally.data(check), StatusOK
		next := b.next
		res.Commit = func() error { return h.saveAuditPos(next) }
	}
	if b.tally != nil && (b.tally.count(key) > 0 || (check == Privesc && b.tally.count(AuditKeySu) > 0)) {
		return res
	}
	switch {
	case missing && !running:
		return Result{Status: StatusUnavailable, Reason: "auditd is not installed (no " + logPath + ")"}
	case !running:
		res.Status, res.Reason, res.Data = StatusUnavailable, "auditd is not running", nil
	case b.known && !b.loaded[key]:
		res.Status, res.Reason, res.Data = StatusUnavailable, "the PatchMon audit rules are not loaded (no "+key+" rule)", nil
	case missing:
		return Result{Status: StatusError, Reason: "auditd is running but " + logPath + " does not exist"}
	}
	return res
}

// auditRead returns this report's read of the log, reading it when check has
// already used the last one or the saved position has moved since.
func (h *procHost) auditRead(ctx context.Context, check, logPath string, salt []byte) *auditBatch {
	h.auditMu.Lock()
	defer h.auditMu.Unlock()
	if h.auditPos == nil {
		var p auditPos
		h.loadState(auditStateFile, &p)
		h.auditPos = &p
	}
	saved := *h.auditPos
	if b := h.auditBatch; b != nil && !b.taken[check] && b.from == saved.logPos {
		b.taken[check] = true
		return b
	}
	b := &auditBatch{from: saved.logPos, taken: map[string]bool{check: true}, tally: h.newAuditTally(salt)}
	b.tally.pkg = maps.Clone(saved.PkgProcs)
	if b.tally.pkg == nil {
		b.tally.pkg = map[int]pkgProc{}
	}
	b.tally.edited = maps.Clone(saved.EditedScripts)
	if b.tally.edited == nil {
		b.tally.edited = map[string]int64{}
	}
	b.tally.editedOver = saved.EditedOverflow
	h.auditBatch = b
	b.loaded, b.known = h.auditKeysLoaded(ctx)
	b.tally.rulesVersion = h.auditRulesVersion(b.loaded, b.known)
	b.tally.permTracked = b.loaded[AuditKeyPerm] || (!b.known && b.tally.rulesVersion >= 2)
	var next logPos
	if saved.Path != logPath || h.now().Sub(saved.SavedAt) > authStaleAfter {
		// First run, a moved log or a long pause: start from the end.
		next, b.err = h.logEnd(logPath)
		b.tally.saveEdited(&b.next)
	} else {
		held := int64(-1)
		if saved.Held {
			held = saved.Offset
		}
		next, b.err = h.readLog(saved.logPos, auditMaxBytes, b.tally.line)
		if b.err == nil {
			if off, ok := b.tally.finish(held); ok {
				next = h.logPosAt(next.Path, fileID{ino: next.Inode, born: next.Born}, off)
				b.next.Held = true
			}
			// Package attribution needs the wall clock and /proc to agree
			// on when processes started; without that no write is marked.
			if boot, ok := h.bootTime(); ok {
				if saved.Boot != 0 && math.Abs(boot-saved.Boot) > bootDrift {
					b.tally.pkg = map[int]pkgProc{}
					b.tally.noteEdits()
				} else {
					b.tally.attribute()
				}
				b.next.Boot = boot
			} else {
				b.tally.pkg = map[int]pkgProc{}
				b.tally.noteEdits()
			}
			b.next.PkgProcs = b.tally.pkgProcs()
			b.tally.saveEdited(&b.next)
			b.tally.localPkgs = b.tally.infoWritten() || b.tally.checkLocalPkgs(ctx)
		}
	}
	b.next.logPos = next
	return b
}

// bootDrift is how far the boot time may move between reads before the
// carried package processes are dropped: NTP slews the clock by well under
// this between reads; a step or a reboot moves it more.
const bootDrift = 1.0

// bootTime is when the host booted by the wall clock: now less uptime.
func (h *procHost) bootTime() (float64, bool) {
	up, ok := h.uptime()
	if !ok {
		return 0, false
	}
	return float64(h.now().UnixNano())/1e9 - up, true
}

// checkLocalPkgs reports whether a watched file in this read was written
// by dpkg, or one of its scripts, for a package version no apt source
// offers. dpkg's own writes and its scripts' are the only ones checked:
// the server takes no other package program's writes as an update.
//
// A script's package comes from its path, a dpkg write's from the file's
// owner; their installed versions are checked. Writes with no known
// package (a script path with no package name, a file no package owns) leave dpkg.log
// to account for them, from when their dpkg run started.
func (t *auditTally) checkLocalPkgs(ctx context.Context) bool {
	watched := auditWatches(AuditKeyFile)
	var q localPkgQuery
	var since int64 // the earliest start of a run with an unknown package
	found := false
	for _, e := range t.done {
		if !slices.Contains(e.keys, AuditKeyFile) {
			continue
		}
		at := e.at
		if at == 0 {
			at = t.h.now().Unix()
		}
		switch {
		case e.pkgOp:
			start := e.pkgRoot
			if start == 0 || start > at {
				start = at - pkgProcTTL
			}
			if e.pkgName != "" {
				q.Pkgs = append(q.Pkgs, e.pkgName)
				// A second of slack: log times have whole seconds.
				q.PkgsSince = earliest(q.PkgsSince, time.Unix(start-1, 0))
			} else if since == 0 || start < since {
				since = start
			}
		case dpkgExes[e.exe]:
			// dpkg writes foo.dpkg-new and renames it over foo.
			if p := e.watchedPathStrict(watched); p != "" {
				q.Paths = append(q.Paths, cmp.Or(pkgTempBase(p), p))
			} else {
				q.Paths = append(q.Paths, "")
			}
			// dpkg logs a package's line as it starts unpacking it.
			if start := at - pkgProcTTL; q.PathsSince.IsZero() || start < q.PathsSince.Unix() {
				q.PathsSince = time.Unix(start-1, 0)
			}
		default:
			continue
		}
		found = true
	}
	if !found {
		return false
	}
	c, ok := t.h.pkgs.(localPkgChecker)
	if !ok {
		return false
	}
	if since != 0 {
		// A second of slack: log times have whole seconds.
		q.Since = time.Unix(since-1, 0)
	}
	slices.Sort(q.Pkgs)
	q.Pkgs = slices.Compact(q.Pkgs)
	slices.Sort(q.Paths)
	q.Paths = slices.Compact(q.Paths)
	return c.LocalPkgs(ctx, q)
}

func (h *procHost) saveAuditPos(p auditPos) error {
	p.SavedAt = h.now().UTC()
	h.auditMu.Lock()
	defer h.auditMu.Unlock()
	h.auditPos = &p
	return h.saveState(auditStateFile, p)
}

// auditLogPath is auditd's log_file setting, or the default.
func (h *procHost) auditLogPath() string {
	f, err := os.Open(h.path(auditConfFile))
	if err != nil {
		return auditDefaultLog
	}
	defer func() { _ = f.Close() }()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		k, v, ok := strings.Cut(sc.Text(), "=")
		if ok && strings.TrimSpace(k) == "log_file" {
			if v = strings.TrimSpace(v); path.IsAbs(v) {
				return path.Clean(v)
			}
		}
	}
	return auditDefaultLog
}

// auditRulesVersion is the version of the PatchMon audit rules in force:
// the installed rules file's header version, lowered to what the loaded
// keys show when the file was replaced but not loaded yet (no pm_pkginfo
// rule means at most 3, no pm_pkg rules at most 2, no pm_su or pm_perm
// rules 1). Without a rules
// file, the loaded keys decide. 0 means unknown.
func (h *procHost) auditRulesVersion(loaded map[string]bool, known bool) int {
	v := 0
	if b, err := os.ReadFile(h.path(AuditRulesFile)); err == nil {
		v = auditRulesFileVersion(string(b))
	}
	if !known {
		return v
	}
	switch {
	case loaded[AuditKeyPkgInfo] && loaded[AuditKeyPkg] && loaded[AuditKeySu] && loaded[AuditKeyPerm]:
		return max(v, 4)
	case loaded[AuditKeyPkg] && loaded[AuditKeySu] && loaded[AuditKeyPerm]:
		return 3
	case loaded[AuditKeySu] && loaded[AuditKeyPerm]:
		// Version 2 rules are loaded, whatever the file says: a newer file
		// is not loaded yet, an older one was edited by hand.
		return 2
	case loaded[AuditKeyPrivesc] || loaded[AuditKeyFile] || loaded[AuditKeyTmpExec]:
		return 1
	}
	return v
}

// auditdRunning reports whether an auditd process exists.
func (h *procHost) auditdRunning() bool {
	pids, err := h.pids()
	if err != nil {
		return false
	}
	for _, pid := range pids {
		if h.comm(pid) == "auditd" {
			return true
		}
	}
	return false
}

// auditKeysLoaded lists the watch keys of the loaded audit rules. known is
// false when the rules cannot be listed.
func (h *procHost) auditKeysLoaded(ctx context.Context) (keys map[string]bool, known bool) {
	if h.auditctl == nil {
		return nil, false
	}
	out, err := h.auditctl(ctx)
	if err != nil {
		return nil, false
	}
	keys = map[string]bool{}
	for _, line := range strings.Split(out, "\n") {
		f := strings.Fields(line)
		for i, v := range f {
			switch {
			case v == "-k" && i+1 < len(f):
				keys[f[i+1]] = true
			case strings.HasPrefix(v, "key="):
				keys[strings.TrimPrefix(v, "key=")] = true
			}
		}
	}
	return keys, true
}

// systemAuditctl lists the loaded audit rules (read-only).
func systemAuditctl(ctx context.Context) (string, error) {
	if _, err := exec.LookPath("auditctl"); err != nil {
		return "", err
	}
	ctx, cancel := context.WithTimeout(ctx, auditctlLimit)
	defer cancel()
	out, err := exec.CommandContext(ctx, "auditctl", "-l").Output()
	if err != nil {
		return "", fmt.Errorf("auditctl -l: %w", err)
	}
	return string(out), nil
}

// auditWatches returns the paths AuditRules watches under key, in order.
func auditWatches(key string) []string {
	var out []string
	for _, line := range strings.Split(AuditRules, "\n") {
		f := strings.Fields(line)
		if len(f) == 6 && f[0] == "-w" && f[4] == "-k" && f[5] == key {
			out = append(out, f[1])
		}
	}
	return out
}

// auditTally assembles keyed audit events from log lines and counts them.
type auditTally struct {
	h    *procHost
	salt []byte
	// rulesVersion is reported with the privesc and file_access payloads;
	// permTracked says whether pm_perm events are recorded at all (version
	// 1 rules have none, so perm_changes is null rather than empty).
	rulesVersion int
	permTracked  bool
	pending      map[string]*auditEvent // serial -> event awaiting its closing PROCTITLE or EOE record
	done         []*auditEvent
	pkg          map[int]pkgProc   // dpkg runs and the scripts they started, by pid
	edited       map[string]int64  // maintainer scripts written by something other than dpkg (auditPos.EditedScripts)
	editedOver   bool              // edits were dropped: every script counts as edited (auditPos.EditedOverflow)
	users        map[string]string // uid -> name
	// localPkgs: dpkg wrote a watched file and installed a package version
	// no apt source offers around then, or something other than dpkg wrote
	// to /var/lib/dpkg/info (FileAccessStats.LocalPkgs).
	localPkgs bool
}

// auditEvent is one keyed syscall event. Only the fields below are kept.
type auditEvent struct {
	start   int64 // offset of its first line
	old     bool  // read from the rotated file
	at      int64 // unix seconds, 0 when unknown
	keys    []string
	success bool
	arch    string // arch= code
	syscall string // syscall= number
	sysName string // SYSCALL= name in enriched logs
	exe     string
	pid     int
	ppid    int
	ses     string // audit session id
	user    string // login (auid) or real (uid) user name
	cwd     string
	paths   []string // PATH record names in item order, made absolute
	// pkgOp: a dpkg maintainer script started the process (see attribute).
	pkgOp bool
	// pkgName is that script's package, "" when its path carries
	// none; pkgRoot is when its dpkg run started.
	pkgName string
	pkgRoot int64
}

func (h *procHost) newAuditTally(salt []byte) *auditTally {
	return &auditTally{h: h, salt: salt, pending: map[string]*auditEvent{}, users: map[string]string{}, edited: map[string]int64{}}
}

// line handles one audit.log line.
func (t *auditTally) line(s string, off int64, old bool) {
	typ, serial, body, sec, ok := splitAuditLine(s)
	if !ok {
		return
	}
	switch typ {
	case "SYSCALL":
		f := auditFields(body)
		keys := ourKeys(auditString(f["key"]))
		if len(keys) == 0 {
			return
		}
		t.pending[serial] = &auditEvent{start: off, old: old, at: sec, keys: keys, success: f["success"] == "yes",
			arch: f["arch"], syscall: f["syscall"], sysName: auditString(f["SYSCALL"]),
			exe: auditString(f["exe"]), pid: atoiOr0(f["pid"]), ppid: atoiOr0(f["ppid"]), ses: f["ses"], user: t.userOf(f)}
	case "CWD":
		if e := t.pending[serial]; e != nil {
			e.cwd = auditString(auditFields(body)["cwd"])
		}
	case "PATH":
		if e := t.pending[serial]; e != nil {
			f := auditFields(body)
			if name := auditString(f["name"]); name != "" && f["nametype"] != "PARENT" {
				e.paths = append(e.paths, name)
			}
		}
	case "PROCTITLE", "EOE":
		// The kernel ends a syscall event with PROCTITLE, then EOE. auditd
		// does not write EOE to audit.log, so PROCTITLE is what closes an
		// event there; EOE still closes one when a log carries it.
		if e := t.pending[serial]; e != nil {
			t.done = append(t.done, e)
			delete(t.pending, serial)
		}
	}
}

// finish closes the read. Events still waiting for later records at the end
// of the current file are left for the next read, which then starts at the
// first of them: finish returns that offset. The event at held (an offset in
// the current file) was already left once and is counted as it is.
func (t *auditTally) finish(held int64) (int64, bool) {
	rewind, ok := int64(0), false
	for _, e := range t.pending {
		if !e.old && e.start != held && (!ok || e.start < rewind) {
			rewind, ok = e.start, true
		}
	}
	keep := t.done[:0]
	for _, e := range t.done {
		if !ok || e.old || e.start < rewind {
			keep = append(keep, e)
		}
	}
	for _, e := range t.pending {
		if !ok || e.old || e.start < rewind {
			keep = append(keep, e)
		}
	}
	t.done, t.pending = keep, nil
	return rewind, ok
}

// count is the number of finished events tagged key.
func (t *auditTally) count(key string) int {
	n := 0
	for _, e := range t.done {
		if slices.Contains(e.keys, key) {
			n++
		}
	}
	return n
}

// data is the payload for check.
func (t *auditTally) data(check string) any {
	switch check {
	case Privesc:
		st := PrivescStats{RulesVersion: t.rulesVersion}
		for _, e := range t.done {
			if e.success && (slices.Contains(e.keys, AuditKeyPrivesc) || slices.Contains(e.keys, AuditKeySu)) {
				st.add(e.privescProgram())
			}
		}
		return st
	case FileAccess:
		hits, truncated := t.fileHits()
		st := FileAccessStats{Hits: hits, RulesVersion: t.rulesVersion, LocalPkgs: t.localPkgs, Truncated: truncated}
		if t.permTracked {
			st.PermChanges = t.permChanges()
		}
		return st
	default:
		return TmpExecStats{Execs: t.tmpExecs()}
	}
}

// fileHits groups the pm_file events, and the pm_pkginfo writes dpkg did
// not make (dpkg's own come with every package install). When there are
// more than the server takes, the package program writes go last: one of those alone explains
// a change, so a hit by anything else must not be the one cut. truncated
// says some were cut.
func (t *auditTally) fileHits() (hits []FileHit, truncated bool) {
	watched, info := auditWatches(AuditKeyFile), []string{dpkgInfoDir}
	counts := map[FileHit]int{}
	for _, e := range t.done {
		var p string
		switch {
		case slices.Contains(e.keys, AuditKeyFile):
			// The fallback (no path under a watch) can be a name the caller
			// used, such as a link in a home folder: alias it like exe.
			p = aliasHome(e.watchedPath(watched), t.salt)
		case slices.Contains(e.keys, AuditKeyPkgInfo) && !dpkgExes[e.exe]:
			p = e.watchedPathStrict(info)
		}
		if p == "" {
			continue
		}
		counts[FileHit{Path: p, Exe: cleanString(aliasHome(e.exe, t.salt)), User: t.hash(e.user), Op: syscallOp(e.arch, e.syscall, e.sysName),
			PkgOp: e.pkgOp}]++
	}
	out := make([]FileHit, 0, len(counts))
	for h, n := range counts {
		h.Count = n
		out = append(out, h)
	}
	slices.SortFunc(out, func(a, b FileHit) int {
		return cmp.Or(boolCmp(a.pkgWrite(), b.pkgWrite()), cmp.Compare(b.Count, a.Count), cmp.Compare(a.Path, b.Path), cmp.Compare(a.Op, b.Op),
			cmp.Compare(a.Exe, b.Exe), cmp.Compare(a.User, b.User), boolCmp(a.PkgOp, b.PkgOp))
	})
	if len(out) > auditMaxHits {
		return out[:auditMaxHits], true
	}
	return out, false
}

// pkgWriterExes are the package programs whose writes the server may take
// as an update (its pkgWriterPaths); dpkgExes are the ones this agent
// checks for local packages.
var (
	dpkgExes      = map[string]bool{"/usr/bin/dpkg": true, "/bin/dpkg": true}
	pkgWriterExes = map[string]bool{
		"/usr/bin/dpkg": true, "/bin/dpkg": true, "/usr/bin/pacman": true,
		"/sbin/apk": true, "/usr/sbin/apk": true,
	}
)

// pkgWrite: a package program, or a dpkg script, made the change.
func (h FileHit) pkgWrite() bool { return h.PkgOp || pkgWriterExes[h.Exe] }

// boolCmp orders false before true.
func boolCmp(a, b bool) int {
	switch {
	case a == b:
		return 0
	case a:
		return 1
	}
	return -1
}

// permChanges groups the pm_perm events: mode, owner and extended
// attribute changes by logged-in users under auditPermDirs. A change
// through a file descriptor (fchmod) has no path in the log and is left
// out.
func (t *auditTally) permChanges() []PermChange {
	counts := map[PermChange]int{}
	for _, e := range t.done {
		if !e.success || !slices.Contains(e.keys, AuditKeyPerm) {
			continue
		}
		p := e.watchedPathStrict(auditPermDirs)
		if p == "" {
			continue
		}
		counts[PermChange{Path: p, Exe: cleanString(aliasHome(e.exe, t.salt)), User: t.hash(e.user), Op: OpAttr}]++
	}
	out := make([]PermChange, 0, len(counts))
	for c, n := range counts {
		c.Count = n
		out = append(out, c)
	}
	slices.SortFunc(out, func(a, b PermChange) int {
		return cmp.Or(cmp.Compare(b.Count, a.Count), cmp.Compare(a.Path, b.Path), cmp.Compare(a.Exe, b.Exe), cmp.Compare(a.User, b.User))
	})
	if len(out) > auditMaxPerm {
		out = out[:auditMaxPerm]
	}
	return out
}

// privescProgram names the program a privesc event ran. The pm_su key
// always means su; otherwise the executed path, or the program, decides.
func (e *auditEvent) privescProgram() string {
	if slices.Contains(e.keys, AuditKeySu) {
		return "su"
	}
	if len(e.paths) > 0 {
		if p := privescProgram(e.abs(e.paths[0])); p != "" {
			return p
		}
	}
	return privescProgram(e.exe)
}

func (t *auditTally) tmpExecs() []TmpExecHit {
	seen := map[TmpExecHit]bool{}
	hashes := map[string]string{}
	out := []TmpExecHit{}
	for _, e := range t.done {
		if !e.success || !slices.Contains(e.keys, AuditKeyTmpExec) {
			continue
		}
		p := e.tmpProgram()
		if p == "" {
			continue
		}
		sum, ok := hashes[p]
		if !ok {
			sum = t.h.hashProgram(p)
			hashes[p] = sum
		}
		x := TmpExecHit{Path: p, SHA256: sum, User: t.hash(e.user)}
		if !seen[x] && len(out) < auditMaxExecs {
			seen[x] = true
			out = append(out, x)
		}
	}
	slices.SortFunc(out, func(a, b TmpExecHit) int {
		return cmp.Or(cmp.Compare(a.Path, b.Path), cmp.Compare(a.SHA256, b.SHA256), cmp.Compare(a.User, b.User))
	})
	return out
}

// watchedPath is the event's path that a watch covers: a watched file or a
// file inside a watched directory, else the first path.
func (e *auditEvent) watchedPath(watched []string) string {
	if p := e.watchedPathStrict(watched); p != "" {
		return p
	}
	if len(e.paths) > 0 {
		return e.abs(e.paths[0])
	}
	return ""
}

// watchedPathStrict is watchedPath without the fallback: "" when no path of
// the event is a watched file or inside a watched directory. Inode-based
// rules (-F dir=) log the name the caller used, which can be a link in a
// home folder, so such a path is never sent.
func (e *auditEvent) watchedPathStrict(watched []string) string {
	for _, p := range e.paths {
		p = e.abs(p)
		for _, w := range watched {
			if p == w || strings.HasPrefix(p, w+"/") {
				return p
			}
		}
	}
	return ""
}

// tmpProgram is the file the event executed when it is in a temporary
// directory: the execve path (a script's own path), else the program.
func (e *auditEvent) tmpProgram() string {
	cands := []string{e.exe}
	if len(e.paths) > 0 {
		cands = []string{e.abs(e.paths[0]), e.exe}
	}
	for _, p := range cands {
		if inTmpDir(p) {
			return p
		}
	}
	return ""
}

// abs resolves a relative audit path against the event's working directory.
// The result is "" when it cannot be made absolute.
func (e *auditEvent) abs(p string) string {
	if !path.IsAbs(p) {
		if !path.IsAbs(e.cwd) {
			return ""
		}
		p = path.Join(e.cwd, p)
	}
	return cleanString(path.Clean(p))
}

func inTmpDir(p string) bool {
	if !path.IsAbs(p) {
		return false
	}
	p = path.Clean(p)
	for _, d := range tmpDirs {
		if strings.HasPrefix(p, d+"/") {
			return true
		}
	}
	return false
}

// hash is the pseudonym for a user name, or "" without a salt or a name.
func (t *auditTally) hash(name string) string {
	if len(t.salt) == 0 || name == "" {
		return ""
	}
	return HashUser(t.salt, name)
}

// userOf names who caused the event: the login user (auid) when set, else
// the real user (uid). Enriched logs carry the names; otherwise they are
// looked up.
func (t *auditTally) userOf(f map[string]string) string {
	if a := f["auid"]; a != "" && a != auditUnsetAUID && a != "-1" {
		if n := auditString(f["AUID"]); n != "" && n != "unset" {
			return n
		}
		return t.lookup(a)
	}
	if n := auditString(f["UID"]); n != "" {
		return n
	}
	return t.lookup(f["uid"])
}

func (t *auditTally) lookup(id string) string {
	if id == "" {
		return ""
	}
	if n, ok := t.users[id]; ok {
		return n
	}
	n := id
	if u, err := user.LookupId(id); err == nil {
		n = u.Username
	}
	t.users[id] = n
	return n
}

// hashProgram is the sha256 of the regular file at p (a path on the host),
// or "" when it is gone, not a regular file, larger than auditMaxHash, or
// not really inside a temporary directory. The file is opened without
// following a final symlink or blocking on a FIFO, and its real path is
// checked through the open descriptor, so a link planted in /tmp cannot
// make the agent hash a file elsewhere.
func (h *procHost) hashProgram(p string) string {
	f, err := os.OpenFile(h.path(p), os.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return ""
	}
	defer func() { _ = f.Close() }()
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() || fi.Size() > auditMaxHash {
		return ""
	}
	resolved, err := os.Readlink("/proc/self/fd/" + strconv.Itoa(int(f.Fd())))
	if err != nil || !h.inRealTmpDir(resolved) {
		return ""
	}
	sum := sha256.New()
	if _, err := io.Copy(sum, io.LimitReader(f, auditMaxHash+1)); err != nil {
		return ""
	}
	return hex.EncodeToString(sum.Sum(nil))
}

// inRealTmpDir reports whether resolved, a real path, is inside one of the
// host's temporary directories (themselves resolved).
func (h *procHost) inRealTmpDir(resolved string) bool {
	for _, d := range tmpDirs {
		dir, err := filepath.EvalSymlinks(h.path(d))
		if err == nil && strings.HasPrefix(resolved, dir+"/") {
			return true
		}
	}
	return false
}

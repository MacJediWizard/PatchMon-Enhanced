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
	h.auditBatch = b
	b.loaded, b.known = h.auditKeysLoaded(ctx)
	b.tally.rulesVersion = h.auditRulesVersion(b.loaded, b.known)
	b.tally.permTracked = b.loaded[AuditKeyPerm] || (!b.known && b.tally.rulesVersion >= 2)
	var next logPos
	if saved.Path != logPath || h.now().Sub(saved.SavedAt) > authStaleAfter {
		// First run, a moved log or a long pause: start from the end.
		next, b.err = h.logEnd(logPath)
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
		}
	}
	b.next.logPos = next
	return b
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
// the installed rules file's header version, lowered to 1 when the loaded
// rules lack the version 2 keys (the file was replaced but not loaded yet).
// Without a rules file, the loaded keys decide. 0 means unknown.
func (h *procHost) auditRulesVersion(loaded map[string]bool, known bool) int {
	v := 0
	if b, err := os.ReadFile(h.path(AuditRulesFile)); err == nil {
		v = auditRulesFileVersion(string(b))
	}
	if !known {
		return v
	}
	switch {
	case loaded[AuditKeySu] && loaded[AuditKeyPerm]:
		return max(v, 2)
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
	users        map[string]string // uid -> name
}

// auditEvent is one keyed syscall event. Only the fields below are kept.
type auditEvent struct {
	start   int64 // offset of its first line
	old     bool  // read from the rotated file
	keys    []string
	success bool
	arch    string // arch= code
	syscall string // syscall= number
	sysName string // SYSCALL= name in enriched logs
	exe     string
	user    string // login (auid) or real (uid) user name
	cwd     string
	paths   []string // PATH record names in item order, made absolute
}

func (h *procHost) newAuditTally(salt []byte) *auditTally {
	return &auditTally{h: h, salt: salt, pending: map[string]*auditEvent{}, users: map[string]string{}}
}

// line handles one audit.log line.
func (t *auditTally) line(s string, off int64, old bool) {
	typ, serial, body, ok := splitAuditLine(s)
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
		t.pending[serial] = &auditEvent{start: off, old: old, keys: keys, success: f["success"] == "yes",
			arch: f["arch"], syscall: f["syscall"], sysName: auditString(f["SYSCALL"]),
			exe: auditString(f["exe"]), user: t.userOf(f)}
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
		st := FileAccessStats{Hits: t.fileHits(), RulesVersion: t.rulesVersion}
		if t.permTracked {
			st.PermChanges = t.permChanges()
		}
		return st
	default:
		return TmpExecStats{Execs: t.tmpExecs()}
	}
}

func (t *auditTally) fileHits() []FileHit {
	watched := auditWatches(AuditKeyFile)
	counts := map[FileHit]int{}
	for _, e := range t.done {
		if !slices.Contains(e.keys, AuditKeyFile) {
			continue
		}
		// The fallback (no path under a watch) can be a name the caller
		// used, such as a link in a home folder: alias it like exe.
		p := aliasHome(e.watchedPath(watched), t.salt)
		if p == "" {
			continue
		}
		counts[FileHit{Path: p, Exe: cleanString(aliasHome(e.exe, t.salt)), User: t.hash(e.user), Op: syscallOp(e.arch, e.syscall, e.sysName)}]++
	}
	out := make([]FileHit, 0, len(counts))
	for h, n := range counts {
		h.Count = n
		out = append(out, h)
	}
	slices.SortFunc(out, func(a, b FileHit) int {
		return cmp.Or(cmp.Compare(b.Count, a.Count), cmp.Compare(a.Path, b.Path), cmp.Compare(a.Op, b.Op),
			cmp.Compare(a.Exe, b.Exe), cmp.Compare(a.User, b.User))
	})
	if len(out) > auditMaxHits {
		out = out[:auditMaxHits]
	}
	return out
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

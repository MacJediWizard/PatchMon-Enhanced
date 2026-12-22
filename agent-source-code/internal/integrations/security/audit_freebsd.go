//go:build freebsd

package security

import (
	"bufio"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"

	"golang.org/x/sys/unix"
)

// The privesc, file_access and tmp_exec checks read FreeBSD's own audit
// trail (BSM records written by auditd under /var/audit). One read serves
// all three checks in a report. Exec argument and environment tokens are
// skipped without being decoded.
//
// FreeBSD audits by event class, not by watched path, so the classes must
// be enabled in /etc/security/audit_control (BSMAuditControlHint) and the
// agent picks the watched programs and files out of every exec and file
// write record.
const (
	bsmStateFile   = "security-audit.json"
	bsmControlFile = "/etc/security/audit_control"
	bsmEventFile   = "/etc/security/audit_event"
	bsmDefaultDir  = "/var/audit"
	bsmMaxBytes    = 32 << 20 // trail bytes read per report
	bsmMaxRecord   = 4 << 20  // a larger record length means a corrupt trail
	bsmChunk       = 1 << 20
	bsmMaxPIDs     = 100000 // exec paths remembered per read, for file_access
	bsmUnsetAUID   = 0xffffffff

	// BSMAuditControlHint is the audit_control change the checks need.
	// flags applies to processes of logged-in users and naflags to the
	// rest (daemons, cron jobs). policy:cnt keeps processes running when
	// the trail's disk fills up; leaving argv out of policy keeps command
	// lines out of the trail.
	BSMAuditControlHint = "In /etc/security/audit_control set flags:lo,ex,fw,fm, naflags:lo,ex,fw,fm and policy:cnt, " +
		"then sysrc auditd_enable=YES && service auditd start"
)

// bsmPrivesc are the programs whose successful runs privesc counts.
var bsmPrivesc = []string{"/usr/local/bin/sudo", "/usr/local/bin/sudoedit", "/usr/bin/su", "/usr/local/bin/doas"}

// bsmWatched are the files and directories file_access reports changes to.
var bsmWatched = []string{
	"/etc/master.passwd", "/etc/passwd", "/etc/group", "/etc/spwd.db", "/etc/pwd.db",
	"/usr/local/etc/sudoers", "/usr/local/etc/sudoers.d", "/usr/local/etc/doas.conf",
	"/etc/ssh/sshd_config", "/etc/pam.d", "/etc/login.conf", "/root/.ssh",
}

// bsmTmpDirs are where tmp_exec looks for executed programs.
var bsmTmpDirs = []string{"/tmp", "/var/tmp"}

// bsmFileClasses are the audit classes of file changes: writes, attribute
// changes, creation and deletion. Reads are left out, like the Linux
// rules' "-p wa", so the agent's own config hashing never counts.
var bsmFileClasses = []string{"fw", "fm", "fc", "fd"}

// BSM event numbers of the exec system calls.
const (
	aueExec    = 7
	aueExecve  = 23
	aueFexecve = 43190
)

// auditState is the procHost's BSM trail read state.
type auditState struct {
	bsmRunning func() bool // reports whether auditd runs; nil = look at the process list
	bsmMu      sync.Mutex
	bsmPos     *bsmPos   // nil until loaded from stateDir
	bsmBatch   *bsmBatch // this report's shared read of the trail
}

// bsmPos is where the audit checks resume: an offset in the trail file with
// the given inode and birth time. A trail keeps its inode when auditd
// renames it on rotation, so a rotated trail is found again.
type bsmPos struct {
	Dir     string `json:"dir"`
	Inode   uint64 `json:"inode,omitempty"`
	Born    int64  `json:"born,omitempty"`
	Offset  int64  `json:"offset,omitempty"`
	SavedAt int64  `json:"saved_at,omitempty"` // unix seconds
}

// bsmBatch is one read of the trail, shared by the checks of a report.
type bsmBatch struct {
	from  bsmPos
	next  bsmPos
	tally *bsmTally
	taken map[string]bool
	err   error
}

func (h *procHost) audit(ctx context.Context, check string, env Env) Result {
	ctl, ctlErr := readAuditControl(h.path(bsmControlFile))
	if ctlErr != nil && !errors.Is(ctlErr, fs.ErrNotExist) {
		return Result{Status: StatusError, Reason: "read " + bsmControlFile + ": " + ctlErr.Error()}
	}
	running := h.auditdRunning()
	b := h.auditRead(ctx, check, ctl.dir, env.Salt, ctl.has("fm"))
	missing := errors.Is(b.err, fs.ErrNotExist)
	if b.err != nil && !missing {
		return Result{Status: StatusError, Reason: b.err.Error()}
	}
	var res Result
	if !missing {
		res.Data, res.Status = b.tally.data(check), StatusOK
		next := b.next
		res.Commit = func() error { return h.saveBSMPos(next) }
	}
	if b.tally != nil && b.tally.count(check) > 0 {
		return res
	}
	switch {
	case ctlErr != nil:
		return Result{Status: StatusUnavailable, Reason: "FreeBSD audit is not installed (no " + bsmControlFile + ")"}
	case !running:
		res.Status, res.Data = StatusUnavailable, nil
		res.Reason = "auditd is not running. " + BSMAuditControlHint
	case !ctl.covers(check):
		res.Status, res.Data = StatusUnavailable, nil
		res.Reason = "the audit_control flags do not record " + bsmCheckClasses(check) + ". " + BSMAuditControlHint
	case missing:
		return Result{Status: StatusError, Reason: "auditd is running but has no trail in " + ctl.dir}
	}
	return res
}

// bsmCheckClasses names the classes a check needs, for messages.
func bsmCheckClasses(check string) string {
	if check == FileAccess {
		return "file changes (fw, fm)"
	}
	return "program runs (ex)"
}

// auditdRunning reports whether an auditd process exists.
func (h *procHost) auditdRunning() bool {
	if h.bsmRunning != nil {
		return h.bsmRunning()
	}
	procs, err := listProcs()
	if err != nil {
		return false
	}
	for _, p := range procs {
		if p.comm == "auditd" && !p.zombie() {
			return true
		}
	}
	return false
}

// auditRead returns this report's read of the trail, reading it when check
// has already used the last one or the saved position has moved since.
// permTracked says whether the fm class is recorded, so perm_changes can be
// told apart from "not recorded".
func (h *procHost) auditRead(_ context.Context, check, dir string, salt []byte, permTracked bool) *bsmBatch {
	h.bsmMu.Lock()
	defer h.bsmMu.Unlock()
	if h.bsmPos == nil {
		var p bsmPos
		h.loadState(bsmStateFile, &p)
		h.bsmPos = &p
	}
	saved := *h.bsmPos
	if b := h.bsmBatch; b != nil && !b.taken[check] && b.from == saved {
		b.taken[check] = true
		return b
	}
	b := &bsmBatch{from: saved, taken: map[string]bool{check: true}, tally: newBSMTally(h, salt, readEventClasses(h.path(bsmEventFile)))}
	b.tally.permTracked = permTracked
	h.bsmBatch = b
	b.next, b.err = h.readTrail(saved, dir, b.tally)
	return b
}

func (h *procHost) saveBSMPos(p bsmPos) error {
	p.SavedAt = h.now().Unix()
	h.bsmMu.Lock()
	defer h.bsmMu.Unlock()
	h.bsmPos = &p
	return h.saveState(bsmStateFile, p)
}

// trailFile is one trail in the audit directory.
type trailFile struct {
	name string
	id   fileID
}

// readTrail reads the trail from pos and returns where the next read
// starts. On the first run, after a long pause or when the audit directory
// changed, it reads nothing and returns the end of the current trail.
func (h *procHost) readTrail(pos bsmPos, dir string, t *bsmTally) (bsmPos, error) {
	files, cur, err := h.trailFiles(dir)
	if err != nil {
		return bsmPos{}, err
	}
	end := bsmPos{Dir: dir, Inode: files[cur].id.ino, Born: files[cur].id.born, Offset: files[cur].id.size}
	if pos.Dir != dir || pos.Inode == 0 || h.now().Unix()-pos.SavedAt > int64(authStaleAfter.Seconds()) {
		return end, nil
	}
	start, off := cur, int64(0) // the saved trail is gone: read all of the current one
	for i, f := range files[:cur+1] {
		if f.id.ino == pos.Inode && f.id.born == pos.Born {
			start, off = i, pos.Offset
			break
		}
	}
	budget := int64(bsmMaxBytes)
	for i := start; ; i++ {
		f := files[i]
		if off > f.id.size {
			off = 0 // not the file the offset belongs to
		}
		next, stop, err := scanTrailFile(h.path(path.Join(dir, f.name)), off, &budget, i == cur, t.record)
		if err != nil {
			return bsmPos{}, err
		}
		if stop || i == cur {
			return bsmPos{Dir: dir, Inode: f.id.ino, Born: f.id.born, Offset: next}, nil
		}
		off = 0
	}
}

// trailFiles lists the trails in dir (as named on the host), oldest first,
// and the index of the one auditd writes to now.
func (h *procHost) trailFiles(dir string) ([]trailFile, int, error) {
	entries, err := os.ReadDir(h.path(dir))
	if err != nil {
		return nil, 0, err
	}
	current := ""
	if target, err := os.Readlink(h.path(path.Join(dir, "current"))); err == nil {
		current = filepath.Base(target)
	}
	var files []trailFile
	for _, e := range entries {
		if !trailName(e.Name()) || !e.Type().IsRegular() {
			continue
		}
		id, err := statFile(h.path(path.Join(dir, e.Name())))
		if err != nil {
			continue
		}
		files = append(files, trailFile{name: e.Name(), id: id})
	}
	slices.SortFunc(files, func(a, b trailFile) int { return cmp.Compare(a.name, b.name) })
	cur := -1
	for i, f := range files {
		if f.name == current || (current == "" && strings.HasSuffix(f.name, ".not_terminated")) {
			cur = i
		}
	}
	if cur < 0 {
		return nil, 0, fmt.Errorf("no current audit trail in %s: %w", dir, fs.ErrNotExist)
	}
	return files, cur, nil
}

// trailName reports whether name is an auditd trail file name:
// "<start>.<end>", "<start>.not_terminated" or "<start>.crash_recovery",
// where start is 14 digits.
func trailName(name string) bool {
	if len(name) < 16 || name[14] != '.' {
		return false
	}
	for _, c := range name[:14] {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

// scanTrailFile reads BSM records from file p starting at off, calling fn
// with each record, while budget lasts. It returns the offset after the
// last record read, and stop = true when the next read must resume in this
// file: the budget ran out, or the current trail ends in a record auditd is
// still writing. A corrupt file is skipped to its end.
func scanTrailFile(p string, off int64, budget *int64, current bool, fn func(rec []byte)) (int64, bool, error) {
	f, err := os.Open(p)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) && !current {
			return 0, false, nil // expired between listing and reading
		}
		return 0, false, err
	}
	defer func() { _ = f.Close() }()
	fi, err := f.Stat()
	if err != nil {
		return 0, false, err
	}
	return scanBSM(f, fi.Size(), off, budget, current, fn)
}

// scanBSM is scanTrailFile on an open file of the given size. Records
// written after the size was taken are left for the next read.
func scanBSM(r io.ReaderAt, size, off int64, budget *int64, current bool, fn func(rec []byte)) (int64, bool, error) {
	var buf []byte
	base := off // file offset of buf[0]
	for {
		n, need := bsmRecordLen(buf)
		if n < 0 {
			return size, false, nil // not a record: nothing after it can be trusted
		}
		if n > 0 {
			if *budget < int64(n) {
				return base, true, nil
			}
			fn(buf[:n])
			*budget -= int64(n)
			buf, base = buf[n:], base+int64(n)
			continue
		}
		end := base + int64(len(buf))
		if end >= size {
			switch {
			case len(buf) == 0:
				return base, false, nil
			case current:
				return base, true, nil // auditd is still writing this record
			default:
				return size, false, nil // a trail cut short
			}
		}
		if *budget < int64(need) {
			return base, true, nil
		}
		want := min(int64(max(bsmChunk, need-len(buf))), size-end)
		nb := make([]byte, len(buf), len(buf)+int(want))
		copy(nb, buf)
		m, err := r.ReadAt(nb[len(buf):cap(nb)], end)
		if err != nil && !errors.Is(err, io.EOF) {
			return 0, false, err
		}
		if int64(m) < want {
			size = end + int64(m) // truncated while reading
		}
		buf = nb[:len(buf)+m]
	}
}

// bsmRecordLen returns the length of the record at the start of b. When b
// is too short it returns 0 and the length needed to tell; for bytes that
// do not start a record it returns -1.
func bsmRecordLen(b []byte) (int, int) {
	if len(b) == 0 {
		return 0, 1
	}
	switch b[0] {
	case 0x11: // file token: starts and ends each trail
		if len(b) < 11 {
			return 0, 11
		}
		n := 11 + int(binary.BigEndian.Uint16(b[9:11]))
		if len(b) < n {
			return 0, n
		}
		return n, 0
	case 0x14, 0x15, 0x74, 0x79: // header32, header32_ex, header64, header64_ex
		if len(b) < 5 {
			return 0, 5
		}
		n := binary.BigEndian.Uint32(b[1:5])
		if n < 18 || n > bsmMaxRecord {
			return -1, 0
		}
		if len(b) < int(n) {
			return 0, int(n)
		}
		return int(n), 0
	}
	return -1, 0
}

// bsmRecord is the part of an audit record the checks read.
type bsmRecord struct {
	event      uint16
	paths      []string
	subject    bool // a subject token was seen
	auid, ruid uint32
	pid        uint32
	returned   bool // a return token was seen
	success    bool
}

// parseBSMRecord decodes one record from a header token to its trailer.
// It reads the event number, path names, the subject's audit and real user
// and process ID, and the return status. Tokens it does not know end the
// walk; what was read before them is kept. ok is false for a file token or
// a malformed header.
func parseBSMRecord(rec []byte) (bsmRecord, bool) {
	var r bsmRecord
	if len(rec) < 18 {
		return r, false
	}
	r.event = binary.BigEndian.Uint16(rec[6:8])
	var i int
	switch rec[0] {
	case 0x14:
		i = 18
	case 0x74:
		i = 26
	case 0x15, 0x79:
		at := int(binary.BigEndian.Uint32(rec[10:14]))
		if at != 4 && at != 16 {
			return r, false
		}
		i = 22 + at
		if rec[0] == 0x79 {
			i = 30 + at
		}
	default:
		return r, false
	}
	for i < len(rec) {
		id, body := rec[i], rec[i+1:]
		n := bsmTokenLen(id, body)
		if n < 0 || n > len(body) {
			break
		}
		t := body[:n]
		switch id {
		case 0x13: // trailer
			return r, true
		case 0x23: // path
			if p := bsmText(t[2:]); p != "" {
				r.paths = append(r.paths, p)
			}
		case 0x24, 0x75, 0x7a, 0x7c: // subject32, subject64, subject32_ex, subject64_ex
			r.subject = true
			r.auid = binary.BigEndian.Uint32(t[0:4])
			r.ruid = binary.BigEndian.Uint32(t[12:16])
			r.pid = binary.BigEndian.Uint32(t[20:24])
		case 0x27, 0x72: // return32, return64
			r.returned, r.success = true, t[0] == 0
		}
		i += 1 + n
	}
	return r, true
}

// bsmTokenLen is the length of a token's body (after its ID byte), or -1
// for an unknown token or one cut short.
func bsmTokenLen(id byte, b []byte) int {
	u16 := func(at int) int {
		if len(b) < at+2 {
			return -1
		}
		return int(binary.BigEndian.Uint16(b[at:]))
	}
	u32 := func(at int) int {
		if len(b) < at+4 {
			return -1
		}
		v := binary.BigEndian.Uint32(b[at:])
		if v > bsmMaxRecord {
			return -1
		}
		return int(v)
	}
	plus := func(fixed, n int) int {
		if n < 0 {
			return -1
		}
		return fixed + n
	}
	addr := func(fixed, at int) int { // a fixed part, then an address whose type (length) is a u32 at "at"
		t := u32(at)
		if t != 4 && t != 16 {
			return -1
		}
		return fixed + t
	}
	switch id {
	case 0x13: // trailer: magic, count
		return 6
	case 0x23, 0x28, 0x29, 0x60: // path, text, opaque, zonename: u16 length + bytes
		return plus(2, u16(0))
	case 0x24, 0x26: // subject32, process32
		return 36
	case 0x75, 0x77: // subject64, process64
		return 40
	case 0x7a, 0x7b: // subject32_ex, process32_ex: 7 u32 IDs, u32 port, u32 address type, address
		return addr(36, 32)
	case 0x7c, 0x7d: // subject64_ex, process64_ex: 7 u32 IDs, u64 port, u32 address type, address
		return addr(40, 36)
	case 0x27: // return32
		return 5
	case 0x72: // return64
		return 9
	case 0x3e: // attr32
		return 28
	case 0x73: // attr64
		return 32
	case 0x2d: // arg32: number, value, text
		return plus(7, u16(5))
	case 0x71: // arg64
		return plus(11, u16(9))
	case 0x52: // exit
		return 8
	case 0x2f: // seq
		return 4
	case 0x2a: // in_addr
		return 4
	case 0x7e: // in_addr_ex
		return addr(4, 0)
	case 0x2b: // ip header
		return 20
	case 0x80: // socket_inet32: family, port, address
		return 8
	case 0x81: // socket_inet128
		return 20
	case 0x3c, 0x3d: // exec_args, exec_env: a count, then that many NUL-terminated strings
		count := u32(0)
		if count < 0 {
			return -1
		}
		off := 4
		for range count {
			// Skipped by length only: the text is never copied.
			j := slices.Index(b[min(off, len(b)):], 0)
			if j < 0 {
				return -1
			}
			off += j + 1
		}
		return off
	case 0x21: // arbitrary data: print format, unit size code, count, items
		if len(b) < 3 {
			return -1
		}
		size := map[byte]int{0: 1, 1: 2, 2: 4, 3: 8}[b[1]]
		if size == 0 {
			return -1
		}
		return 3 + size*int(b[2])
	}
	return -1
}

// bsmText is a NUL-terminated token string.
func bsmText(b []byte) string {
	if i := slices.Index(b, 0); i >= 0 {
		b = b[:i]
	}
	return string(b)
}

// bsmIsExec reports whether event is an exec system call.
func bsmIsExec(event uint16) bool {
	return event == aueExec || event == aueExecve || event == aueFexecve
}

// auditControl is what the checks need from audit_control.
type auditControl struct {
	dir   string
	flags []string // flags: and naflags: classes together
}

// readAuditControl reads the first dir: line and the flags: and naflags:
// classes. A missing dir: line means the default /var/audit.
func readAuditControl(p string) (auditControl, error) {
	ctl := auditControl{dir: bsmDefaultDir}
	f, err := os.Open(p)
	if err != nil {
		return ctl, err
	}
	defer func() { _ = f.Close() }()
	return parseAuditControl(f), nil
}

func parseAuditControl(r io.Reader) auditControl {
	ctl := auditControl{dir: bsmDefaultDir}
	dirSet := false
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		v = strings.TrimSpace(v)
		switch strings.TrimSpace(k) {
		case "dir":
			if !dirSet && path.IsAbs(v) {
				ctl.dir, dirSet = path.Clean(v), true
			}
		case "flags", "naflags":
			for _, c := range strings.Split(v, ",") {
				ctl.flags = append(ctl.flags, strings.TrimSpace(c))
			}
		}
	}
	return ctl
}

// has reports whether the flags or naflags record successful events of
// class c for some processes: "c", "+c" or "all", and not only failures
// ("-c") or an exclusion ("^c").
func (ctl auditControl) has(c string) bool {
	for _, f := range ctl.flags {
		f = strings.TrimPrefix(f, "+")
		if f == c || f == "all" {
			return true
		}
	}
	return false
}

// covers reports whether the flags record what check needs.
func (ctl auditControl) covers(check string) bool {
	if check == FileAccess {
		return ctl.has("fw") || ctl.has("fm")
	}
	return ctl.has("ex")
}

// readEventClasses maps the events in audit_event that belong to a file
// change class to their operation: OpAttr for the fm (attribute change)
// class, else OpWrite. nil (an unreadable file) counts every event as a
// write.
func readEventClasses(p string) map[uint16]string {
	f, err := os.Open(p)
	if err != nil {
		return nil
	}
	defer func() { _ = f.Close() }()
	return parseEventClasses(f)
}

// parseEventClasses reads audit_event lines: "number:name:description:classes".
func parseEventClasses(r io.Reader) map[uint16]string {
	out := map[uint16]string{}
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		f := strings.Split(sc.Text(), ":")
		if len(f) != 4 || strings.HasPrefix(strings.TrimSpace(f[0]), "#") {
			continue
		}
		n, err := strconv.ParseUint(strings.TrimSpace(f[0]), 10, 16)
		if err != nil {
			continue
		}
		var classes []string
		for _, c := range strings.Split(f[3], ",") {
			classes = append(classes, strings.TrimSpace(c))
		}
		if !slices.ContainsFunc(classes, func(c string) bool { return slices.Contains(bsmFileClasses, c) }) {
			continue
		}
		op := OpWrite
		if slices.Contains(classes, "fm") && !slices.Contains(classes, "fw") {
			op = OpAttr
		}
		out[uint16(n)] = op
	}
	return out
}

// bsmTally counts one read's worth of audit records.
type bsmTally struct {
	h        *procHost
	salt     []byte
	fileEvts map[uint16]string // event -> OpWrite or OpAttr; nil = all are writes
	// permTracked: the fm class is recorded, so perm_changes is a list
	// (maybe empty) rather than null.
	permTracked bool

	privesc  PrivescStats
	pidExe   map[uint32]string // exec path per process seen in this read
	files    []bsmFileHit
	perms    []bsmFileHit // fm changes by logged-in users under auditPermDirs
	tmpExecs []bsmTmpExec
	users    map[uint32]string // uid -> name
}

type bsmFileHit struct {
	path string
	op   string
	pid  uint32
	exe  string // from an earlier exec record in this read; "" = look up
	user string
}

type bsmTmpExec struct {
	path, user string
}

func newBSMTally(h *procHost, salt []byte, fileEvts map[uint16]string) *bsmTally {
	return &bsmTally{h: h, salt: salt, fileEvts: fileEvts, pidExe: map[uint32]string{}, users: map[uint32]string{}}
}

// record handles one trail record.
func (t *bsmTally) record(rec []byte) {
	r, ok := parseBSMRecord(rec)
	if !ok || !r.subject {
		return
	}
	if bsmIsExec(r.event) {
		if len(r.paths) == 0 || !r.returned || !r.success {
			return
		}
		prog := path.Clean(r.paths[0])
		if len(t.pidExe) < bsmMaxPIDs || t.pidExe[r.pid] != "" {
			t.pidExe[r.pid] = prog
		}
		if slices.Contains(bsmPrivesc, prog) {
			t.privesc.add(privescProgram(prog))
		}
		for _, p := range r.paths {
			if p = path.Clean(p); bsmInTmp(p) && len(t.tmpExecs) < bsmMaxRuns {
				t.tmpExecs = append(t.tmpExecs, bsmTmpExec{path: cleanString(p), user: t.userOf(r)})
				break
			}
		}
		return
	}
	op := OpWrite
	if t.fileEvts != nil {
		var ok bool
		if op, ok = t.fileEvts[r.event]; !ok {
			return
		}
	}
	for _, p := range r.paths {
		p = path.Clean(p)
		for _, w := range bsmWatched {
			if p == w || strings.HasPrefix(p, w+"/") {
				t.files = append(t.files, bsmFileHit{path: cleanString(p), op: op, pid: r.pid, exe: t.pidExe[r.pid], user: t.userOf(r)})
				return
			}
		}
	}
	// Like the Linux pm_perm rules: attribute changes by logged-in users
	// (audit user 1000 and up) under the system folders.
	if op != OpAttr || !r.returned || !r.success || r.auid < 1000 || r.auid == bsmUnsetAUID || len(t.perms) >= bsmMaxRuns {
		return
	}
	for _, p := range r.paths {
		p = path.Clean(p)
		for _, d := range auditPermDirs {
			if strings.HasPrefix(p, d+"/") {
				t.perms = append(t.perms, bsmFileHit{path: cleanString(p), op: op, pid: r.pid, exe: t.pidExe[r.pid], user: t.userOf(r)})
				return
			}
		}
	}
}

// userOf names who caused the record: the audit (login) user when set,
// else the real user.
func (t *bsmTally) userOf(r bsmRecord) string {
	id := r.auid
	if id == bsmUnsetAUID {
		id = r.ruid
	}
	n, ok := t.users[id]
	if !ok {
		n = uidName(id)
		t.users[id] = n
	}
	return n
}

// count is the number of records check found.
func (t *bsmTally) count(check string) int {
	switch check {
	case Privesc:
		return t.privesc.Count
	case FileAccess:
		return len(t.files)
	}
	return len(t.tmpExecs)
}

// hash is the pseudonym for a user name, or "" without a salt or a name.
func (t *bsmTally) hash(name string) string {
	if len(t.salt) == 0 || name == "" {
		return ""
	}
	return HashUser(t.salt, name)
}

// data is the payload for check.
func (t *bsmTally) data(check string) any {
	switch check {
	case Privesc:
		return t.privesc
	case FileAccess:
		st := FileAccessStats{Hits: t.fileHits(t.files)}
		if t.permTracked {
			perms := t.fileHits(t.perms)
			st.PermChanges = make([]PermChange, len(perms))
			for i, h := range perms {
				st.PermChanges[i] = PermChange{Path: h.Path, Exe: h.Exe, User: h.User, Op: h.Op, Count: h.Count}
			}
		}
		return st
	}
	return TmpExecStats{Execs: t.tmpExecHits()}
}

// fileHits groups file changes by path, operation, program and user.
func (t *bsmTally) fileHits(files []bsmFileHit) []FileHit {
	counts := map[FileHit]int{}
	live := map[uint32]string{}
	for _, f := range files {
		exe := f.exe
		if exe == "" {
			// No exec of this process in the read: ask the kernel, if it
			// still runs.
			e, ok := live[f.pid]
			if !ok {
				e = exePath(int32(f.pid))
				live[f.pid] = e
			}
			exe = e
		}
		if exe != "" {
			exe = cleanString(aliasHome(exe, t.salt))
		}
		counts[FileHit{Path: f.path, Exe: exe, User: t.hash(f.user), Op: f.op}]++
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
	if len(out) > bsmMaxHits {
		out = out[:bsmMaxHits]
	}
	return out
}

// Server limits for the file_access and tmp_exec lists.
const (
	bsmMaxHits  = 1000
	bsmMaxExecs = 500
	bsmMaxHash  = 256 << 20 // larger programs are sent without a sha256
	bsmMaxRuns  = 10000     // tmp_exec runs kept before deduplication
)

func (t *bsmTally) tmpExecHits() []TmpExecHit {
	seen := map[TmpExecHit]bool{}
	hashes := map[string]string{}
	out := []TmpExecHit{}
	for _, e := range t.tmpExecs {
		sum, ok := hashes[e.path]
		if !ok {
			sum = t.h.hashTmpProgram(e.path)
			hashes[e.path] = sum
		}
		x := TmpExecHit{Path: e.path, SHA256: sum, User: t.hash(e.user)}
		if !seen[x] && len(out) < bsmMaxExecs {
			seen[x] = true
			out = append(out, x)
		}
	}
	slices.SortFunc(out, func(a, b TmpExecHit) int {
		return cmp.Or(cmp.Compare(a.Path, b.Path), cmp.Compare(a.SHA256, b.SHA256), cmp.Compare(a.User, b.User))
	})
	return out
}

// bsmInTmp reports whether p, a clean absolute path, is inside a temporary
// directory.
func bsmInTmp(p string) bool {
	for _, d := range bsmTmpDirs {
		if strings.HasPrefix(p, d+"/") {
			return true
		}
	}
	return false
}

// hashTmpProgram is the sha256 of the regular file at p (a clean path in a
// temporary directory), or "" when it is gone, not a regular file or larger
// than bsmMaxHash. The path is walked one component at a time from the real
// temporary directory without following symlinks, so a link planted in
// /tmp cannot make the agent read a file elsewhere.
func (h *procHost) hashTmpProgram(p string) string {
	for _, d := range bsmTmpDirs {
		rel, ok := strings.CutPrefix(p, d+"/")
		if !ok {
			continue
		}
		dirPath, err := filepath.EvalSymlinks(h.path(d))
		if err != nil {
			return ""
		}
		fd, err := unix.Open(dirPath, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
		if err != nil {
			return ""
		}
		parts := strings.Split(rel, "/")
		for i, part := range parts {
			if part == "" || part == "." || part == ".." {
				_ = unix.Close(fd)
				return ""
			}
			flags := unix.O_RDONLY | unix.O_NOFOLLOW | unix.O_CLOEXEC
			if i < len(parts)-1 {
				flags |= unix.O_DIRECTORY
			} else {
				flags |= unix.O_NONBLOCK
			}
			next, err := unix.Openat(fd, part, flags, 0)
			_ = unix.Close(fd)
			if err != nil {
				return ""
			}
			fd = next
		}
		f := os.NewFile(uintptr(fd), p)
		defer func() { _ = f.Close() }()
		fi, err := f.Stat()
		if err != nil || !fi.Mode().IsRegular() || fi.Size() > bsmMaxHash {
			return ""
		}
		sum := sha256.New()
		if _, err := io.Copy(sum, io.LimitReader(f, bsmMaxHash+1)); err != nil {
			return ""
		}
		return hex.EncodeToString(sum.Sum(nil))
	}
	return ""
}

// macDenials: FreeBSD has no SELinux or AppArmor (unsupportedChecks stops
// the call before it gets here).
func (h *procHost) macDenials(context.Context, Env) Result {
	return unsupported(unsupportedChecks[MACDenials])
}

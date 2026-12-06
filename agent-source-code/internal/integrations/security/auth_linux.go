//go:build linux

package security

import (
	"bufio"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"time"

	"golang.org/x/sys/unix"
)

// The auth check counts SSH login failures and successes per source IP since
// the previous accepted report. Usernames are sent only as HashUser
// pseudonyms.
const (
	authStateFile = "security-auth.json"
	// authMaxBytes and authMaxEntries bound one report's read. The rest is
	// picked up by the next report.
	authMaxBytes   = 32 << 20
	authMaxEntries = 200000
	authMaxSources = 1000 // the server's limit
	authMaxUsers   = 20   // usernames listed per source
	// authStaleAfter: a read position older than this is not resumed, so a
	// host re-enabled after a long pause does not report old attempts as new.
	authStaleAfter = 2 * time.Hour
	// authFileFresh: a log file written within this window is preferred to
	// journald (rsyslog keeps both on many systems).
	authFileFresh = 7 * 24 * time.Hour
)

// authLogFiles are the syslog files sshd writes to: Debian/Ubuntu, then
// RHEL/Fedora/SUSE.
var authLogFiles = []string{"/var/log/auth.log", "/var/log/secure"}

// AuthStats is the auth check payload.
type AuthStats struct {
	Failures  int          `json:"failures"`
	Successes int          `json:"successes"`
	BySource  []AuthSource `json:"by_source"`
}

// AuthSource is the activity from one remote address.
type AuthSource struct {
	IP        string   `json:"ip"`
	Failures  int      `json:"failures"`
	Successes int      `json:"successes"`
	Users     []string `json:"users"`
}

// authPos is where the auth check resumes reading. It is saved under the
// agent's config directory only after the server accepts a report.
type authPos struct {
	Source string `json:"source"` // "file" or "journal"
	Path   string `json:"path,omitempty"`
	Inode  uint64 `json:"inode,omitempty"`
	// Born is the file's creation time in unix nanoseconds, or 0 when the
	// filesystem does not record it. With Head it tells a recreated file
	// that reuses the old inode apart from the original.
	Born   int64 `json:"born,omitempty"`
	Offset int64 `json:"offset,omitempty"`
	// Head is the sha256 of the file's first HeadLen bytes. A new file can
	// reuse a deleted file's inode; a different head shows it is not the
	// file the offset belongs to.
	HeadLen int64     `json:"head_len,omitempty"`
	Head    string    `json:"head,omitempty"`
	Cursor  string    `json:"cursor,omitempty"`
	Since   int64     `json:"since,omitempty"` // unix seconds; journal only, before the first cursor
	SavedAt time.Time `json:"saved_at"`
}

// journal reads sshd entries from the systemd journal.
type journal interface {
	Available() bool
	// Tail returns the cursor of the newest sshd entry, or "" when none.
	Tail(ctx context.Context) (string, error)
	// Read calls fn for up to limit sshd entries after cursor (or, with no
	// cursor, since the unix time since) and returns the last entry's cursor.
	Read(ctx context.Context, cursor string, since int64, limit int, fn func(ident, pid, msg string)) (string, error)
}

func (h *procHost) auth(ctx context.Context, env Env) Result {
	if len(env.Salt) == 0 {
		return Result{Status: StatusError, Reason: "the server sent no salt for hashing usernames"}
	}
	src, path := h.authSource()
	if src == "" {
		return Result{Status: StatusUnavailable, Reason: "no SSH log found (auth.log, secure or journald)"}
	}

	h.authMu.Lock()
	pos := h.loadAuthPos()
	h.authMu.Unlock()

	t := newAuthTally(env.Salt)
	var next authPos
	var err error
	switch {
	case pos.Source != src || pos.Path != path || h.now().Sub(pos.SavedAt) > authStaleAfter:
		// First run, a new log source, or a long pause: start from the end
		// so history is not reported as new activity.
		next, err = h.seekAuthEnd(ctx, src, path)
	case src == "file":
		next, err = h.readAuthFile(pos, t)
	default:
		next, err = h.readAuthJournal(ctx, pos, t)
	}
	if err != nil {
		return Result{Status: StatusError, Reason: err.Error()}
	}
	t.flush()
	return Result{Status: StatusOK, Data: t.stats(), Commit: func() error { return h.saveAuthPos(next) }}
}

// authSource picks the log to read: a recently written auth.log or secure,
// then journald, then a stale log file.
func (h *procHost) authSource() (string, string) {
	stale := ""
	for _, p := range authLogFiles {
		fi, err := os.Stat(h.path(p))
		if err != nil || !fi.Mode().IsRegular() {
			continue
		}
		if h.now().Sub(fi.ModTime()) < authFileFresh {
			return "file", p
		}
		if stale == "" {
			stale = p
		}
	}
	if h.journal != nil && h.journal.Available() {
		return "journal", ""
	}
	if stale != "" {
		return "file", stale
	}
	return "", ""
}

func (h *procHost) seekAuthEnd(ctx context.Context, src, path string) (authPos, error) {
	if src == "file" {
		id, err := statFile(h.path(path))
		if err != nil {
			return authPos{}, err
		}
		return h.filePos(path, id, id.size), nil
	}
	cursor, err := h.journal.Tail(ctx)
	if err != nil {
		return authPos{}, err
	}
	p := authPos{Source: "journal", Cursor: cursor}
	if cursor == "" {
		p.Since = h.now().Unix()
	}
	return p, nil
}

// readAuthFile reads from the saved offset. After a rotation it finishes the
// old file (now <path>.1) before starting the new one; after a truncation
// it starts again from the top.
func (h *procHost) readAuthFile(pos authPos, t *authTally) (authPos, error) {
	id, err := statFile(h.path(pos.Path))
	if err != nil {
		return authPos{}, err
	}
	budget := int64(authMaxBytes)
	start := pos.Offset
	if !id.same(pos) || !headMatches(h.path(pos.Path), pos) {
		start = 0
		rotated := h.path(pos.Path + ".1")
		if rid, err := statFile(rotated); err == nil && rid.same(pos) && headMatches(rotated, pos) {
			n, done, err := readLines(rotated, pos.Offset, &budget, true, t.syslogLine)
			if err != nil {
				return authPos{}, err
			}
			if !done {
				// Out of budget inside the old file: resume there next time.
				next := pos
				next.Offset += n
				return next, nil
			}
		}
	} else if id.size < start {
		start = 0
	}
	n, _, err := readLines(h.path(pos.Path), start, &budget, false, t.syslogLine)
	if err != nil {
		return authPos{}, err
	}
	return h.filePos(pos.Path, id, start+n), nil
}

// authHeadLen is how much of a log file's start identifies it.
const authHeadLen = 256

// filePos is a read position in path with the file's head fingerprint.
func (h *procHost) filePos(path string, id fileID, off int64) authPos {
	p := authPos{Source: "file", Path: path, Inode: id.ino, Born: id.born, Offset: off, HeadLen: min(off, authHeadLen)}
	p.Head = headSum(h.path(path), p.HeadLen)
	return p
}

// headMatches reports whether path still starts with the bytes pos saw.
func headMatches(path string, pos authPos) bool {
	return headSum(path, pos.HeadLen) == pos.Head
}

// headSum is the hex sha256 of path's first n bytes, or "" when the file is
// shorter or unreadable (and n > 0).
func headSum(path string, n int64) string {
	if n <= 0 {
		return ""
	}
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer func() { _ = f.Close() }()
	b := make([]byte, n)
	if _, err := io.ReadFull(f, b); err != nil {
		return ""
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// readLines calls fn for each complete line from off, spending budget bytes.
// A trailing line without a newline is read only when whole is set (the file
// is finished, as after a rotation). It returns the bytes consumed and
// whether the file was read to its end.
func readLines(path string, off int64, budget *int64, whole bool, fn func(string)) (int64, bool, error) {
	f, err := os.Open(path)
	if err != nil {
		return 0, false, err
	}
	defer func() { _ = f.Close() }()
	if _, err := f.Seek(off, io.SeekStart); err != nil {
		return 0, false, err
	}
	r := bufio.NewReaderSize(f, 64<<10)
	var n int64
	for *budget > 0 {
		line, err := r.ReadString('\n')
		if err != nil && !errors.Is(err, io.EOF) {
			return n, false, err
		}
		if errors.Is(err, io.EOF) {
			if whole && line != "" {
				fn(line)
				n += int64(len(line))
				*budget -= int64(len(line))
			}
			return n, true, nil
		}
		fn(line[:len(line)-1])
		n += int64(len(line))
		*budget -= int64(len(line))
	}
	return n, false, nil
}

func (h *procHost) readAuthJournal(ctx context.Context, pos authPos, t *authTally) (authPos, error) {
	cursor, err := h.journal.Read(ctx, pos.Cursor, pos.Since, authMaxEntries, t.line)
	if err != nil {
		return authPos{}, err
	}
	next := pos
	if cursor != "" {
		next.Cursor, next.Since = cursor, 0
	}
	return next, nil
}

func (h *procHost) loadAuthPos() authPos {
	if h.authPos != nil {
		return *h.authPos
	}
	var p authPos
	if h.stateDir != "" {
		if b, err := os.ReadFile(filepath.Join(h.stateDir, authStateFile)); err == nil {
			_ = json.Unmarshal(b, &p) // a corrupt file just restarts from the end
		}
	}
	h.authPos = &p
	return p
}

// saveAuthPos records the read position in memory and on disk. The memory
// copy is kept even when the write fails, so only a restart loses it.
func (h *procHost) saveAuthPos(p authPos) error {
	p.SavedAt = h.now().UTC()
	h.authMu.Lock()
	defer h.authMu.Unlock()
	h.authPos = &p
	if h.stateDir == "" {
		return nil
	}
	b, err := json.Marshal(p)
	if err != nil {
		return err
	}
	dst := filepath.Join(h.stateDir, authStateFile)
	tmp := dst + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return fmt.Errorf("save auth read position: %w", err)
	}
	if err := os.Rename(tmp, dst); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("save auth read position: %w", err)
	}
	return nil
}

// fileID identifies a file across reads.
type fileID struct {
	ino  uint64
	born int64 // creation time in unix nanoseconds; 0 when not recorded
	size int64
}

// same reports whether id is the file pos was saved from. A missing birth
// time on either side is not a mismatch.
func (id fileID) same(pos authPos) bool {
	return id.ino == pos.Inode && (id.born == 0 || pos.Born == 0 || id.born == pos.Born)
}

// statFile reads a regular file's inode, birth time and size with statx.
func statFile(path string) (fileID, error) {
	var st unix.Statx_t
	if err := unix.Statx(unix.AT_FDCWD, path, 0, unix.STATX_INO|unix.STATX_SIZE|unix.STATX_BTIME, &st); err != nil {
		return fileID{}, &os.PathError{Op: "statx", Path: path, Err: err}
	}
	id := fileID{ino: st.Ino, size: int64(st.Size)}
	if st.Mask&unix.STATX_BTIME != 0 {
		id.born = st.Btime.Sec*1e9 + int64(st.Btime.Nsec)
	}
	return id, nil
}

// sshd message patterns. OpenSSH 9.8+ logs per-connection lines as
// sshd-session.
var (
	syslogSSHDRe   = regexp.MustCompile(`(?:^|\s)(sshd(?:-session)?)\[(\d+)\]: (.*)$`)
	repeatedRe     = regexp.MustCompile(`^message repeated (\d+) times: \[ ?(.*?) ?\]$`)
	failedRe       = regexp.MustCompile(`^Failed \S+ for (?:invalid user )?(.*?) from (\S+) port \d+`)
	acceptedRe     = regexp.MustCompile(`^Accepted \S+ for (.*?) from (\S+) port \d+`)
	invalidUserRe  = regexp.MustCompile(`^Invalid user (.*?) from (\S+)(?: port \d+)?$`)
	preauthCloseRe = regexp.MustCompile(`^(?:Connection closed by|Disconnected from) authenticating user (.*?) (\S+) port \d+ \[preauth\]$`)
)

// authTally counts one read's worth of sshd lines.
type authTally struct {
	salt                []byte
	failures, successes int
	sources             map[string]*authSrc
	// conns tracks connections that were refused before a password was
	// tried (unknown user, or a key-only login that gave up). Each counts as
	// one failure unless a "Failed ..." line already counted it.
	conns map[string]*authConn
}

type authSrc struct {
	failures, successes int
	users               map[string]struct{}
}

type authConn struct {
	ip, user        string
	refused, failed bool
}

func newAuthTally(salt []byte) *authTally {
	return &authTally{salt: salt, sources: map[string]*authSrc{}, conns: map[string]*authConn{}}
}

// syslogLine handles one auth.log or secure line.
func (t *authTally) syslogLine(s string) {
	if m := syslogSSHDRe.FindStringSubmatch(s); m != nil {
		t.line(m[1], m[2], m[3])
	}
}

// line handles one sshd message.
func (t *authTally) line(ident, pid, msg string) {
	n := 1
	if m := repeatedRe.FindStringSubmatch(msg); m != nil {
		// rsyslog folds identical lines into "message repeated N times".
		n, _ = strconv.Atoi(m[1])
		msg = m[2]
	}
	key := ident + "[" + pid + "]"
	switch {
	case failedRe.MatchString(msg):
		m := failedRe.FindStringSubmatch(msg)
		t.conn(key).failed = true
		t.add(m[2], m[1], n, 0)
	case acceptedRe.MatchString(msg):
		m := acceptedRe.FindStringSubmatch(msg)
		t.add(m[2], m[1], 0, n)
	case invalidUserRe.MatchString(msg):
		m := invalidUserRe.FindStringSubmatch(msg)
		t.refuse(key, m[1], m[2])
	case preauthCloseRe.MatchString(msg):
		m := preauthCloseRe.FindStringSubmatch(msg)
		t.refuse(key, m[1], m[2])
	}
}

func (t *authTally) conn(key string) *authConn {
	c := t.conns[key]
	if c == nil {
		c = &authConn{}
		t.conns[key] = c
	}
	return c
}

func (t *authTally) refuse(key, user, ip string) {
	c := t.conn(key)
	c.refused = true
	if c.ip == "" {
		c.ip, c.user = ip, user
	}
}

// flush counts refused connections that logged no "Failed ..." line.
func (t *authTally) flush() {
	for k, c := range t.conns {
		if c.refused && !c.failed {
			t.add(c.ip, c.user, 1, 0)
		}
		delete(t.conns, k)
	}
}

func (t *authTally) add(ip, user string, failures, successes int) {
	t.failures += failures
	t.successes += successes
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return // a hostname (UseDNS yes) counts in the totals only
	}
	key := a.Unmap().String()
	s := t.sources[key]
	if s == nil {
		s = &authSrc{users: map[string]struct{}{}}
		t.sources[key] = s
	}
	s.failures += failures
	s.successes += successes
	if user != "" && len(s.users) < authMaxUsers {
		s.users[HashUser(t.salt, user)] = struct{}{}
	}
}

func (t *authTally) stats() AuthStats {
	out := AuthStats{Failures: t.failures, Successes: t.successes, BySource: make([]AuthSource, 0, len(t.sources))}
	for ip, s := range t.sources {
		users := make([]string, 0, len(s.users))
		for u := range s.users {
			users = append(users, u)
		}
		slices.Sort(users)
		out.BySource = append(out.BySource, AuthSource{IP: ip, Failures: s.failures, Successes: s.successes, Users: users})
	}
	slices.SortFunc(out.BySource, func(a, b AuthSource) int {
		return cmp.Or(cmp.Compare(b.Failures+b.Successes, a.Failures+a.Successes), cmp.Compare(a.IP, b.IP))
	})
	if len(out.BySource) > authMaxSources {
		out.BySource = out.BySource[:authMaxSources]
	}
	return out
}

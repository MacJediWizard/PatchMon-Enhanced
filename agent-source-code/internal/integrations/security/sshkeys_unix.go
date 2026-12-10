//go:build linux || freebsd

package security

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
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
	"syscall"

	"golang.org/x/crypto/ssh"
)

// hostUser is one account that may have a home folder.
type hostUser struct {
	name string
	uid  string
	home string // as seen on the host
}

// readUsers lists accounts from /etc/passwd plus every folder directly
// under the usual home roots, so directory users (SSSD, LDAP) missing from
// passwd are covered too. passwd accounts are unique by name, so two
// accounts sharing a home are both listed (each may have its own
// /etc/ssh/authorized_keys/%u); a home folder is added only when neither
// its name nor the folder is taken. truncated is true when the bound was
// hit.
func (h *procHost) readUsers() (users []hostUser, truncated bool) {
	names, homes := map[string]bool{}, map[string]bool{}
	add := func(u hostUser, fromPasswd bool) bool {
		if len(users) >= maxPasswdEntries {
			truncated = true
			return false
		}
		u.home = path.Clean(u.home)
		if u.name == "" || !path.IsAbs(u.home) || names[u.name] || (!fromPasswd && homes[u.home]) {
			return true
		}
		names[u.name], homes[u.home] = true, true
		users = append(users, u)
		return true
	}
	if b, err := readNoFollow(h.path("/etc/passwd"), maxPasswdLen); err == nil {
		for line := range strings.SplitSeq(string(b), "\n") {
			f := strings.Split(line, ":")
			if len(f) < 7 || strings.HasPrefix(f[0], "#") {
				continue
			}
			if !add(hostUser{name: f[0], uid: f[2], home: f[5]}, true) {
				return users, truncated
			}
		}
	}
	for _, root := range homeRoots {
		entries, err := os.ReadDir(h.path(root))
		if err != nil {
			continue
		}
		for _, e := range entries {
			if !e.IsDir() { // DirEntry type comes from lstat: a symlink is not a dir
				continue
			}
			if !add(hostUser{name: e.Name(), home: root + e.Name()}, false) {
				return users, truncated
			}
		}
	}
	return users, truncated
}

// sshdConfig is what the ssh_keys check needs from sshd_config.
type sshdConfig struct {
	keysFiles       []string // AuthorizedKeysFile patterns
	principalsFiles []string // AuthorizedPrincipalsFile patterns
	caFiles         []string // TrustedUserCAKeys paths
	keysCommand     bool     // AuthorizedKeysCommand is set
}

// parseSSHDConfig reads sshd_config and its Include files. Values from the
// top level and every Match block are merged, because any of them can apply
// to some login. A symlinked config (NixOS, config management) is followed
// inside the host root. A main config that exists but cannot be read is an
// error: the defaults could miss every key file it names.
func (h *procHost) parseSSHDConfig() (sshdConfig, error) {
	var c sshdConfig
	topKeysFile := false
	files := 0
	var mainErr error
	var read func(p string, depth int)
	read = func(p string, depth int) {
		if depth > 16 || files >= maxSSHDConfigFiles {
			return
		}
		files++
		resolved, err := resolveIn(h.root, p)
		var b []byte
		if err == nil {
			b, err = readNoFollow(h.path(resolved), maxSSHDConfigLen)
		}
		if err != nil {
			if depth == 0 && !errors.Is(err, fs.ErrNotExist) {
				mainErr = fmt.Errorf("cannot read %s: %w", p, err)
			}
			return
		}
		inMatch := false
		for line := range strings.SplitSeq(string(b), "\n") {
			key, vals := sshdLine(line)
			switch key {
			case "match":
				inMatch = true
			case "include":
				for _, v := range vals {
					if !path.IsAbs(v) {
						v = path.Join("/etc/ssh", v)
					}
					matches, _ := filepath.Glob(h.path(v))
					slices.Sort(matches)
					for _, m := range matches {
						if rel, err := filepath.Rel(h.root, m); err == nil {
							read("/"+filepath.ToSlash(rel), depth+1)
						}
					}
				}
			case "authorizedkeysfile":
				if !inMatch {
					topKeysFile = true
				}
				c.keysFiles = append(c.keysFiles, vals...)
			case "authorizedprincipalsfile":
				c.principalsFiles = append(c.principalsFiles, vals...)
			case "trustedusercakeys":
				c.caFiles = append(c.caFiles, vals...)
			case "authorizedkeyscommand":
				if len(vals) > 0 && !strings.EqualFold(vals[0], "none") {
					c.keysCommand = true
				}
			}
		}
	}
	read("/etc/ssh/sshd_config", 0)
	if mainErr != nil {
		return c, mainErr
	}
	if !topKeysFile {
		c.keysFiles = append(c.keysFiles, ".ssh/authorized_keys", ".ssh/authorized_keys2")
	}
	clean := func(v []string) []string {
		v = slices.DeleteFunc(v, func(s string) bool { return s == "" || strings.EqualFold(s, "none") })
		slices.Sort(v)
		return slices.Compact(v)
	}
	c.keysFiles, c.principalsFiles, c.caFiles = clean(c.keysFiles), clean(c.principalsFiles), clean(c.caFiles)
	return c, nil
}

// sshdLine splits one sshd_config line into its lowercased keyword and
// values. Double quotes group a value with spaces.
func sshdLine(line string) (string, []string) {
	line = strings.TrimSpace(line)
	if line == "" || line[0] == '#' {
		return "", nil
	}
	end := strings.IndexAny(line, " \t=")
	if end < 0 {
		return strings.ToLower(line), nil
	}
	key := strings.ToLower(line[:end])
	rest := strings.TrimLeft(line[end:], " \t")
	rest = strings.TrimPrefix(rest, "=")
	var vals []string
	var cur strings.Builder
	quoted, have := false, false
	for _, c := range rest {
		switch {
		case c == '"':
			quoted, have = !quoted, true
		case (c == ' ' || c == '\t') && !quoted:
			if have {
				vals = append(vals, cur.String())
				cur.Reset()
				have = false
			}
		default:
			cur.WriteRune(c)
			have = true
		}
	}
	if have {
		vals = append(vals, cur.String())
	}
	return key, vals
}

// expandSSHDTokens fills %%, %u, %U and %h in an sshd path pattern. ok is
// false for any other token, which this check cannot know.
func expandSSHDTokens(pattern, name, uid, home string) (string, bool) {
	var b strings.Builder
	for i := 0; i < len(pattern); i++ {
		if pattern[i] != '%' {
			b.WriteByte(pattern[i])
			continue
		}
		if i+1 >= len(pattern) {
			return "", false
		}
		i++
		switch pattern[i] {
		case '%':
			b.WriteByte('%')
		case 'u':
			b.WriteString(name)
		case 'U':
			b.WriteString(uid)
		case 'h':
			b.WriteString(home)
		default:
			return "", false
		}
	}
	return b.String(), true
}

// sshKeyScan collects one ssh_keys report.
type sshKeyScan struct {
	h     *procHost
	salt  []byte
	files map[string]SSHKeyFile // by reported path
	seen  map[string]bool       // host paths already read
	homes homeAliases
	total int
	data  SSHKeysData
}

func (h *procHost) sshKeys(ctx context.Context, env Env) Result {
	if len(env.Salt) == 0 {
		return Result{Status: StatusError, Reason: "the server sent no salt for hashing usernames"}
	}
	conf, err := h.parseSSHDConfig()
	if err != nil {
		return Result{Status: StatusError, Reason: err.Error()}
	}
	users, trunc := h.readUsers()
	s := &sshKeyScan{h: h, salt: env.Salt, files: map[string]SSHKeyFile{}, seen: map[string]bool{}, homes: homeAliasesOf(users, env.Salt)}
	s.data.KeysCommand = conf.keysCommand
	s.data.Truncated = trunc

	for _, ca := range conf.caFiles {
		if p, ok := expandSSHDTokens(ca, "", "", ""); ok && path.IsAbs(p) {
			s.systemFile(path.Clean(p), path.Clean(p), "", "ca")
		}
	}
	for i, u := range users {
		if i%256 == 255 && ctx.Err() != nil {
			return Result{Status: StatusError, Reason: ctx.Err().Error()}
		}
		for _, scope := range []string{"", "principals"} {
			patterns := conf.keysFiles
			if scope == "principals" {
				patterns = conf.principalsFiles
			}
			for _, pat := range patterns {
				if s.full() {
					break
				}
				s.userPattern(u, pat, scope)
			}
		}
	}
	s.data.Files = make([]SSHKeyFile, 0, len(s.files))
	for _, f := range s.files {
		s.data.Files = append(s.data.Files, f)
	}
	slices.SortFunc(s.data.Files, func(a, b SSHKeyFile) int { return cmp.Compare(a.Path, b.Path) })
	return Result{Status: StatusOK, Data: s.data, Hashed: true}
}

func (s *sshKeyScan) full() bool {
	if len(s.files) >= maxSSHKeyFiles || s.total >= maxSSHKeysTotal {
		s.data.Truncated = true
		return true
	}
	return false
}

// userPattern scans one AuthorizedKeysFile or AuthorizedPrincipalsFile
// pattern for one user.
func (s *sshKeyScan) userPattern(u hostUser, pat, scope string) {
	p, ok := expandSSHDTokens(pat, u.name, u.uid, u.home)
	if !ok {
		return // a token this check cannot fill
	}
	alias := aliasAnyHome(u.home, u.name, s.salt)
	user := HashUser(s.salt, u.name)
	if !path.IsAbs(p) {
		s.homeFile(u, path.Clean(p), alias, user, scope)
		return
	}
	p = path.Clean(p)
	if rel, ok := strings.CutPrefix(p, strings.TrimSuffix(u.home, "/")+"/"); ok && u.home != "/" {
		s.homeFile(u, rel, alias, user, scope)
		return
	}
	shown, _ := expandSSHDTokens(pat, user, "", alias)
	s.systemFile(p, path.Clean(shown), user, scope)
}

// systemFile reads a file in a root-owned folder (TrustedUserCAKeys, or an
// AuthorizedKeysFile outside the home such as /etc/ssh/authorized_keys/%u).
// A symlinked file is reported by target and never opened.
func (s *sshKeyScan) systemFile(hostPath, shown, user, scope string) {
	if s.seen[hostPath] || s.full() {
		return
	}
	s.seen[hostPath] = true
	full := s.h.path(hostPath)
	entry := SSHKeyFile{Path: cleanString(shown), User: user, Scope: scope}
	fi, err := os.Lstat(full)
	if err != nil {
		s.failed(entry, err)
		return
	}
	switch {
	case fi.Mode()&os.ModeSymlink != 0:
		t, err := os.Readlink(full)
		if err != nil {
			s.failed(entry, err)
			return
		}
		if !path.IsAbs(t) {
			t = path.Join(path.Dir(hostPath), t)
		}
		s.linkEntry(&entry, path.Clean(t), "")
	case !fi.Mode().IsRegular():
		return
	case fi.Size() > maxSSHKeyFileLen:
		entry.Big = true
	default:
		f, err := openNoFollow(full, fi)
		if err != nil {
			s.failed(entry, err)
			return
		}
		s.parse(&entry, f)
		_ = f.Close()
	}
	s.add(entry)
}

// failed records a key file that exists but could not be read, so the
// server keeps its last keys instead of treating them as removed. A file
// that is simply not there is not recorded.
func (s *sshKeyScan) failed(e SSHKeyFile, err error) {
	if fileGone(err) {
		return
	}
	e.Unreadable = true
	s.add(e)
}

// fileGone says whether err means the file (or a folder above it) is not
// there, as opposed to being there but unreadable.
func fileGone(err error) bool {
	return errors.Is(err, fs.ErrNotExist) || errors.Is(err, syscall.ENOTDIR)
}

// homeFile reads a file under a user's home through os.Root, so a symlink
// or swapped folder can never redirect the read outside the home. A link
// that leaves the home is reported by target and never opened. Only a
// regular file is opened, without blocking, so a FIFO or device planted as
// authorized_keys cannot hang the check.
func (s *sshKeyScan) homeFile(u hostUser, rel, alias, user, scope string) {
	if rel == "." || strings.HasPrefix(rel, "../") || rel == ".." {
		return
	}
	hostPath := path.Join(u.home, rel)
	if s.seen[hostPath] || s.full() {
		return
	}
	s.seen[hostPath] = true
	entry := SSHKeyFile{Path: cleanString(alias + "/" + rel), User: user, Scope: scope}
	r, err := os.OpenRoot(s.h.path(u.home))
	if err != nil {
		s.failed(entry, err)
		return
	}
	defer func() { _ = r.Close() }()

	parts := strings.Split(rel, "/")
	var want os.FileInfo // the file os.Root will open
	for i := range parts {
		prefix := strings.Join(parts[:i+1], "/")
		lfi, err := r.Lstat(prefix)
		if err != nil {
			s.failed(entry, err) // missing, or unreadable
			return
		}
		want = lfi
		if lfi.Mode()&os.ModeSymlink == 0 {
			continue
		}
		st, err := r.Stat(prefix)
		if err == nil || errors.Is(err, fs.ErrNotExist) {
			want = st
			continue // stays inside the home (or dangles): os.Root follows it
		}
		t, err := r.Readlink(prefix)
		if err != nil {
			s.failed(entry, err)
			return
		}
		if !path.IsAbs(t) {
			t = path.Join(u.home, path.Dir(prefix), t)
		}
		s.linkEntry(&entry, path.Clean(t), strings.Join(parts[i+1:], "/"))
		s.add(entry)
		return
	}
	if want == nil || !want.Mode().IsRegular() {
		return // dangling link, folder, FIFO, device or socket
	}
	f, err := r.OpenFile(rel, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		s.failed(entry, err)
		return
	}
	defer func() { _ = f.Close() }()
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() || !os.SameFile(fi, want) {
		return // swapped since lstat: seen again next report
	}
	if fi.Size() > maxSSHKeyFileLen {
		entry.Big = true
	} else {
		s.parse(&entry, f)
	}
	s.add(entry)
}

// linkEntry fills a symlink entry. The target is never opened; LinkID is a
// salted hash of the path and of the file the link finally leads to (after
// any further links, plus rest, the path below a linked folder), so an
// edit to that file changes it.
func (s *sshKeyScan) linkEntry(e *SSHKeyFile, target, rest string) {
	e.LinkTarget = cleanString(s.homes.alias(target, s.salt))
	id := target + "|" + rest
	if final, err := resolveIn(s.h.root, path.Join(target, rest)); err == nil {
		if fi, err := os.Lstat(s.h.path(final)); err == nil {
			dev, ino := statIDs(fi)
			ctime, _ := fileCtimeIno(fi)
			id += "|" + final + "|" + strconv.FormatUint(dev, 10) + "|" + strconv.FormatUint(ino, 10) +
				"|" + strconv.FormatInt(fi.Size(), 10) + "|" + strconv.FormatInt(fi.ModTime().UnixNano(), 10) +
				"|" + strconv.FormatInt(ctime, 10)
		}
	}
	e.LinkID = hmac16(s.salt, id)
}

func (s *sshKeyScan) parse(e *SSHKeyFile, r io.Reader) {
	budget := min(maxSSHKeysPerFile, maxSSHKeysTotal-s.total)
	if e.Scope == "principals" {
		e.Principals, e.Truncated = parsePrincipals(r, s.salt, budget)
	} else {
		e.Keys, e.Bad, e.Truncated = parseAuthorizedKeys(r, s.salt, budget)
	}
	if e.Truncated {
		s.data.Truncated = true
	}
}

func (s *sshKeyScan) add(e SSHKeyFile) {
	s.total += len(e.Keys) + len(e.Bad) + len(e.Principals)
	s.files[e.Path] = e
}

// scanKeyLines calls fn with every line of r. A line longer than maxSSHKeyLine
// is passed as its first maxSSHKeyLine bytes with long set. fn returns false
// to stop.
func scanKeyLines(r io.Reader, fn func(line []byte, long bool) bool) {
	br := bufio.NewReaderSize(r, maxSSHKeyLine)
	for {
		line, more, err := br.ReadLine()
		if len(line) > 0 || err == nil {
			l := bytes.Clone(line)
			for skip := more; skip && err == nil; {
				_, skip, err = br.ReadLine()
			}
			if !fn(l, more) {
				return
			}
		}
		if err != nil {
			return
		}
	}
}

// parseAuthorizedKeys reads authorized_keys lines into fingerprints. Each
// line is parsed on its own, so one bad line cannot hide the next; a line
// that does not parse is sent as a salted hash in bad, never as text. At
// most limit entries are kept.
func parseAuthorizedKeys(r io.Reader, salt []byte, limit int) (keys []SSHKey, bad []string, truncated bool) {
	seenKey := map[SSHKey]bool{}
	seenBad := map[string]bool{}
	scanKeyLines(r, func(line []byte, long bool) bool {
		t := bytes.TrimSpace(line)
		if len(t) == 0 || t[0] == '#' {
			return true
		}
		if len(seenKey)+len(seenBad) >= limit {
			truncated = true
			return false
		}
		if long {
			t = append(t, "\x00long"...)
		} else if pk, _, opts, _, err := ssh.ParseAuthorizedKey(t); err == nil {
			k := SSHKey{FP: ssh.FingerprintSHA256(pk), Type: pk.Type()}
			if len(opts) > 0 {
				k.Opts = hmac16(salt, strings.Join(opts, ","))
			}
			seenKey[k] = true
			return true
		}
		seenBad[hmac16(salt, string(t))] = true
		return true
	})
	for k := range seenKey {
		keys = append(keys, k)
	}
	slices.SortFunc(keys, func(a, b SSHKey) int {
		return cmp.Or(cmp.Compare(a.FP, b.FP), cmp.Compare(a.Opts, b.Opts), cmp.Compare(a.Type, b.Type))
	})
	for b := range seenBad {
		bad = append(bad, b)
	}
	slices.Sort(bad)
	return keys, bad, truncated
}

// parsePrincipals hashes each principal line of an AuthorizedPrincipalsFile.
func parsePrincipals(r io.Reader, salt []byte, limit int) (out []string, truncated bool) {
	seen := map[string]bool{}
	scanKeyLines(r, func(line []byte, long bool) bool {
		t := bytes.TrimSpace(line)
		if len(t) == 0 || t[0] == '#' {
			return true
		}
		if long {
			t = append(t, "\x00long"...)
		}
		if len(seen) >= limit {
			truncated = true
			return false
		}
		seen[hmac16(salt, string(t))] = true
		return true
	})
	for p := range seen {
		out = append(out, p)
	}
	slices.Sort(out)
	return out, truncated
}

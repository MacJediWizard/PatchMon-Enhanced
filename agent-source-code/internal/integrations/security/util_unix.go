//go:build linux || freebsd

package security

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// Limits of the Unix-only persistence checks.
const (
	// ssh_keys bounds: files reported, entries (keys, bad lines and
	// principals) per file and in all, the largest file read, the longest
	// line parsed, and the passwd and sshd_config reads.
	maxSSHKeyFiles     = 2000
	maxSSHKeysPerFile  = 200
	maxSSHKeysTotal    = 5000
	maxSSHKeyFileLen   = 16 << 20
	maxSSHKeyLine      = 64 << 10
	maxPasswdLen       = 1 << 20
	maxPasswdEntries   = 4096
	maxSSHDConfigFiles = 64
	maxSSHDConfigLen   = 1 << 20

	// systemd_units bounds: entries visited, units reported, the largest
	// unit file hashed, and the per-scan package lookup budget.
	maxUnitWalk   = 6000
	maxUnits      = 3000
	maxUnitLen    = 1 << 20
	ownerDeadline = 60 * time.Second
	ownerBatch    = 200

	// kernel_modules: the most bytes read from /proc/modules or kldstat.
	maxModulesLen = 1 << 20

	// setuid: entries visited per fixed root, entries the background mount
	// sweep visits per report, and files reported.
	maxSetuidWalkPerRoot = 20000
	maxSweepPerReport    = 20000
	maxSetuid            = 1000
)

// aliasAnyHome returns the path reported in place of a user's home folder:
// the aliasHome form under the usual home roots, /root for root, and
// otherwise "/~" plus the hashed user, so the result always starts with "/"
// and never names the person.
func aliasAnyHome(home, name string, salt []byte) string {
	home = strings.TrimSuffix(home, "/")
	if name == "root" && home == "/root" {
		return "/root"
	}
	if a := aliasHome(home, salt); a != home {
		return a
	}
	return "/~" + HashUser(salt, name)
}

// homeAliases maps people's home folders anywhere on disk (from passwd,
// uid 1000 and up) to their aliases, longest first, so a path in a home
// outside the usual roots (/srv/alice, /data/home/bob) never names the
// person either.
type homeAliases []homeAlias

type homeAlias struct{ home, alias string }

func homeAliasesOf(users []hostUser, salt []byte) homeAliases {
	var out homeAliases
	for _, u := range users {
		if uid, err := strconv.Atoi(u.uid); err != nil || uid < 1000 || u.home == "/" {
			continue
		}
		out = append(out, homeAlias{home: strings.TrimSuffix(u.home, "/"), alias: aliasAnyHome(u.home, u.name, salt)})
	}
	slices.SortFunc(out, func(a, b homeAlias) int { return len(b.home) - len(a.home) })
	return out
}

// alias replaces a person's home folder at the start of p with its alias.
func (a homeAliases) alias(p string, salt []byte) string {
	for _, h := range a {
		if p == h.home || strings.HasPrefix(p, h.home+"/") {
			return h.alias + p[len(h.home):]
		}
	}
	return aliasHome(p, salt)
}

// hmac16 is the first 16 hex characters of HMAC-SHA256(salt, s).
func hmac16(salt []byte, s string) string {
	m := hmac.New(sha256.New, salt)
	m.Write([]byte(s))
	return hex.EncodeToString(m.Sum(nil))[:16]
}

var (
	errNotSameFile  = errors.New("file changed between lstat and open")
	errTooManyLinks = errors.New("too many symlinks")
	errEscapesRoot  = errors.New("path escapes the root")
	errWalkBudget   = errors.New("walk budget used up")
)

// openNoFollow opens p read-only without following a final symlink and
// checks it is still the regular file lstat saw (same device and inode).
// It is meant for root-owned system folders, where only the last path part
// can be swapped; user-owned trees go through os.Root instead.
func openNoFollow(p string, want os.FileInfo) (*os.File, error) {
	fd, err := unix.Open(p, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), p)
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() || (want != nil && !os.SameFile(fi, want)) {
		_ = f.Close()
		return nil, errNotSameFile
	}
	return f, nil
}

// hashNoFollow is the sha256 of the regular file at p, opened with
// openNoFollow. Files larger than limit are an error.
func hashNoFollow(p string, want os.FileInfo, limit int64) (string, error) {
	f, err := openNoFollow(p, want)
	if err != nil {
		return "", err
	}
	defer func() { _ = f.Close() }()
	return hashOpen(f, limit)
}

// hashOpen hashes an open regular file of at most limit bytes.
func hashOpen(f *os.File, limit int64) (string, error) {
	fi, err := f.Stat()
	if err != nil {
		return "", err
	}
	if fi.Size() > limit {
		return "", fmt.Errorf("%s is larger than %d bytes", f.Name(), limit)
	}
	h := sha256.New()
	if _, err := io.Copy(h, io.LimitReader(f, limit)); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// sha256Hex is the hex sha256 of b.
func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// readNoFollow reads the regular file at p (opened with openNoFollow) up to
// limit bytes.
func readNoFollow(p string, limit int64) ([]byte, error) {
	fi, err := os.Lstat(p)
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", p)
	}
	f, err := openNoFollow(p, fi)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	return io.ReadAll(io.LimitReader(f, limit))
}

// resolveIn resolves p (absolute, as seen on the host) inside root: each
// component is lstat'd, absolute link targets are re-based on root, and
// more than 40 hops or a result outside root is an error. The result is the
// host path, so it can be joined to root again. Unlike filepath.EvalSymlinks
// it never looks at the real "/" when root is a test fixture.
func resolveIn(root, p string) (string, error) {
	parts := splitPath(p)
	cur := "/"
	hops := 0
	for len(parts) > 0 {
		c := parts[0]
		parts = parts[1:]
		switch c {
		case "", ".":
			continue
		case "..":
			if cur == "/" {
				return "", errEscapesRoot
			}
			cur = path.Dir(cur)
			continue
		}
		next := path.Join(cur, c)
		full := filepath.Join(root, next)
		fi, err := os.Lstat(full)
		if err != nil {
			return "", err
		}
		if fi.Mode()&os.ModeSymlink == 0 {
			cur = next
			continue
		}
		if hops++; hops > 40 {
			return "", errTooManyLinks
		}
		t, err := os.Readlink(full)
		if err != nil {
			return "", err
		}
		if path.IsAbs(t) {
			cur = "/"
		}
		parts = append(splitPath(t), parts...)
	}
	return cur, nil
}

func splitPath(p string) []string {
	p = strings.Trim(p, "/")
	if p == "" {
		return nil
	}
	return strings.Split(p, "/")
}

// walkBounded walks dir without following symlinks, calling fn for every
// entry with its lstat info. Entries directly in dir are depth 1; real
// directories are descended while their depth is below maxDepth, unless fn
// returns filepath.SkipDir. Each entry costs one unit of budget; when it
// runs out the walk stops with errWalkBudget. Folders are read in chunks, so
// a folder with millions of entries costs no more memory than the budget
// allows. ctx is checked every 256 entries.
func walkBounded(ctx context.Context, dir string, maxDepth int, budget *int, fn func(p string, fi os.FileInfo) error) error {
	var walk func(d string, depth int) error
	walk = func(d string, depth int) error {
		f, err := openDir(d)
		if err != nil {
			return nil // unreadable folders are skipped
		}
		defer func() { _ = f.Close() }()
		for {
			if err := ctx.Err(); err != nil {
				return err
			}
			entries, err := f.ReadDir(dirChunk)
			for _, e := range entries {
				if *budget <= 0 {
					return errWalkBudget
				}
				*budget--
				fi, err := e.Info()
				if err != nil {
					continue
				}
				p := filepath.Join(d, e.Name())
				err = fn(p, fi)
				if errors.Is(err, filepath.SkipDir) {
					continue
				}
				if err != nil {
					return err
				}
				if fi.IsDir() && depth < maxDepth {
					if err := walk(p, depth+1); err != nil {
						return err
					}
				}
			}
			if err != nil || len(entries) == 0 {
				return nil // io.EOF, or an unreadable rest of the folder
			}
		}
	}
	return walk(dir, 1)
}

// dirChunk is how many entries one folder read returns.
const dirChunk = 256

// openDir opens a real folder for reading entries. It never follows a final
// symlink and never blocks on a FIFO swapped in after lstat.
func openDir(p string) (*os.File, error) {
	fd, err := unix.Open(p, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(fd), p), nil
}

// bigFileMarker identifies a file too large to hash by its size, times and
// inode, so it still shows up and still changes when rewritten.
func bigFileMarker(fi os.FileInfo) string {
	ctime, ino := fileCtimeIno(fi)
	return sha256Hex([]byte("big:" + strconv.FormatInt(fi.Size(), 10) + ":" +
		strconv.FormatInt(fi.ModTime().UnixNano(), 10) + ":" + strconv.FormatInt(ctime, 10) + ":" +
		strconv.FormatUint(ino, 10)))
}

// statIDs returns a file's device and inode numbers, or zeros.
func statIDs(fi os.FileInfo) (dev, ino uint64) {
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		return uint64(st.Dev), uint64(st.Ino)
	}
	return 0, 0
}

// statUIDGID returns a file's owner and group IDs; ok is false when the
// platform gives none.
func statUIDGID(fi os.FileInfo) (uid, gid uint32, ok bool) {
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		return st.Uid, st.Gid, true
	}
	return 0, 0, false
}

// systemOwner reports a file's owner the persistence checks way: account
// names for system accounts (uid below 1000), a HashUser pseudonym for
// people, and "" for people when there is no salt.
func systemOwner(fi os.FileInfo, salt []byte) string {
	uid, gid, ok := statUIDGID(fi)
	if !ok {
		return ""
	}
	u := uidName(uid)
	if uid >= 1000 {
		if len(salt) == 0 {
			return ""
		}
		u = HashUser(salt, u)
	}
	g := groupName(gid)
	if gid >= 1000 {
		if len(salt) == 0 {
			return u
		}
		g = HashUser(salt, g)
	}
	return u + ":" + g
}

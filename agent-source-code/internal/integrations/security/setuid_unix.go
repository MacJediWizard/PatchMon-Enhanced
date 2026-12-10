//go:build linux || freebsd

package security

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"maps"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

// setuidRoot is a folder checked every report, walked to depth.
type setuidRoot struct {
	path  string
	depth int
}

// mountEntry is one mounted filesystem.
type mountEntry struct {
	point  string
	fstype string
	nosuid bool
}

// setuidEntry is the last result for one file, reused while the file's
// size, mtime, ctime, inode, mode and caps are unchanged.
type setuidEntry struct {
	size, mtimeNs, ctimeNs int64
	ino                    uint64
	mode                   os.FileMode
	caps                   string
	file                   SetuidFile
}

// sweepState is the background walk over every local mount that allows
// setuid, which finds setuid files outside the fixed roots (/opt, /srv,
// homes, deep paths). It moves at most maxSweepPerReport entries per report.
type sweepState struct {
	queue     []sweepDir
	found     map[string]bool // host paths of candidates found by any cycle
	frontier  map[string]bool // fixed-root folders at the walk's depth limit; swept below
	cycleDone bool            // a full cycle finished since the agent started
}

type sweepDir struct {
	path  string // host path
	mount string // mount point it belongs to
	dev   uint64
	f     *os.File // open while the folder is read across reports
}

// sweepSkipDirs hold container images and snap packages: thousands of
// setuid copies that are not programs on this host.
var sweepSkipDirs = []string{"/var/lib/docker", "/var/lib/containerd", "/var/lib/containers", "/var/lib/snapd", "/var/snap", "/snap"}

func sweepSkipped(p string) bool {
	return slices.ContainsFunc(sweepSkipDirs, func(d string) bool { return hasPathPrefix(p, d) })
}

var errSetuidFull = errors.New("setuid report is full")

// sweepSkipTypes are filesystems the sweep never walks: remote, overlay
// (container layers) and pseudo filesystems.
var sweepSkipTypes = map[string]bool{
	"nfs": true, "nfs4": true, "cifs": true, "smb3": true, "smbfs": true, "9p": true,
	"ceph": true, "glusterfs": true, "fuse": true, "fusefs": true, "overlay": true, "unionfs": true, "nullfs": true,
	"squashfs": true,
	"proc":     true, "procfs": true, "linprocfs": true, "sysfs": true, "linsysfs": true, "cgroup": true, "cgroup2": true,
	"devtmpfs": true, "devfs": true, "devpts": true, "fdescfs": true, "debugfs": true, "tracefs": true,
	"securityfs": true, "bpf": true, "mqueue": true, "hugetlbfs": true, "pstore": true, "configfs": true,
	"fusectl": true, "binfmt_misc": true, "autofs": true, "efivarfs": true, "nsfs": true, "rpc_pipefs": true,
}

func sweepable(m mountEntry) bool {
	return !m.nosuid && !sweepSkipTypes[m.fstype] && !strings.HasPrefix(m.fstype, "fuse.") && path.IsAbs(m.point)
}

// mountOf is the mount p lives on (longest mount point prefix).
func mountOf(mounts []mountEntry, p string) (mountEntry, bool) {
	var best mountEntry
	found := false
	for _, m := range mounts {
		if hasPathPrefix(p, m.point) && (!found || len(m.point) >= len(best.point)) {
			best, found = m, true
		}
	}
	return best, found
}

func hasPathPrefix(p, dir string) bool {
	return dir == "/" || p == dir || strings.HasPrefix(p, dir+"/")
}

// setuidCandidate is a file found by a walk, before hashing.
type setuidCandidate struct {
	host string // path on the host
	full string // path on disk (under h.root)
	fi   os.FileInfo
	caps string
	priv bool
}

type setuidScan struct {
	h            *procHost
	salt         []byte
	cands        []setuidCandidate
	homes        homeAliases
	nPriv, nUser int
	seen         map[string]bool
	data         SetuidData
}

// maxSetuidUnpriv bounds setuid files owned by people (uid and gid 1000 and
// up, no capabilities). Anyone can make those, so they get their own small
// budget and can never push a privileged file out of the report.
const maxSetuidUnpriv = 200

// pkgTempWindow is how long a package manager's temporary copy is ignored.
const pkgTempWindow = 10 * time.Minute

// pkgTempBase is the file a package manager's temporary copy replaces
// (foo.dpkg-new, foo.dpkg-tmp, foo.rpmnew, foo;1a2b3c4d), or "".
func pkgTempBase(p string) string {
	for _, suf := range []string{".dpkg-new", ".dpkg-tmp", ".rpmnew"} {
		if b, ok := strings.CutSuffix(p, suf); ok {
			return b
		}
	}
	if i := len(p) - 9; i > 0 && p[i] == ';' && isHex(p[i+1:]) {
		return p[:i]
	}
	return ""
}

func isHex(v string) bool {
	for i := range len(v) {
		if !strings.ContainsRune("0123456789abcdef", rune(v[i])) {
			return false
		}
	}
	return v != ""
}

// setuidPriv says whether a file grants a system account's rights.
func setuidPriv(fi os.FileInfo, caps string) bool {
	uid, gid, _ := statUIDGID(fi)
	m := fi.Mode()
	return (m&os.ModeSetuid != 0 && uid < 1000) || (m&os.ModeSetgid != 0 && gid < 1000) || caps != ""
}

// consider records fi when it is a setuid or setgid regular file, or (Linux)
// an executable with file capabilities.
func (s *setuidScan) consider(host, full string, fi os.FileInfo) error {
	if s.seen[host] || !fi.Mode().IsRegular() {
		return nil
	}
	caps := ""
	if fi.Mode()&0o111 != 0 {
		caps = fileCaps(full)
	}
	if fi.Mode()&(os.ModeSetuid|os.ModeSetgid) == 0 && caps == "" {
		return nil
	}
	if s.pkgTemp(host, fi) {
		return nil
	}
	priv := setuidPriv(fi, caps)
	switch {
	case priv && s.nPriv >= maxSetuid:
		return errSetuidFull
	case priv:
		s.nPriv++
	case s.nUser >= maxSetuidUnpriv:
		return nil // people's own setuid files past the budget are left out
	default:
		s.nUser++
	}
	s.seen[host] = true
	s.cands = append(s.cands, setuidCandidate{host: host, full: full, fi: fi, caps: caps, priv: priv})
	return nil
}

// pkgTemp says whether host is a package manager's temporary copy written in
// the last few minutes next to the file it replaces. dpkg and rpm write the
// new binary under such a name and rename it into place, so it is seen for
// a moment on every upgrade. One that lingers is reported like any other.
func (s *setuidScan) pkgTemp(host string, fi os.FileInfo) bool {
	base := pkgTempBase(host)
	if base == "" {
		return false
	}
	ctime, _ := fileCtimeIno(fi)
	if s.h.now().Sub(time.Unix(0, ctime)) > pkgTempWindow {
		return false
	}
	bfi, err := os.Lstat(s.h.path(base))
	return err == nil && bfi.Mode().IsRegular()
}

// setuidCheck reports setuid and setgid programs and programs with file
// capabilities. Fixed system folders are checked every report; the rest of
// the disk is swept in the background, so a new file elsewhere can take a
// few hours to show.
func (h *procHost) setuidCheck(ctx context.Context, env Env) Result {
	if len(env.Salt) == 0 {
		return Result{Status: StatusError, Reason: "the server sent no salt for hashing usernames"}
	}
	users, _ := h.readUsers()
	s := &setuidScan{h: h, salt: env.Salt, seen: map[string]bool{}, homes: homeAliasesOf(users, env.Salt)}
	mounts := h.mountList()
	fixed := map[string]bool{}
	frontier := map[string]bool{}
	full := false
	for _, group := range [][]setuidRoot{setuidSystemRoots, setuidWritableRoots} {
		for _, r := range group {
			if full {
				break
			}
			resolved, err := resolveIn(h.root, r.path)
			if err != nil || fixed[resolved] {
				continue // missing, escapes the root, or already scanned (merged /usr)
			}
			fixed[resolved] = true
			// The server prunes a file gone from a reported root at once,
			// without waiting for the sweep.
			s.data.Fixed = append(s.data.Fixed, SetuidFixedRoot{Path: resolved, Depth: r.depth})
			if m, ok := mountOf(mounts, resolved); ok && m.nosuid {
				continue // setuid bits have no effect there
			}
			if fi, err := os.Lstat(h.path(resolved)); err != nil || !fi.IsDir() {
				continue
			}
			base := h.path(resolved)
			budget := maxSetuidWalkPerRoot
			err = walkBounded(ctx, base, r.depth, &budget, func(p string, fi os.FileInfo) error {
				rel, err := filepath.Rel(base, p)
				if err != nil {
					return nil
				}
				rel = filepath.ToSlash(rel)
				host := path.Join(resolved, rel)
				if fi.IsDir() && strings.Count(rel, "/")+1 == r.depth {
					frontier[host] = true // below the depth limit: left to the sweep
				}
				return s.consider(host, p, fi)
			})
			switch {
			case errors.Is(err, errWalkBudget):
				s.data.Truncated = true
			case errors.Is(err, errSetuidFull):
				s.data.Truncated, full = true, true
			case err != nil:
				return Result{Status: StatusError, Reason: err.Error()}
			}
		}
	}
	h.sweep.frontier = frontier
	if err := h.sweepStep(ctx, mounts, fixed); err != nil {
		return Result{Status: StatusError, Reason: err.Error()}
	}
	for _, p := range slices.Sorted(maps.Keys(h.sweep.found)) {
		fi, err := os.Lstat(h.path(p))
		if err != nil {
			delete(h.sweep.found, p) // gone
			continue
		}
		n := len(s.cands)
		if err := s.consider(p, h.path(p), fi); errors.Is(err, errSetuidFull) {
			s.data.Truncated = true
			break
		}
		if len(s.cands) == n && !s.seen[p] {
			delete(h.sweep.found, p) // no longer setuid, setgid or capable
		}
	}
	s.data.Swept = h.sweep.cycleDone
	s.finish(ctx)
	return Result{Status: StatusOK, Data: s.data, Hashed: true}
}

// finish hashes changed candidates, looks up packages in one batch and
// rebuilds the cache.
func (s *setuidScan) finish(ctx context.Context) {
	h := s.h
	if len(s.cands) > maxSetuid {
		// Privileged files first; people's own files fill what is left.
		slices.SortStableFunc(s.cands, func(a, b setuidCandidate) int {
			switch {
			case a.priv == b.priv:
				return 0
			case a.priv:
				return -1
			}
			return 1
		})
		s.cands = s.cands[:maxSetuid]
	}
	next := make(map[string]setuidEntry, len(s.cands))
	var ask []string
	for _, c := range s.cands {
		ctime, ino := fileCtimeIno(c.fi)
		e := setuidEntry{size: c.fi.Size(), mtimeNs: c.fi.ModTime().UnixNano(), ctimeNs: ctime, ino: ino, mode: c.fi.Mode(), caps: c.caps}
		old, had := h.setuid[c.host]
		if had && old.size == e.size && old.mtimeNs == e.mtimeNs && old.ctimeNs == e.ctimeNs &&
			old.ino == e.ino && old.mode == e.mode && old.caps == e.caps {
			e.file = old.file
		} else {
			sum, ok := s.hash(c)
			if !ok {
				// Swapped or unreadable right now: keep the last result so
				// the file does not vanish (and get pruned) for a report.
				if had {
					next[c.host] = old
				} else {
					s.data.Truncated = true
				}
				continue
			}
			e.file = s.describe(c, sum)
			if had && old.file.SHA256 == sum && !old.file.PkgUnknown {
				e.file.Pkg, e.file.PkgChangedAt = old.file.Pkg, old.file.PkgChangedAt
			} else {
				e.file.PkgUnknown = true // until looked up below
			}
		}
		if e.file.PkgUnknown {
			ask = append(ask, c.host)
		}
		next[c.host] = e
	}
	slices.Sort(ask)
	owners, unknown := h.ownersOf(ctx, ask)
	changed := map[string]*time.Time{}
	for _, p := range ask {
		e := next[p]
		e.file.Pkg, e.file.PkgChangedAt, e.file.PkgUnknown = "", nil, unknown[p]
		if pkg := owners[p]; pkg != "" && !unknown[p] {
			e.file.Pkg = pkg
			e.file.PkgChangedAt = h.pkgChangedAt(ctx, changed, pkg)
		}
		next[p] = e
	}
	h.setuid = next
	s.data.Files = make([]SetuidFile, 0, len(next))
	for _, e := range next {
		s.data.Files = append(s.data.Files, e.file)
	}
	slices.SortFunc(s.data.Files, func(a, b SetuidFile) int { return cmp.Compare(a.Path, b.Path) })
}

// hash is the file's sha256. A file over maxExeHash is identified by its
// size and times instead, so it still shows up and still changes.
func (s *setuidScan) hash(c setuidCandidate) (string, bool) {
	if c.fi.Size() > maxExeHash {
		return bigFileMarker(c.fi), true
	}
	sum, err := hashNoFollow(c.full, c.fi, maxExeHash)
	if err != nil {
		return "", false // swapped or unreadable: seen again next report
	}
	s.h.hashes++
	return sum, true
}

func (s *setuidScan) describe(c setuidCandidate, sum string) SetuidFile {
	m := c.fi.Mode()
	return SetuidFile{
		Config: Config{
			Path:   cleanString(s.homes.alias(c.host, s.salt)),
			SHA256: sum,
			Mode:   fmt.Sprintf("%04o", unixMode(m)),
			Owner:  systemOwner(c.fi, s.salt),
		},
		Priv: c.priv,
		Caps: c.caps,
	}
}

// sweepStep moves the background sweep forward by up to maxSweepPerReport
// entries, breadth first. It never follows a symlink, never walks into a
// fixed root or another mount, and starts a new cycle once the queue is
// empty. A new cycle starts at every sweepable mount and at every folder a
// fixed root's walk stopped at, so files deeper than a root's depth limit
// are found too. A folder is read in chunks and kept open between reports.
func (h *procHost) sweepStep(ctx context.Context, mounts []mountEntry, fixed map[string]bool) error {
	sw := &h.sweep
	if sw.found == nil {
		sw.found = map[string]bool{}
	}
	points := map[string]bool{}
	for _, m := range mounts {
		points[m.point] = true
	}
	if len(sw.queue) == 0 {
		start := func(p string, m mountEntry) {
			if !sweepable(m) || sweepSkipped(p) {
				return
			}
			fi, err := os.Lstat(h.path(p))
			if err != nil || !fi.IsDir() {
				return
			}
			dev, _ := statIDs(fi)
			sw.queue = append(sw.queue, sweepDir{path: p, mount: m.point, dev: dev})
		}
		for _, m := range mounts {
			if !fixed[m.point] {
				start(m.point, m)
			}
		}
		for _, p := range slices.Sorted(maps.Keys(sw.frontier)) {
			if m, ok := mountOf(mounts, p); ok {
				start(p, m)
			}
		}
		if len(sw.queue) == 0 {
			sw.cycleDone = true
			return nil
		}
	}
	budget := maxSweepPerReport
	for len(sw.queue) > 0 && budget > 0 {
		if err := ctx.Err(); err != nil {
			return err
		}
		d := sw.queue[0]
		if d.f == nil {
			f, err := openDir(h.path(d.path))
			if err != nil {
				sw.queue = sw.queue[1:]
				continue
			}
			d.f = f
			sw.queue[0].f = f
		}
		entries, err := d.f.ReadDir(min(dirChunk, budget))
		for _, e := range entries {
			budget--
			fi, err := e.Info()
			if err != nil {
				continue
			}
			p := path.Join(d.path, e.Name())
			switch {
			case fi.IsDir():
				if fixed[p] || (points[p] && p != d.mount) || sweepSkipped(p) {
					continue // a fixed root, another mount (swept on its own or skipped), or container images
				}
				if dev, _ := statIDs(fi); dev != d.dev {
					continue
				}
				sw.queue = append(sw.queue, sweepDir{path: p, mount: d.mount, dev: d.dev})
			case fi.Mode().IsRegular() && fi.Mode()&(os.ModeSetuid|os.ModeSetgid|0o111) != 0:
				if fi.Mode()&(os.ModeSetuid|os.ModeSetgid) != 0 || fileCaps(h.path(p)) != "" {
					sw.found[p] = true
				}
			}
		}
		if err != nil || len(entries) == 0 {
			_ = d.f.Close() // done with this folder (io.EOF or unreadable)
			sw.queue = sw.queue[1:]
		}
	}
	if len(sw.queue) == 0 {
		sw.cycleDone = true
	}
	return nil
}

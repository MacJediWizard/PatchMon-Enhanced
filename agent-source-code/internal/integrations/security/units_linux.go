//go:build linux

package security

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"
)

// unitRoots are walked to depth 2 (depth 2 is inside x.d, x.wants,
// x.requires and x.upholds). /run is never scanned: Docker, containerd and
// systemd-run create transient units there all the time, and the generators
// that write into /run are covered by generatorRoots.
var unitRoots = []string{
	"/etc/systemd/system", "/usr/lib/systemd/system", "/lib/systemd/system", "/usr/local/lib/systemd/system",
	"/etc/systemd/user", "/usr/lib/systemd/user", "/usr/local/lib/systemd/user",
}

// generatorRoots hold programs systemd runs at boot to write units; they
// are walked to depth 1.
var generatorRoots = []string{
	"/etc/systemd/system-generators", "/usr/lib/systemd/system-generators",
	"/lib/systemd/system-generators", "/usr/local/lib/systemd/system-generators",
	"/etc/systemd/user-generators", "/usr/lib/systemd/user-generators",
	"/etc/systemd/system-environment-generators", "/usr/lib/systemd/system-environment-generators",
	"/etc/systemd/user-environment-generators", "/usr/lib/systemd/user-environment-generators",
}

// userUnitDir is a user's own unit folder, relative to the home.
const userUnitDir = ".config/systemd/user"

var errUnitsFull = errors.New("unit report is full")

// unitScan is one systemd_units collection.
type unitScan struct {
	h      *procHost
	salt   []byte
	budget int
	units  map[string]Unit   // reported path -> unit
	owner  map[string]string // reported path -> path whose package owns it ("" = none)
	roots  []string          // resolved unit and generator roots, scanned themselves
	homes  homeAliases
	data   UnitsData
	// content holds the bytes of diffable /etc units when config diffs are
	// on (nil value = too large to diff).
	content map[string][]byte
}

// systemdUnits reports a hash of every unit file, drop-in, wants link and
// generator, so a new or edited unit (a common persistence trick) is seen.
// Symlinks are reported by target and never followed.
func (h *procHost) systemdUnits(ctx context.Context, env Env) Result {
	if len(env.Salt) == 0 {
		return Result{Status: StatusError, Reason: "the server sent no salt for hashing usernames"}
	}
	if fi, err := os.Lstat(h.path("/etc/systemd/system")); err != nil || !fi.IsDir() {
		return Result{Status: StatusOK, Data: UnitsData{Units: []Unit{}, Absent: "systemd is not installed"}, Hashed: true}
	}
	users, _ := h.readUsers()
	s := &unitScan{h: h, salt: env.Salt, budget: maxUnitWalk, units: map[string]Unit{}, owner: map[string]string{},
		homes: homeAliasesOf(users, env.Salt)}
	if env.ConfigDiffs {
		s.content = map[string][]byte{}
	}
	for _, root := range append(slices.Clone(unitRoots), generatorRoots...) {
		if r, err := resolveIn(h.root, root); err == nil {
			s.roots = append(s.roots, r)
		}
	}
	seen := map[string]bool{}
	walkRoots := func(roots []string, depth int) error {
		for _, root := range roots {
			resolved, err := resolveIn(h.root, root)
			if err != nil || seen[resolved] {
				continue // missing, escapes the root, or already scanned (merged /usr)
			}
			seen[resolved] = true
			if fi, err := os.Lstat(h.path(resolved)); err != nil || !fi.IsDir() {
				continue
			}
			base := h.path(resolved)
			err = walkBounded(ctx, base, depth, &s.budget, func(p string, fi os.FileInfo) error {
				rel, err := filepath.Rel(base, p)
				if err != nil {
					return nil
				}
				return s.systemEntry(p, path.Join(resolved, filepath.ToSlash(rel)), resolved, fi)
			})
			if err != nil {
				return err
			}
		}
		return nil
	}
	err := walkRoots(unitRoots, 2)
	if err == nil {
		err = walkRoots(generatorRoots, 1)
	}
	if err == nil {
		homes := map[string]bool{}
		for _, u := range users {
			if homes[u.home] {
				continue // accounts sharing a home share its units
			}
			homes[u.home] = true
			if err = s.userUnits(ctx, u); err != nil {
				break
			}
		}
	}
	switch {
	case errors.Is(err, errWalkBudget), errors.Is(err, errUnitsFull):
		s.data.Truncated = true
	case err != nil:
		return Result{Status: StatusError, Reason: err.Error()}
	}

	s.inheritSnap()
	s.lookupOwners(ctx)
	h.units = make(map[string]Unit, len(s.units))
	s.data.Units = make([]Unit, 0, len(s.units))
	for p, u := range s.units {
		h.units[p] = u
		s.data.Units = append(s.data.Units, u)
	}
	slices.SortFunc(s.data.Units, func(a, b Unit) int { return cmp.Compare(a.Path, b.Path) })
	if !env.ConfigDiffs {
		h.mu.Lock()
		h.unitDiff.off(h)
		h.mu.Unlock()
		return Result{Status: StatusOK, Data: s.data, Hashed: true}
	}
	var jobs []diffJob
	var unread []string
	for _, u := range s.data.Units {
		if !unitDiffAllowed(u) {
			continue
		}
		if body, ok := s.content[u.Path]; ok {
			jobs = append(jobs, diffJob{path: u.Path, content: body, sha: u.SHA256})
		} else {
			unread = append(unread, u.Path)
		}
	}
	h.mu.Lock()
	diffs, next := runDiffs(jobs, unread, h.unitDiff.current(h))
	h.mu.Unlock()
	withDiffs := s.data
	withDiffs.Units = slices.Clone(s.data.Units)
	for i := range withDiffs.Units {
		withDiffs.Units[i].Diff = diffs[withDiffs.Units[i].Path]
	}
	return Result{Status: StatusOK, Data: withDiffs, HashOf: s.data, Hashed: true, Commit: h.unitDiff.commitFunc(h, next)}
}

// keepContent remembers a diffable unit's bytes (nil = too large).
func (s *unitScan) keepContent(shown string, body []byte) {
	if s.content == nil || !diffAllowed(shown, true) {
		return
	}
	if len(body) > maxDiffFileLen {
		body = nil
	} else if body == nil {
		body = []byte{}
	}
	s.content[shown] = body
}

func (s *unitScan) add(u Unit) error {
	if len(s.units) >= maxUnits {
		return errUnitsFull
	}
	s.units[u.Path] = u
	return nil
}

// systemEntry records one entry under a root-owned unit or generator root.
// full is the path on disk, shown the host path reported.
func (s *unitScan) systemEntry(full, shown, root string, fi os.FileInfo) error {
	switch {
	case fi.Mode()&os.ModeSymlink != 0:
		t, err := os.Readlink(full)
		if err != nil {
			return nil
		}
		u := s.linkUnit(shown, t, s.systemLinkContent(shown, t))
		if path.IsAbs(t) {
			s.owner[shown] = path.Clean(t) // a *.wants link is explained by its target's package
		}
		return s.add(u)
	case !fi.Mode().IsRegular():
		return nil
	case fi.Size() > maxUnitLen:
		// Too large to read: identified by size, times and inode, so it
		// still shows up and still changes when rewritten.
		u := Unit{Path: cleanString(shown), SHA256: bigFileMarker(fi),
			Mode: fmt.Sprintf("%04o", unixMode(fi.Mode())), Owner: systemOwner(fi, s.salt)}
		s.owner[shown] = shown
		if s.content != nil && diffAllowed(shown, true) {
			s.content[shown] = nil
		}
		return s.add(u)
	}
	f, err := openNoFollow(full, fi)
	if err != nil {
		return nil
	}
	defer func() { _ = f.Close() }()
	body, err := io.ReadAll(io.LimitReader(f, maxUnitLen+1))
	if err != nil || len(body) > maxUnitLen {
		return nil
	}
	s.h.hashes++
	s.keepContent(shown, body)
	u := Unit{Path: cleanString(shown), SHA256: sha256Hex(body),
		Mode: fmt.Sprintf("%04o", unixMode(fi.Mode())), Owner: systemOwner(fi, s.salt)}
	if root == "/etc/systemd/system" {
		s.snapOwner(&u, body)
	}
	if u.Pkg == "" {
		s.owner[shown] = shown
	}
	return s.add(u)
}

// linkUnit is a symlink entry. The hash covers the raw target and, when the
// link leads to a regular file outside the folders scanned anyway, that
// file's content hash, so editing the file a unit link points at is seen.
func (s *unitScan) linkUnit(shown, target, content string) Unit {
	id := "link:" + target
	if content != "" {
		id += "\x00" + content
	}
	return Unit{Path: cleanString(shown), SHA256: sha256Hex([]byte(id)),
		Link: cleanString(s.homes.alias(target, s.salt))}
}

// systemLinkContent is the content hash of the regular file a system unit
// link leads to, or "" when it leads nowhere, to a non-file (/dev/null
// masks), or into a unit or generator folder (reported on its own).
func (s *unitScan) systemLinkContent(shown, target string) string {
	if !path.IsAbs(target) {
		target = path.Join(path.Dir(shown), target)
	}
	final, err := resolveIn(s.h.root, target)
	if err != nil || slices.ContainsFunc(s.roots, func(r string) bool { return hasPathPrefix(final, r) }) {
		return ""
	}
	full := s.h.path(final)
	fi, err := os.Lstat(full)
	if err != nil || !fi.Mode().IsRegular() {
		return ""
	}
	if fi.Size() > maxUnitLen {
		return bigFileMarker(fi)
	}
	sum, err := hashNoFollow(full, fi, maxUnitLen)
	if err != nil {
		return ""
	}
	s.h.hashes++
	return sum
}

// userLinkContent is systemLinkContent for a link in a user's unit folder,
// resolved inside the home through os.Root. rel is the link's path in the
// home.
func (s *unitScan) userLinkContent(r *os.Root, rel, target string) string {
	if path.IsAbs(target) {
		return "" // os.Root cannot follow it; reported by target only
	}
	t := path.Clean(path.Join(path.Dir(rel), target))
	if t == ".." || strings.HasPrefix(t, "../") || hasPathPrefix(t, userUnitDir) {
		return ""
	}
	fi, err := r.Stat(t)
	if err != nil || !fi.Mode().IsRegular() {
		return ""
	}
	if fi.Size() > maxUnitLen {
		return bigFileMarker(fi)
	}
	f, err := r.OpenFile(t, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return ""
	}
	defer func() { _ = f.Close() }()
	if ofi, err := f.Stat(); err != nil || !os.SameFile(ofi, fi) {
		return ""
	}
	sum, err := hashOpen(f, maxUnitLen)
	if err != nil {
		return ""
	}
	s.h.hashes++
	return sum
}

// userUnits walks a user's ~/.config/systemd/user through os.Root, so a
// swapped folder or a link can never move the walk outside the home. These
// units get no package lookup.
func (s *unitScan) userUnits(ctx context.Context, u hostUser) error {
	r, err := os.OpenRoot(s.h.path(u.home))
	if err != nil {
		return nil
	}
	defer func() { _ = r.Close() }()
	if fi, err := r.Lstat(userUnitDir); err != nil || !fi.IsDir() {
		return nil
	}
	alias := aliasAnyHome(u.home, u.name, s.salt) + "/" + userUnitDir
	var walk func(rel string, depth int) error
	walk = func(rel string, depth int) error {
		// O_NONBLOCK: a FIFO swapped in for the folder cannot hang the check.
		d, err := r.OpenFile(rel, os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NONBLOCK, 0)
		if err != nil {
			return nil
		}
		defer func() { _ = d.Close() }()
		for {
			if err := ctx.Err(); err != nil {
				return err
			}
			entries, err := d.ReadDir(dirChunk)
			if err := s.userEntries(r, rel, depth, alias, entries, walk); err != nil {
				return err
			}
			if err != nil || len(entries) == 0 {
				return nil
			}
		}
	}
	return walk(userUnitDir, 1)
}

// userEntries records one chunk of a user unit folder's entries.
func (s *unitScan) userEntries(r *os.Root, rel string, depth int, alias string, entries []os.DirEntry,
	walk func(string, int) error) error {
	for _, e := range entries {
		if s.budget <= 0 {
			return errWalkBudget
		}
		s.budget--
		p := rel + "/" + e.Name()
		fi, err := r.Lstat(p)
		if err != nil {
			continue
		}
		shown := alias + strings.TrimPrefix(p, userUnitDir)
		switch {
		case fi.Mode()&os.ModeSymlink != 0:
			t, err := r.Readlink(p)
			if err != nil {
				continue
			}
			unit := s.linkUnit(shown, t, s.userLinkContent(r, p, t))
			unit.Scope = "user"
			if err := s.add(unit); err != nil {
				return err
			}
		case fi.IsDir():
			if depth < 2 {
				if err := walk(p, depth+1); err != nil {
					return err
				}
			}
		case fi.Mode().IsRegular():
			unit, ok := s.userFile(r, p, shown, fi)
			if !ok {
				continue
			}
			if err := s.add(unit); err != nil {
				return err
			}
		}
	}
	return nil
}

// userFile hashes a regular file in a user's unit folder. It opens without
// blocking and checks the file is still the one lstat saw.
func (s *unitScan) userFile(r *os.Root, rel, shown string, want os.FileInfo) (Unit, bool) {
	unit := Unit{Path: cleanString(shown), Mode: fmt.Sprintf("%04o", unixMode(want.Mode())),
		Owner: systemOwner(want, s.salt), Scope: "user"}
	if want.Size() > maxUnitLen {
		unit.SHA256 = bigFileMarker(want)
		return unit, true
	}
	f, err := r.OpenFile(rel, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return Unit{}, false
	}
	defer func() { _ = f.Close() }()
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() || !os.SameFile(fi, want) {
		return Unit{}, false
	}
	sum, err := hashOpen(f, maxUnitLen)
	if err != nil {
		return Unit{}, false
	}
	s.h.hashes++
	unit.SHA256 = sum
	return unit, true
}

// snapOwner marks a unit that snapd wrote as owned by its snap, when the
// .snap file it names exists; PkgChangedAt is that file's mtime, so a snap
// refresh explains the unit change. Root could forge X-Snappy=yes and a
// matching .snap file, which is no worse than forging a dpkg .list mtime.
func (s *unitScan) snapOwner(u *Unit, body []byte) {
	name, rev, ok := parseSnapUnit(body)
	if !ok {
		return
	}
	fi, err := os.Lstat(s.h.path("/var/lib/snapd/snaps/" + name + "_" + rev + ".snap"))
	if err != nil || !fi.Mode().IsRegular() {
		return
	}
	t := fi.ModTime().UTC()
	u.Pkg, u.PkgChangedAt = "snap:"+name, &t
}

// parseSnapUnit finds the snap name and revision of a unit snapd wrote
// (X-Snappy=yes): from What=/var/lib/snapd/snaps/<name>_<rev>.snap (mount
// units), an ExecStart= or What= path under /snap/<name>/<rev>/, or a
// Requires=/After= snap-<name>-<rev>.mount dependency (services, whose
// ExecStart is "/usr/bin/snap run ...").
func parseSnapUnit(body []byte) (name, rev string, ok bool) {
	if !bytes.Contains(body, []byte("X-Snappy=yes")) {
		return "", "", false
	}
	var fromDeps [2]string
	sc := bufio.NewScanner(bytes.NewReader(body))
	sc.Buffer(make([]byte, 0, 4096), maxUnitLen)
	for sc.Scan() {
		key, val, found := strings.Cut(strings.TrimSpace(sc.Text()), "=")
		if !found {
			continue
		}
		key, val = strings.TrimSpace(key), strings.TrimSpace(val)
		switch key {
		case "What":
			if f, ok := strings.CutPrefix(val, "/var/lib/snapd/snaps/"); ok {
				if base, ok := strings.CutSuffix(f, ".snap"); ok {
					if i := strings.LastIndex(base, "_"); i > 0 && validSnap(base[:i], base[i+1:]) {
						return base[:i], base[i+1:], true
					}
				}
			}
			fallthrough
		case "ExecStart":
			if i := strings.Index(val, "/snap/"); i >= 0 {
				parts := strings.SplitN(val[i+len("/snap/"):], "/", 3)
				if len(parts) == 3 && validSnap(parts[0], parts[1]) {
					return parts[0], parts[1], true
				}
			}
		case "Requires", "After":
			for f := range strings.FieldsSeq(val) {
				mid, ok := strings.CutPrefix(f, "snap-")
				if !ok {
					continue
				}
				if mid, ok = strings.CutSuffix(mid, ".mount"); !ok {
					continue
				}
				if i := strings.LastIndex(mid, "-"); i > 0 && validSnap(mid[:i], mid[i+1:]) && fromDeps[0] == "" {
					fromDeps = [2]string{mid[:i], mid[i+1:]}
				}
			}
		}
	}
	if fromDeps[0] != "" {
		return fromDeps[0], fromDeps[1], true
	}
	return "", "", false
}

func validSnap(name, rev string) bool {
	if name == "" || rev == "" || len(name) > 64 || strings.ContainsAny(name, "/\x00") || strings.Contains(name, "..") {
		return false
	}
	for _, c := range rev {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

// inheritSnap gives a link to a snap-owned unit (an install-time *.wants
// link) the snap of its target.
func (s *unitScan) inheritSnap() {
	for p, u := range s.units {
		target, ok := s.owner[p]
		if !ok || u.Link == "" {
			continue
		}
		t, found := s.units[target]
		if !found {
			if r, err := resolveIn(s.h.root, target); err == nil {
				t, found = s.units[r]
			}
		}
		if found && strings.HasPrefix(t.Pkg, "snap:") {
			u.Pkg, u.PkgChangedAt = t.Pkg, t.PkgChangedAt
			s.units[p] = u
			delete(s.owner, p)
		}
	}
}

// lookupOwners fills Pkg for system units: from the last scan while the
// hash is unchanged, otherwise with one batched ownersOf call.
func (s *unitScan) lookupOwners(ctx context.Context) {
	var ask []string
	asked := map[string]bool{}
	for p, q := range s.owner {
		u := s.units[p]
		if old, ok := s.h.units[p]; ok && old.SHA256 == u.SHA256 && !old.PkgUnknown && old.Scope == u.Scope {
			u.Pkg, u.PkgChangedAt = old.Pkg, old.PkgChangedAt
			s.units[p] = u
			delete(s.owner, p)
			continue
		}
		if !asked[q] {
			asked[q] = true
			ask = append(ask, q)
		}
	}
	slices.Sort(ask)
	owners, unknown := s.h.ownersOf(ctx, ask)
	changed := map[string]*time.Time{}
	for p, q := range s.owner {
		u := s.units[p]
		if unknown[q] {
			u.PkgUnknown = true
		} else if pkg := owners[q]; pkg != "" {
			u.Pkg = pkg
			u.PkgChangedAt = s.h.pkgChangedAt(ctx, changed, pkg)
		}
		s.units[p] = u
	}
}

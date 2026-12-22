//go:build linux || freebsd

package security

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"
)

// Where the agent keeps the last content of watched files, to diff against.
const (
	configBaselineFile = "security_config_baseline.json"
	unitBaselineFile   = "security_unit_baseline.json"
)

// highFDFloor is the smallest open-file count reported. The server applies
// its own threshold (default 100) for scoring.
const highFDFloor = 100

// pkgDB answers which package owns a file and when a package last changed.
type pkgDB interface {
	Owner(ctx context.Context, path string) string
	ChangedAt(ctx context.Context, pkg string) *time.Time
}

// pkgVerifier is a pkgDB that can tell whether a file holds what its
// package shipped, from a trusted source. sum is the sha256 of the content
// the caller read; a file that no longer has it is not verified.
type pkgVerifier interface {
	// VerifiedBy returns the package database that vouched for the
	// content (PkgDBDpkg or PkgDBRPM), or "" when it does not check out.
	VerifiedBy(ctx context.Context, path, pkg, sum string) string
}

// batchOwner is a pkgDB that can look up many paths in one call. The map
// holds every path it answered ("" = no package owns it); a path left out
// was not answered. An error means none of them were.
type batchOwner interface {
	Owners(ctx context.Context, paths []string) (map[string]string, error)
}

// pkgGuardedPath is a file whose package changes the server accepts only
// with proof: PAM and sshd_config. The same list as the server's
// pkgGuardedConfig.
func pkgGuardedPath(p string) bool {
	if rest, ok := strings.CutPrefix(p, "/etc/pam.d/"); ok {
		return rest != "" && !strings.Contains(rest, "/")
	}
	return p == "/etc/ssh/sshd_config"
}

// procHost collects on Linux and FreeBSD. Config hashing, SSH login counts
// and saved read positions are shared; listeners, processes and system facts
// come from each OS's own file. root is "/" in production and a fixture
// directory in tests.
type procHost struct {
	root     string
	pkgs     pkgDB
	journal  journal // nil where there is no journald
	stateDir string  // where read positions are saved; "" keeps them in memory
	now      func() time.Time

	mu      sync.Mutex
	owners  map[string]string      // exe or config path -> package ("" = none)
	configs map[string]Config      // path -> last result, reused while the file is unchanged
	units   map[string]Unit        // path -> last result, package reused while the hash is unchanged
	setuid  map[string]setuidEntry // host path -> last result, rehashed only when the file changed
	sweep   sweepState             // background mount sweep for setuid files
	hashes  int                    // files hashed by the persistence checks (for tests)

	cfgDiff  diffTracker // configs check: previous redacted content, for diffs
	unitDiff diffTracker // systemd_units check: the same for /etc units

	authMu  sync.Mutex
	authPos *authPos // nil until loaded from stateDir

	stuckMu sync.Mutex
	inDisk  map[string]bool // processes in uninterruptible wait at the last scan

	auditState // audit trail read state: auditd on Linux, BSM on FreeBSD
}

func newProcHost(root string, pkgs pkgDB, j journal, stateDir string) *procHost {
	return &procHost{root: root, pkgs: pkgs, journal: j, stateDir: stateDir, now: time.Now,
		owners: map[string]string{}, configs: map[string]Config{}, units: map[string]Unit{},
		setuid:  map[string]setuidEntry{},
		cfgDiff: diffTracker{file: configBaselineFile}, unitDiff: diffTracker{file: unitBaselineFile}}
}

// Collect implements Host. Checks this OS cannot run report unsupported
// with the reason from unsupportedChecks.
func (h *procHost) Collect(ctx context.Context, check string, env Env) Result {
	if reason, ok := unsupportedChecks[check]; ok {
		return unsupported(reason)
	}
	switch check {
	case Auth:
		return h.auth(ctx, env)
	case Privesc, FileAccess, TmpExec:
		return h.audit(ctx, check, env)
	case MACDenials:
		return h.macDenials(ctx, env)
	case Listeners:
		ls, err := h.listeners(ctx)
		if err != nil {
			return Result{Status: StatusError, Reason: err.Error()}
		}
		return Result{Status: StatusOK, Data: ls, Hashed: true}
	case Configs:
		cs, withDiffs, commit, err := h.configsCheck(ctx, env)
		if err != nil {
			return Result{Status: StatusError, Reason: err.Error()}
		}
		return Result{Status: StatusOK, Data: withDiffs, HashOf: cs, Hashed: true, Commit: commit}
	case Processes:
		ps, err := h.processes(ctx, env)
		if err != nil {
			return Result{Status: StatusError, Reason: err.Error()}
		}
		return Result{Status: StatusOK, Data: ps}
	case ProcessTree:
		t, err := h.processTree(ctx, env)
		if err != nil {
			return Result{Status: StatusError, Reason: err.Error()}
		}
		return Result{Status: StatusOK, Data: t}
	case Connections:
		return h.connections(ctx, env)
	case SSHKeys:
		return h.sshKeys(ctx, env)
	case SystemdUnits:
		return h.systemdUnits(ctx, env)
	case KernelModules:
		return h.kernelModules(ctx)
	case Setuid:
		return h.setuidCheck(ctx, env)
	default:
		return unsupported("not available in this agent version")
	}
}

// countStuck returns how many of the processes in uninterruptible wait now
// were also waiting at the previous scan, and remembers the current set.
// Keys are "pid:start", so a reused PID does not count.
func (h *procHost) countStuck(now map[string]bool) int {
	h.stuckMu.Lock()
	defer h.stuckMu.Unlock()
	n := 0
	for k := range now {
		if h.inDisk[k] {
			n++
		}
	}
	h.inDisk = now
	return n
}

// uidName returns the account name for a UID, or the number when it has
// none, cached for the agent's lifetime.
func uidName(id uint32) string {
	return lookupName(userNames, id, func(id string) string {
		if u, err := user.LookupId(id); err == nil {
			return u.Username
		}
		return id
	})
}

// System implements Host.
func (h *procHost) path(p string) string { return filepath.Join(h.root, p) }

// owner returns the package owning path, cached for the agent's lifetime.
func (h *procHost) owner(ctx context.Context, path string) string {
	if h.pkgs == nil || path == "" {
		return ""
	}
	h.mu.Lock()
	pkg, ok := h.owners[path]
	h.mu.Unlock()
	if ok {
		return pkg
	}
	pkg = cleanString(h.pkgs.Owner(ctx, path))
	if a, ok := preMergedUsr(path); ok && pkg == "" && ctx.Err() == nil {
		// The kernel reports /usr/lib/x/libz.so.1; on merged-/usr systems
		// dpkg may have recorded it as /lib/x/libz.so.1.
		pkg = cleanString(h.pkgs.Owner(ctx, a))
	}
	h.mu.Lock()
	h.owners[path] = pkg
	h.mu.Unlock()
	return pkg
}

// ownersOf resolves package owners for paths in batches under one per-scan
// deadline. Paths whose lookup failed or ran out of time are in unknown; an
// owner of "" in owners means no package owns the path. Paths no package
// owns are retried once under their pre-merged-/usr name (/usr/bin/x as
// /bin/x), which is how dpkg records them on merged-/usr systems. Nothing
// is cached, so an unknown path is asked again next scan.
func (h *procHost) ownersOf(ctx context.Context, paths []string) (owners map[string]string, unknown map[string]bool) {
	owners, unknown = map[string]string{}, map[string]bool{}
	if len(paths) == 0 {
		return owners, unknown
	}
	if h.pkgs == nil {
		for _, p := range paths {
			owners[p] = ""
		}
		return owners, unknown
	}
	ctx, cancel := context.WithTimeout(ctx, ownerDeadline)
	defer cancel()
	got, missed := lookupOwners(ctx, h.pkgs, paths)
	for _, p := range missed {
		unknown[p] = true
	}
	aliases := map[string]string{} // alias -> path
	var retry []string
	for p, pkg := range got {
		owners[p] = cleanString(pkg)
		if a, ok := preMergedUsr(p); ok && pkg == "" {
			aliases[a] = p
			retry = append(retry, a)
		}
	}
	if len(retry) > 0 {
		slices.Sort(retry)
		again, missedAgain := lookupOwners(ctx, h.pkgs, retry)
		for a, pkg := range again {
			if pkg != "" {
				owners[aliases[a]] = cleanString(pkg)
			}
		}
		for _, a := range missedAgain {
			delete(owners, aliases[a])
			unknown[aliases[a]] = true
		}
	}
	return owners, unknown
}

// lookupOwners asks db about paths, in batches when it can, until ctx ends.
func lookupOwners(ctx context.Context, db pkgDB, paths []string) (got map[string]string, missed []string) {
	got = map[string]string{}
	b, batched := db.(batchOwner)
	for start := 0; start < len(paths); {
		if ctx.Err() != nil {
			return got, append(missed, paths[start:]...)
		}
		if !batched {
			p := paths[start]
			pkg := db.Owner(ctx, p)
			if ctx.Err() != nil {
				missed = append(missed, p) // "" may be the timeout, not "no package"
			} else {
				got[p] = pkg
			}
			start++
			continue
		}
		end := min(start+ownerBatch, len(paths))
		chunk := paths[start:end]
		start = end
		res, err := b.Owners(ctx, chunk)
		if err != nil || ctx.Err() != nil {
			missed = append(missed, chunk...)
			continue
		}
		for _, p := range chunk {
			if pkg, ok := res[p]; ok {
				got[p] = pkg
			} else {
				missed = append(missed, p)
			}
		}
	}
	return got, missed
}

// preMergedUsr is the name dpkg may have recorded for p before /bin, /sbin
// and /lib were merged into /usr.
func preMergedUsr(p string) (string, bool) {
	for _, d := range []string{"/usr/bin/", "/usr/sbin/", "/usr/lib/"} {
		if rest, ok := strings.CutPrefix(p, d); ok {
			return strings.TrimPrefix(d, "/usr") + rest, true
		}
	}
	return "", false
}

// pkgChangedAt asks when pkg last changed, once per pkg per scan.
func (h *procHost) pkgChangedAt(ctx context.Context, cache map[string]*time.Time, pkg string) *time.Time {
	if pkg == "" || h.pkgs == nil {
		return nil
	}
	if t, ok := cache[pkg]; ok {
		return t
	}
	t := h.pkgs.ChangedAt(ctx, pkg)
	cache[pkg] = t
	return t
}

// configsCheck hashes the watched config files. With env.ConfigDiffs on it
// also reads allowlisted files (once, race-safe) and returns, besides the
// plain list cs, a copy withDiffs carrying the redacted diff of each changed
// file, and commit, which saves the new baseline once the report is sent.
// The cached h.configs never hold a diff.
func (h *procHost) configsCheck(ctx context.Context, env Env) (cs, withDiffs []Config, commit func() error, err error) {
	var paths []string
	builtin := map[string]bool{}
	for _, g := range configGlobs {
		for _, p := range h.globHost(g) {
			paths = append(paths, p)
			builtin[p] = true
		}
	}
	extra := h.extraConfigPaths(env.ExtraPaths, builtin)
	for p := range extra {
		paths = append(paths, p)
	}
	slices.Sort(paths)
	paths = slices.Compact(paths)

	out := make([]Config, 0, len(paths))
	current := make(map[string]Config, len(paths))
	var jobs []diffJob
	var unread []string // watched and diffable, but the read failed this tick
	realRoot := ""
	if len(extra) > 0 {
		realRoot, _ = filepath.EvalSymlinks(h.root)
	}
	for _, p := range paths {
		if len(out) == maxConfigs {
			break
		}
		fi, err := os.Lstat(h.path(p))
		if err != nil || !fi.Mode().IsRegular() || fi.Size() > maxConfigLen {
			continue
		}
		diffable := env.ConfigDiffs && diffAllowed(p, false)
		sum, content, ofi, err := h.readConfig(p, extra[p], realRoot, diffable)
		if err != nil {
			if diffable {
				unread = append(unread, p)
			}
			continue
		}
		if diffable {
			// content is nil for a file too big to diff; runDiffs notes that.
			jobs = append(jobs, diffJob{path: p, content: content, sha: sum})
		}
		// Mode, owner and modified time describe the file that was hashed.
		fi = ofi
		c := Config{Path: p, SHA256: sum, Mode: fmt.Sprintf("%04o", unixMode(fi.Mode())), Owner: fileOwner(fi),
			Mtime: fi.ModTime().UTC().Format(time.RFC3339)}
		h.mu.Lock()
		prev, had := h.configs[p]
		h.mu.Unlock()
		if had && prev.SHA256 == sum {
			c.Pkg, c.PkgChangedAt, c.PkgVerified, c.PkgDB = prev.Pkg, prev.PkgChangedAt, prev.PkgVerified, prev.PkgDB
		} else {
			// Content changed (or first look): ask the package manager whether a
			// package update explains it.
			c.Pkg = h.owner(ctx, p)
			if c.Pkg != "" && h.pkgs != nil {
				c.PkgChangedAt = h.pkgs.ChangedAt(ctx, c.Pkg)
				if v, ok := h.pkgs.(pkgVerifier); ok && pkgGuardedPath(p) {
					c.PkgDB = v.VerifiedBy(ctx, p, c.Pkg, sum)
					c.PkgVerified = c.PkgDB != ""
				}
			}
		}
		current[p] = c
		out = append(out, c)
	}
	h.mu.Lock()
	h.configs = current
	if !env.ConfigDiffs {
		h.cfgDiff.off(h)
		h.mu.Unlock()
		return out, out, nil, nil
	}
	diffs, next := runDiffs(jobs, unread, h.cfgDiff.current(h))
	h.mu.Unlock()
	withDiffs = slices.Clone(out)
	for i := range withDiffs {
		withDiffs[i].Diff = diffs[withDiffs[i].Path]
	}
	return out, withDiffs, h.cfgDiff.commitFunc(h, next), nil
}

// readConfig opens a watched file once (no final symlink, no FIFO, regular
// only) and returns its sha256, its content when diffable (nil for a file
// too big to diff), and the fstat of the open file. An extra path is checked
// again on the open file: under the size cap, and its real path, resolved
// after the open, still allowed and naming the same file. A folder swapped
// for a symlink between the match and the open therefore cannot make the
// agent hash a file outside the allowed folders.
func (h *procHost) readConfig(p string, extra bool, realRoot string, diffable bool) (sum string, content []byte, fi os.FileInfo, err error) {
	f, fi, err := openRegular(h.path(p))
	if err != nil {
		return "", nil, nil, err
	}
	defer func() { _ = f.Close() }()
	if fi.Size() > maxConfigLen {
		return "", nil, nil, errTooBig
	}
	if extra {
		if fi.Size() > maxExtraFileSize {
			return "", nil, nil, errTooBig
		}
		resolved, ok := h.extraResolved(p, realRoot)
		if !ok {
			return "", nil, nil, errNotAllowed
		}
		st, err := os.Stat(resolved)
		if err != nil || !os.SameFile(fi, st) {
			return "", nil, nil, errNotAllowed
		}
	}
	if diffable {
		sum, content, err = readCappedFile(f)
	} else {
		sum, err = hashOpenFile(f)
	}
	if err != nil {
		return "", nil, nil, err
	}
	return sum, content, fi, nil
}

var (
	errTooBig     = errors.New("file too big")
	errNotAllowed = errors.New("path resolves outside the allowed folders")
)

// extraResolved resolves every symlink in the extra path p and reports the
// resolved host path when it is still inside the host root and an allowed
// folder (extraRealPathOK).
func (h *procHost) extraResolved(p, realRoot string) (string, bool) {
	if realRoot == "" {
		return "", false
	}
	resolved, err := filepath.EvalSymlinks(h.path(p))
	if err != nil {
		return "", false
	}
	rel, err := filepath.Rel(realRoot, resolved)
	if err != nil || rel == ".." || strings.HasPrefix(rel, "../") {
		return "", false
	}
	if !extraRealPathOK("/" + filepath.ToSlash(rel)) {
		return "", false
	}
	return resolved, true
}

// globHost expands a host path glob and returns the matches as host paths.
func (h *procHost) globHost(g string) []string {
	matches, err := filepath.Glob(h.path(g))
	if err != nil {
		return nil
	}
	out := make([]string, 0, len(matches))
	for _, m := range matches {
		rel, err := filepath.Rel(h.root, m)
		if err != nil {
			continue
		}
		out = append(out, "/"+filepath.ToSlash(rel))
	}
	return out
}

// extraConfigPaths expands the server's extra paths (already checked by
// validExtraPaths) to the regular files they match, leaving out the built-in
// ones. A match must not be a symlink, and its real path, with every folder
// resolved, must still be inside an allowed folder: a link planted under
// /opt cannot point the agent at /proc or a home folder. At most
// maxExtraMatches files are kept, in path order.
func (h *procHost) extraConfigPaths(globs []string, builtin map[string]bool) map[string]bool {
	out := map[string]bool{}
	if len(globs) == 0 {
		return out
	}
	realRoot, err := filepath.EvalSymlinks(h.root)
	if err != nil {
		return out
	}
	var cands []string
	for _, g := range globs {
		if !validExtraPath(g) {
			continue
		}
		cands = append(cands, h.globHost(g)...)
	}
	slices.Sort(cands)
	cands = slices.Compact(cands)
	for _, p := range cands {
		if len(out) == maxExtraMatches {
			break
		}
		if builtin[p] || !validExtraPath(p) {
			continue
		}
		fi, err := os.Lstat(h.path(p))
		if err != nil || !fi.Mode().IsRegular() || fi.Size() > maxExtraFileSize {
			continue
		}
		if _, ok := h.extraResolved(p, realRoot); !ok {
			continue
		}
		out[p] = true
	}
	return out
}

// unixMode converts a Go FileMode to the classic octal permission bits.
func unixMode(m os.FileMode) uint32 {
	v := uint32(m.Perm())
	if m&os.ModeSetuid != 0 {
		v |= 0o4000
	}
	if m&os.ModeSetgid != 0 {
		v |= 0o2000
	}
	if m&os.ModeSticky != 0 {
		v |= 0o1000
	}
	return v
}

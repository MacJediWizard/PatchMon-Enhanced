//go:build linux || freebsd

package security

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"time"
)

// highFDFloor is the smallest open-file count reported. The server applies
// its own threshold (default 100) for scoring.
const highFDFloor = 100

// pkgDB answers which package owns a file and when a package last changed.
type pkgDB interface {
	Owner(ctx context.Context, path string) string
	ChangedAt(ctx context.Context, pkg string) *time.Time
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
	owners  map[string]string // exe or config path -> package ("" = none)
	configs map[string]Config // path -> last result, reused while the file is unchanged

	authMu  sync.Mutex
	authPos *authPos // nil until loaded from stateDir

	auditState //nolint:unused // auditd read state; empty on FreeBSD, which has no auditd
}

func newProcHost(root string, pkgs pkgDB, j journal, stateDir string) *procHost {
	return &procHost{root: root, pkgs: pkgs, journal: j, stateDir: stateDir, now: time.Now,
		owners: map[string]string{}, configs: map[string]Config{}}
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
	case Listeners:
		ls, err := h.listeners(ctx)
		if err != nil {
			return Result{Status: StatusError, Reason: err.Error()}
		}
		return Result{Status: StatusOK, Data: ls, Hashed: true}
	case Configs:
		cs, err := h.configsCheck(ctx)
		if err != nil {
			return Result{Status: StatusError, Reason: err.Error()}
		}
		return Result{Status: StatusOK, Data: cs, Hashed: true}
	case Processes:
		ps, err := h.processes(ctx)
		if err != nil {
			return Result{Status: StatusError, Reason: err.Error()}
		}
		return Result{Status: StatusOK, Data: ps}
	default:
		return unsupported("not available in this agent version")
	}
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
	h.mu.Lock()
	h.owners[path] = pkg
	h.mu.Unlock()
	return pkg
}

func (h *procHost) configsCheck(ctx context.Context) ([]Config, error) {
	var paths []string
	for _, g := range configGlobs {
		matches, err := filepath.Glob(h.path(g))
		if err != nil {
			continue
		}
		for _, m := range matches {
			rel, err := filepath.Rel(h.root, m)
			if err != nil {
				continue
			}
			paths = append(paths, "/"+filepath.ToSlash(rel))
		}
	}
	slices.Sort(paths)
	paths = slices.Compact(paths)

	out := make([]Config, 0, len(paths))
	current := make(map[string]Config, len(paths))
	for _, p := range paths {
		if len(out) == maxConfigs {
			break
		}
		fi, err := os.Lstat(h.path(p))
		if err != nil || !fi.Mode().IsRegular() || fi.Size() > maxConfigLen {
			continue
		}
		sum, err := fileSHA256(h.path(p))
		if err != nil {
			continue
		}
		c := Config{Path: p, SHA256: sum, Mode: fmt.Sprintf("%04o", unixMode(fi.Mode())), Owner: fileOwner(fi)}
		h.mu.Lock()
		prev, had := h.configs[p]
		h.mu.Unlock()
		if had && prev.SHA256 == sum {
			c.Pkg, c.PkgChangedAt = prev.Pkg, prev.PkgChangedAt
		} else {
			// Content changed (or first look): ask the package manager whether a
			// package update explains it.
			c.Pkg = h.owner(ctx, p)
			if c.Pkg != "" && h.pkgs != nil {
				c.PkgChangedAt = h.pkgs.ChangedAt(ctx, c.Pkg)
			}
		}
		current[p] = c
		out = append(out, c)
	}
	h.mu.Lock()
	h.configs = current
	h.mu.Unlock()
	return out, nil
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

//go:build linux

package security

import (
	"context"
	"errors"
	"io"
	"io/fs"
	"os"
	"strconv"
	"strings"
)

// kernelModules lists loaded modules with their taint letters, plus the
// kernel's taint mask, so the server can see taint no listed module
// explains (a module that unlinked itself from the list). The boot id is
// sent hashed; it only scopes an accepted taint to one boot.
func (h *procHost) kernelModules(context.Context) Result {
	b, err := readProcLimited(h.path("/proc/modules"), maxModulesLen)
	if errors.Is(err, fs.ErrNotExist) {
		return Result{Status: StatusOK, Data: ModulesData{Modules: []Module{}, Absent: "this kernel has no loadable modules"}, Hashed: true}
	}
	if err != nil {
		return Result{Status: StatusError, Reason: err.Error()}
	}
	var d ModulesData
	d.Modules, d.Truncated = parseProcModules(string(b))
	if t, err := readProcLimited(h.path("/proc/sys/kernel/tainted"), 64); err == nil {
		if v, err := strconv.ParseUint(strings.TrimSpace(string(t)), 10, 64); err == nil {
			d.Tainted = &v
		}
	}
	if id, err := readProcLimited(h.path("/proc/sys/kernel/random/boot_id"), 64); err == nil {
		if s := strings.TrimSpace(string(id)); s != "" {
			d.Boot = sha256Hex([]byte(s))[:16]
		}
	}
	return Result{Status: StatusOK, Data: d, Hashed: true}
}

// readProcLimited reads at most limit bytes of a /proc file.
func readProcLimited(p string, limit int64) ([]byte, error) {
	f, err := os.Open(p)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	return io.ReadAll(io.LimitReader(f, limit))
}

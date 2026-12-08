//go:build !windows

package commands

import (
	"os"
	"path/filepath"
	"regexp"
	"time"
)

// restartHelperMaxAge: a helper older than this has finished or been killed.
const restartHelperMaxAge = 5 * time.Minute

var restartHelperName = regexp.MustCompile(`^restart-[0-9a-f]{16}\.sh$`)

// removeStaleRestartHelpers deletes restart helpers left in dir by earlier
// updates: agents before the remove-first scripts left one per update. Only
// regular files named like a helper and older than maxAge are removed, so a
// helper still running is left alone, and nothing is removed through a
// symlinked dir.
func removeStaleRestartHelpers(dir string, maxAge time.Duration, now time.Time) int {
	if info, err := os.Lstat(dir); err != nil || !info.IsDir() {
		return 0
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return 0
	}
	removed := 0
	for _, e := range entries {
		if !restartHelperName.MatchString(e.Name()) || !e.Type().IsRegular() {
			continue
		}
		info, err := e.Info()
		if err != nil || now.Sub(info.ModTime()) < maxAge {
			continue
		}
		if os.Remove(filepath.Join(dir, e.Name())) == nil {
			removed++
		}
	}
	return removed
}

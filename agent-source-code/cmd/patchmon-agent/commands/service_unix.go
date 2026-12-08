//go:build !windows
// +build !windows

package commands

import "time"

// isWindowsService returns false on non-Windows (stub for cross-platform use)
func isWindowsService() bool {
	return false
}

// runAsService on non-Windows just runs the service loop directly
func runAsService() error {
	// On Unix, we don't need Windows Service wrapper
	// Just run the service loop with no stop channel (runs forever)
	if n := removeStaleRestartHelpers(restartHelperDir, restartHelperMaxAge, time.Now()); n > 0 {
		logger.WithField("count", n).Info("Removed restart helper scripts left by earlier updates")
	}
	return runServiceLoop(nil)
}

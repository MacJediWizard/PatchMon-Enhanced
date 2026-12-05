package commands

import (
	"slices"
	"strings"
)

// complianceStatusSummary turns the startup availability check into an
// overall status and message. A "failed" component means the tool was not
// found or did not respond; no install ran, so the message must not claim one
// failed. Install outcomes are reported separately by runInstallScanner.
func complianceStatusSummary(components map[string]string) (status, message string) {
	var missing []string
	hasReady := false
	for name, s := range components {
		switch s {
		case "ready":
			hasReady = true
		case "failed":
			missing = append(missing, name)
		}
	}
	if len(missing) == 0 {
		return "ready", "Compliance tools ready"
	}
	slices.Sort(missing)
	message = "Not installed or not working: " + strings.Join(missing, ", ")
	if hasReady {
		return "partial", message
	}
	return "error", message
}

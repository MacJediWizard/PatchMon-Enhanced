//go:build linux

package security

// NewHost returns the collector for this operating system. stateDir is where
// log read positions are saved between agent restarts.
func NewHost(stateDir string) Host {
	h := newProcHost("/", systemPkgDB{root: "/"}, systemJournal{}, stateDir)
	h.auditctl = systemAuditctl
	return h
}

// unsupportedChecks is empty: Linux runs every check.
var unsupportedChecks = map[string]string{}

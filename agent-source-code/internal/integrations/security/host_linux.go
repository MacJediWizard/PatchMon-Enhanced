//go:build linux

package security

// NewHost returns the collector for this operating system. stateDir is where
// log read positions are saved between agent restarts.
func NewHost(stateDir string) Host {
	return newProcHost("/", systemPkgDB{root: "/"}, systemJournal{}, stateDir)
}

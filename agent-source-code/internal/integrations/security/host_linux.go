//go:build linux

package security

// NewHost returns the collector for this operating system. stateDir is where
// log read positions are saved between agent restarts.
func NewHost(stateDir string) Host {
	h := newProcHost("/", systemPkgDB{root: "/"}, systemJournal{}, stateDir)
	h.auditctl = systemAuditctl
	h.kernelJournal = systemKernelJournal{}
	return h
}

// setuidSystemRoots are checked every report, before setuidWritableRoots so
// junk in a world-writable folder cannot use up the report first.
var setuidSystemRoots = []setuidRoot{
	{"/bin", 1}, {"/sbin", 1}, {"/usr/bin", 1}, {"/usr/sbin", 1},
	{"/usr/local/bin", 1}, {"/usr/local/sbin", 1}, {"/usr/games", 1},
	{"/usr/lib", 3}, {"/usr/libexec", 3}, {"/usr/local/lib", 3}, {"/usr/local/libexec", 3},
}

var setuidWritableRoots = []setuidRoot{{"/tmp", 4}, {"/var/tmp", 4}, {"/dev/shm", 4}}

// unsupportedChecks is empty: Linux runs every check.
var unsupportedChecks = map[string]string{}

//go:build linux

package security

// NewHost returns the collector for this operating system.
func NewHost() Host {
	return newProcHost("/", systemPkgDB{root: "/"})
}

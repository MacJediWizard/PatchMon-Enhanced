//go:build freebsd

package security

// fileCaps: FreeBSD has no file capabilities.
func fileCaps(string) string { return "" }

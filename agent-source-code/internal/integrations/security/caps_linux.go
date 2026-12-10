//go:build linux

package security

import "golang.org/x/sys/unix"

// fileCaps reads and decodes p's security.capability xattr without
// following a symlink; "" when it has none.
func fileCaps(p string) string {
	buf := make([]byte, 64)
	n, err := unix.Lgetxattr(p, "security.capability", buf)
	if err != nil || n <= 0 {
		return ""
	}
	return decodeFileCaps(buf[:n])
}

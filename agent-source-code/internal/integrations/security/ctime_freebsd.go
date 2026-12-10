//go:build freebsd

package security

import (
	"os"
	"syscall"
)

// fileCtimeIno returns a file's change time in nanoseconds and its inode.
// ctime cannot be set back by touch -r and changes on chmod.
func fileCtimeIno(fi os.FileInfo) (ctimeNs int64, ino uint64) {
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		return st.Ctimespec.Sec*1e9 + st.Ctimespec.Nsec, st.Ino
	}
	return 0, 0
}

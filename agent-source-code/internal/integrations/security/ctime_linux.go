//go:build linux

package security

import (
	"os"
	"syscall"
)

// fileCtimeIno returns a file's change time in nanoseconds and its inode.
// ctime cannot be set back by touch -r and changes on chmod and setcap.
func fileCtimeIno(fi os.FileInfo) (ctimeNs int64, ino uint64) {
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		return int64(st.Ctim.Sec)*1e9 + int64(st.Ctim.Nsec), st.Ino
	}
	return 0, 0
}

//go:build freebsd

package security

import (
	"os"

	"golang.org/x/sys/unix"
)

// statFile reads a file's inode, birth time and size. UFS and ZFS both
// record a birth time; a zero one means the filesystem does not.
func statFile(path string) (fileID, error) {
	var st unix.Stat_t
	if err := unix.Stat(path, &st); err != nil {
		return fileID{}, &os.PathError{Op: "stat", Path: path, Err: err}
	}
	id := fileID{ino: st.Ino, size: st.Size}
	if st.Btim.Sec > 0 {
		id.born = st.Btim.Nano() // int64 on every arch; 32-bit FreeBSD has int32 fields
	}
	return id, nil
}

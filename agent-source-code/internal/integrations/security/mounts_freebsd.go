//go:build freebsd

package security

import "golang.org/x/sys/unix"

// mountList lists mounts with getfsstat.
func (h *procHost) mountList() []mountEntry {
	n, err := unix.Getfsstat(nil, unix.MNT_NOWAIT)
	if err != nil || n <= 0 {
		return nil
	}
	buf := make([]unix.Statfs_t, n+8)
	n, err = unix.Getfsstat(buf, unix.MNT_NOWAIT)
	if err != nil {
		return nil
	}
	ms := make([]mountEntry, 0, n)
	for _, st := range buf[:n] {
		ms = append(ms, mountEntry{
			point:  unix.ByteSliceToString(st.Mntonname[:]),
			fstype: unix.ByteSliceToString(st.Fstypename[:]),
			nosuid: st.Flags&unix.MNT_NOSUID != 0,
		})
	}
	return ms
}

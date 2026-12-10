package security

// File capability decoding. No build tag so its tests run on every OS.

import (
	"encoding/binary"
	"strings"
)

// capNames are the Linux capabilities by bit number.
var capNames = [...]string{
	"cap_chown", "cap_dac_override", "cap_dac_read_search", "cap_fowner", "cap_fsetid",
	"cap_kill", "cap_setgid", "cap_setuid", "cap_setpcap", "cap_linux_immutable",
	"cap_net_bind_service", "cap_net_broadcast", "cap_net_admin", "cap_net_raw", "cap_ipc_lock",
	"cap_ipc_owner", "cap_sys_module", "cap_sys_rawio", "cap_sys_chroot", "cap_sys_ptrace",
	"cap_sys_pacct", "cap_sys_admin", "cap_sys_boot", "cap_sys_nice", "cap_sys_resource",
	"cap_sys_time", "cap_sys_tty_config", "cap_mknod", "cap_lease", "cap_audit_write",
	"cap_audit_control", "cap_setfcap", "cap_mac_override", "cap_mac_admin", "cap_syslog",
	"cap_wake_alarm", "cap_block_suspend", "cap_audit_read", "cap_perfmon", "cap_bpf",
	"cap_checkpoint_restore",
}

const (
	vfsCapRevision2 = 0x02000000
	vfsCapRevision3 = 0x03000000
	vfsCapRevMask   = 0xff000000
	vfsCapEffective = 0x000001
)

// decodeFileCaps turns a security.capability xattr (vfs_cap_data v2 or v3)
// into text such as "cap_net_raw,cap_setuid+ep": the permitted and
// inheritable capabilities by name, then the flags. Bits with no known name
// are shown as cap_unknown. Anything unparsable, or no capability at all,
// is "".
func decodeFileCaps(b []byte) string {
	if len(b) < 4 {
		return ""
	}
	magic := binary.LittleEndian.Uint32(b)
	switch magic & vfsCapRevMask {
	case vfsCapRevision2:
		if len(b) != 20 {
			return ""
		}
	case vfsCapRevision3:
		if len(b) != 24 {
			return ""
		}
	default:
		return ""
	}
	var perm, inh uint64
	for i := range 2 {
		off := 4 + i*8
		perm |= uint64(binary.LittleEndian.Uint32(b[off:])) << (32 * i)
		inh |= uint64(binary.LittleEndian.Uint32(b[off+4:])) << (32 * i)
	}
	all := perm | inh
	if all == 0 {
		return ""
	}
	var names []string
	unknown := false
	for bit := range 64 {
		if all&(1<<bit) == 0 {
			continue
		}
		if bit < len(capNames) {
			names = append(names, capNames[bit])
		} else if !unknown {
			unknown = true
			names = append(names, "cap_unknown")
		}
	}
	flags := ""
	if magic&vfsCapEffective != 0 {
		flags += "e"
	}
	if inh != 0 {
		flags += "i"
	}
	if perm != 0 {
		flags += "p"
	}
	return strings.Join(names, ",") + "+" + flags
}

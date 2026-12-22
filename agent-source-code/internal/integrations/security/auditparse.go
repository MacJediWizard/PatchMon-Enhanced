package security

import (
	"path"
	"slices"
	"strings"
)

// Audit event helpers shared by the Linux (auditd) and FreeBSD (BSM)
// readers. It has no build tag, so its tests run on every OS. The audit.log
// text parsers are in auditfields_linux.go.

// auditOurKeys are the keys the Linux agent reads.
var auditOurKeys = []string{AuditKeyPrivesc, AuditKeySu, AuditKeyFile, AuditKeyPerm, AuditKeyTmpExec, AuditKeyPkg, AuditKeyPkgInfo}

// Audit architecture codes (the SYSCALL record's arch= field).
const (
	auditArchX8664   = "c000003e"
	auditArchAarch64 = "c00000b7"
)

// attrSyscalls are, per architecture, the system calls that change a
// file's mode, owner or extended attributes: the kernel's "attr" class
// (chmod, chown and the xattr family). Any other syscall on a watched file
// is a write.
var attrSyscalls = map[string]map[string]bool{
	auditArchX8664: setOf("90", "91", "92", "93", "94", // chmod fchmod chown fchown lchown
		"188", "189", "190", "197", "198", "199", // set/remove xattr
		"260", "268", "452", "463", "466"), // fchownat fchmodat fchmodat2 setxattrat removexattrat
	auditArchAarch64: setOf("5", "6", "7", "14", "15", "16", // set/remove xattr
		"52", "53", "54", "55", // fchmod fchmodat fchownat fchown
		"452", "463", "466"),
}

// attrSyscallNames are the same calls by name, as enriched logs write them
// (SYSCALL=fchmodat after the \x1d separator), on any architecture.
var attrSyscallNames = setOf("chmod", "fchmod", "fchmodat", "fchmodat2",
	"chown", "fchown", "lchown", "fchownat", "chown32", "fchown32", "lchown32",
	"setxattr", "lsetxattr", "fsetxattr", "setxattrat",
	"removexattr", "lremovexattr", "fremovexattr", "removexattrat")

func setOf(vals ...string) map[string]bool {
	m := make(map[string]bool, len(vals))
	for _, v := range vals {
		m[v] = true
	}
	return m
}

// syscallOp names what a syscall did to a file: OpAttr for the attr class,
// else OpWrite. arch and nr are the raw arch= and syscall= values; name is
// the enriched SYSCALL= name, "" when the log is not enriched.
func syscallOp(arch, nr, name string) string {
	if name != "" {
		if attrSyscallNames[name] {
			return OpAttr
		}
		return OpWrite
	}
	if attrSyscalls[strings.ToLower(arch)][nr] {
		return OpAttr
	}
	return OpWrite
}

// privescProgram names the privilege escalation program at p by its base
// name: "sudo" (sudo or sudoedit), "su", "pkexec", "doas", or "".
func privescProgram(p string) string {
	switch path.Base(p) {
	case "sudo", "sudoedit":
		return "sudo"
	case "su":
		return "su"
	case "pkexec":
		return "pkexec"
	case "doas":
		return "doas"
	}
	return ""
}

// add counts one successful run of the named program (see privescProgram).
// Count always grows; a program without its own field counts only there.
func (p *PrivescStats) add(prog string) {
	p.Count++
	switch prog {
	case "sudo":
		p.Sudo++
	case "su":
		p.Su++
	case "pkexec":
		p.Pkexec++
	case "doas":
		p.Doas++
	}
}

// ourKeys returns the PatchMon keys in an audit key field. Several keys are
// joined with \x01.
func ourKeys(v string) []string {
	var out []string
	for _, k := range strings.Split(v, "\x01") {
		if slices.Contains(auditOurKeys, k) {
			out = append(out, k)
		}
	}
	return out
}

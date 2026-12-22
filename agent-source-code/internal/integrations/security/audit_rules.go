package security

import (
	"strconv"
	"strings"
)

// Audit watch keys. The Linux agent reads only audit events tagged with
// these keys.
const (
	AuditKeyPrivesc = "pm_priv"    // sudo and pkexec runs (su too, in version 1 rules)
	AuditKeySu      = "pm_su"      // su runs
	AuditKeyFile    = "pm_file"    // writes and attribute changes to sensitive files
	AuditKeyPerm    = "pm_perm"    // mode, owner and xattr changes under system folders
	AuditKeyTmpExec = "pm_tmpexec" // programs run from temporary directories
	AuditKeyPkg     = "pm_pkg"     // package managers and the scripts they run
	AuditKeyPkgInfo = "pm_pkginfo" // writes to dpkg's maintainer scripts and file lists
)

// AuditRulesVersion is the version of AuditRules. It is in the rules file's
// header ("## PatchMon audit rules version N"); a rules file without one is
// version 1. The privesc and file_access payloads report the installed
// version, so the server can offer to update older rules.
const AuditRulesVersion = 4

// auditRulesVersionPrefix starts the header line that holds the version.
const auditRulesVersionPrefix = "## PatchMon audit rules version "

// auditPermDirs are the folders the pm_perm rules cover, in rule order.
// installAuditRules checks they exist: auditctl rejects a dir= rule on a
// missing folder, and that would stop the whole rule load.
var auditPermDirs = []string{"/etc", "/usr/bin", "/usr/sbin", "/usr/local/bin", "/boot"}

// AuditRulesFile is where the rule set is installed.
const AuditRulesFile = "/etc/audit/rules.d/patchmon.rules"

// AuditRules is PatchMon's fixed auditd rule set. Changing it means raising
// AuditRulesVersion and the header line together (a test checks). docs/security-audit-rules.md
// shows the same text (a test keeps them equal). Nothing else is ever
// installed: the server cannot send rules.
const AuditRules = `## PatchMon security watchdog: built-in audit rules.
## PatchMon audit rules version 4
## The PatchMon agent reads only events tagged with the pm_* keys below.

## Privilege escalation: each run of sudo, pkexec or su
-w /usr/bin/sudo -p x -k pm_priv
-w /usr/bin/pkexec -p x -k pm_priv
-w /usr/bin/su -p x -k pm_su

## Sensitive files: writes and permission or owner changes
-w /etc/passwd -p wa -k pm_file
-w /etc/shadow -p wa -k pm_file
-w /etc/group -p wa -k pm_file
-w /etc/gshadow -p wa -k pm_file
-w /etc/sudoers -p wa -k pm_file
-w /etc/sudoers.d -p wa -k pm_file
-w /etc/ssh/sshd_config -p wa -k pm_file
-w /etc/ld.so.preload -p wa -k pm_file
-w /etc/pam.d -p wa -k pm_file
-w /root/.ssh -p wa -k pm_file

## Permission, owner and extended attribute changes by logged-in users
## under the system config and program folders
-a always,exit -F dir=/etc -F perm=a -F auid>=1000 -F auid!=4294967295 -k pm_perm
-a always,exit -F dir=/usr/bin -F perm=a -F auid>=1000 -F auid!=4294967295 -k pm_perm
-a always,exit -F dir=/usr/sbin -F perm=a -F auid>=1000 -F auid!=4294967295 -k pm_perm
-a always,exit -F dir=/usr/local/bin -F perm=a -F auid>=1000 -F auid!=4294967295 -k pm_perm
-a always,exit -F dir=/boot -F perm=a -F auid>=1000 -F auid!=4294967295 -k pm_perm

## Programs run from temporary directories
-w /tmp -p x -k pm_tmpexec
-w /var/tmp -p x -k pm_tmpexec
-w /dev/shm -p x -k pm_tmpexec

## dpkg and the maintainer scripts and helpers it runs, so a Debian
## package update that rewrites PAM or sshd_config is told apart from a
## person doing it
-w /usr/bin/dpkg -p x -k pm_pkg
-w /var/lib/dpkg -p x -k pm_pkg
-w /usr/sbin/pam-auth-update -p x -k pm_pkg
-w /usr/bin/ucf -p x -k pm_pkg

## Writes to the maintainer scripts and file lists dpkg keeps in
## /var/lib/dpkg/info, so a script edited to run something else at the
## next update is seen (the folder above is watched, as it loads on hosts
## without dpkg)
-w /var/lib/dpkg -p wa -k pm_pkginfo
`

// auditRulesFileVersion reads the version from a rules file's text: the
// header's number, or 1 for PatchMon rules without a header.
func auditRulesFileVersion(text string) int {
	for _, line := range strings.Split(text, "\n") {
		if v, ok := strings.CutPrefix(strings.TrimSpace(line), auditRulesVersionPrefix); ok {
			if n, err := strconv.Atoi(strings.TrimSpace(v)); err == nil && n > 0 {
				return n
			}
		}
	}
	return 1
}

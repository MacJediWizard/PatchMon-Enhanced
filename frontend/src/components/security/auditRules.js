// The PatchMon audit rules, exactly as in docs/security-audit-rules.md and the
// agent. A test keeps this copy and the docs in step.
export const AUDIT_RULES = `## PatchMon security watchdog: built-in audit rules.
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
`;

export const AUDIT_RULES_PATH = "/etc/audit/rules.d/patchmon.rules";

// AUDIT_RULES_VERSION is the version in the rules' header, the newest the
// agent ships. An agent reports the version it finds loaded as
// latest.audit_rules_version; a lower number means the rules need updating.
export const AUDIT_RULES_VERSION = Number(
	AUDIT_RULES.match(/^## PatchMon audit rules version (\d+)$/m)?.[1] ?? 0,
);

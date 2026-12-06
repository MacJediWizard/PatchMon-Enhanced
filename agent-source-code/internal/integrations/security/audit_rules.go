package security

// Audit watch keys. The Linux agent reads only audit events tagged with
// these keys.
const (
	AuditKeyPrivesc = "pm_priv"
	AuditKeyFile    = "pm_file"
	AuditKeyTmpExec = "pm_tmpexec"
)

// AuditRulesFile is where the rule set is installed.
const AuditRulesFile = "/etc/audit/rules.d/patchmon.rules"

// AuditRules is PatchMon's fixed auditd rule set. docs/security-audit-rules.md
// shows the same text (a test keeps them equal). Nothing else is ever
// installed: the server cannot send rules.
const AuditRules = `## PatchMon security watchdog: built-in audit rules.
## The PatchMon agent reads only events tagged with the pm_* keys below.

## Privilege escalation: each run of sudo, su or pkexec
-w /usr/bin/sudo -p x -k pm_priv
-w /usr/bin/su -p x -k pm_priv
-w /usr/bin/pkexec -p x -k pm_priv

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

## Programs run from temporary directories
-w /tmp -p x -k pm_tmpexec
-w /var/tmp -p x -k pm_tmpexec
-w /dev/shm -p x -k pm_tmpexec
`

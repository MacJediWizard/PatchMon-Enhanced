// The PatchMon audit rules, exactly as in docs/security-audit-rules.md and the
// agent. A test keeps this copy and the docs in step.
export const AUDIT_RULES = `## PatchMon security watchdog: built-in audit rules.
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
`;

export const AUDIT_RULES_PATH = "/etc/audit/rules.d/patchmon.rules";

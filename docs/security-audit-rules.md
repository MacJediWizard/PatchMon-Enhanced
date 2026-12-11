# Security watchdog: audit rules

Three of the security checks read the Linux audit log, which auditd writes:

| Check | What it reports | Example |
|---|---|---|
| Privilege escalation (`privesc`) | How many times sudo, su, pkexec (and doas on FreeBSD) were run since the last report, in total and per program | "sudo was used 4 times, su once" |
| Sensitive file changes (`file_access`) | Which watched file changed, whether its content (`write`) or its mode, owner or extended attributes (`attr`) changed, which program changed it, and a coded name for the user. Also permission and owner changes by logged-in users anywhere under /etc, /usr/bin, /usr/sbin, /usr/local/bin and /boot | "/etc/shadow changed (write) by /usr/sbin/vipw, user_3fa1c2d9" |
| Programs run from temp folders (`tmp_exec`) | A program started from /tmp, /var/tmp or /dev/shm, with its sha256 when the file still exists | "/tmp/x/run.sh ran, sha256 9f2c..." |

auditd only records what its rules ask for. Without the PatchMon rules these
checks show **unavailable** with the reason, for example "auditd is not
running" or "the PatchMon audit rules are not loaded".

On FreeBSD the same three checks read the BSM audit trail that auditd writes
under /var/audit. They show **unavailable** until audit is set up. In
`/etc/security/audit_control` set:

```
flags:lo,ex,fw,fm
naflags:lo,ex,fw,fm
policy:cnt
```

then run `sysrc auditd_enable=YES && service auditd start`. Leave `argv` out
of `policy`, so command lines stay out of the trail. `naflags` matters:
daemons that never logged in are audited under it, so without it a
compromised daemon running a program from /tmp is not seen. A script started
through its `#!` line is recorded under its interpreter, so on FreeBSD
`tmp_exec` catches programs run from /tmp, not scripts. The Install audit
rules button works on Linux only; on FreeBSD set audit up by hand as above.

On Windows these three checks show **unsupported**. The other checks run on
FreeBSD and Windows too:

| Check | FreeBSD | Windows |
|---|---|---|
| Listening ports | yes (sockstat) | yes |
| Config file changes | yes (master.passwd, sudoers, sshd_config, rc.conf and more) | the hosts file only |
| Processes | yes, with open-file counts | yes, with handle counts of 10,000 or more |
| SSH login failures | yes (/var/log/auth.log) | yes (Security log events 4625, and 4624 logon types 3 and 10; needs SYSTEM or Event Log Readers) |
| Network connections | yes (sockstat) | yes |

## What the agent sends, and what it never sends

- It reads only events tagged with the keys `pm_priv`, `pm_su`, `pm_file`,
  `pm_perm` and `pm_tmpexec`. Everything else in the audit log is skipped.
- It never reads command arguments. The audit records that hold them
  (EXECVE and PROCTITLE) are skipped without being parsed, so a password
  typed on a command line never leaves the host.
- User names are replaced with a code such as `user_3fa1c2d9`. Each host has
  its own key for this, so the same person gets a different code on each
  host. Without a key the user is left out.
- The agent never changes the audit rules on its own. It installs them only
  when someone presses **Install auditd and rules** for that host (see below).

## Installing the rules

Requires auditd. The one-click install adds it for you; by hand it is
`apt install auditd` on Debian and Ubuntu, or `dnf install audit` on Fedora,
RHEL and similar.

There are two ways to install the rules. Both install exactly the same rules.

### One click from PatchMon

A user who can manage hosts can press **Install auditd and rules** on a host
whose security watchdog is on. The agent then:

1. Installs the auditd package if it is missing, with the host's own package
   manager: apt (`auditd`), dnf, yum, zypper, apk or pacman (`audit`). apt
   waits up to two minutes for a lock held by automatic updates, and refreshes
   its package lists once if they are too old to know the package. The install
   is given up to four minutes.
2. Enables auditd at boot and starts it (systemd, or OpenRC on Alpine).
3. Writes the rules below to `/etc/audit/rules.d/patchmon.rules`, loads them,
   and checks that all five keys are active.

PatchMon shows the result, for example "Audit rules installed and loaded" or
the package manager's own error. While the package installs, the button reads
"Installing…" and PatchMon keeps checking for up to six minutes.

- The rules are built into the agent. The server only says "install them" and
  cannot send different rules, so a compromised server cannot use this to
  change what auditd records.
- Every attempt, whether it worked or not, is written to the audit log with
  the user, the host and the result.
- The package commands are built into the agent too. The server sends only a
  yes/no flag, never a command or package name.
- If the host has none of the package managers above, the agent says so and
  changes nothing; install auditd by hand, then press the button again.
- If auditd is locked (immutable mode, `-e 2`), new rules cannot load until
  the host restarts. The agent says so instead of reporting success.
- Agents older than this feature do not answer; PatchMon then says the agent
  may need an update.
- API tokens cannot call it. A person has to press the button.

### By hand

Save the rules below as `/etc/audit/rules.d/patchmon.rules`, then load them:

```sh
sudo augenrules --load
sudo auditctl -l | grep pm_   # should list the PatchMon rules
```

The rules:

```
## PatchMon security watchdog: built-in audit rules.
## PatchMon audit rules version 2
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
```

Notes:

- On older systems su is `/bin/su`. If `/usr/bin/su` does not exist, change
  that line to the path `command -v su` shows.
- A watch on a file that does not exist yet (such as `/etc/ld.so.preload`) is
  fine as long as its folder exists. The watch starts working when the file
  is created.
- The `pm_perm` rules need every folder they name (/etc, /usr/bin, /usr/sbin,
  /usr/local/bin, /boot) to exist: auditctl rejects a rule on a missing
  folder. The one-click install checks this first and says which folder is
  missing.
- The `pm_perm` rules list no system calls on purpose: `-F perm=a` lets the
  kernel pick its attribute-change calls for each architecture (aarch64 has
  no `chmod` call, so a named list would fail to load there).
- To remove the rules, delete the file and run `sudo augenrules --load` again.

## Rules versions

The second header line holds the rules version. The agent reads it from the
installed file and reports it, so PatchMon can offer to update the rules
when a host runs older rules. A PatchMon rules file without the line is
version 1.

- Version 1: su was tagged `pm_priv`, and there were no `pm_perm` rules.
- Version 2: su has its own key, `pm_su`, so the privesc check can split
  the count by program, and the `pm_perm` rules record permission, owner and
  extended attribute changes by logged-in users (login uid 1000 and up)
  under the system config and program folders.

Hosts with version 1 rules keep working: su is still counted, and
permission changes outside the watched files are simply not reported until
the rules are updated.

These are the only rules PatchMon uses. The agent has the same text built in,
and a test keeps this page and the agent in step.

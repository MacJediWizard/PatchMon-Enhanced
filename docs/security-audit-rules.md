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
  `pm_perm`, `pm_tmpexec`, `pm_pkg` and `pm_pkginfo`. Everything else in the audit log is
  skipped.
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
   and checks that all six keys are active.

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
- The `pm_pkg` rules watch only dpkg and its helpers. On a host without
  them (Fedora, Arch, Alpine) they still load, because `/usr/bin`,
  `/usr/sbin` and `/var/lib` exist. `/var/lib/dpkg` is watched as a folder,
  so each maintainer script dpkg runs is logged.
- The `pm_pkginfo` rule logs writes under `/var/lib/dpkg`. The agent
  uses only those to `/var/lib/dpkg/info`, where dpkg keeps each
  package's maintainer scripts and file lists; apt's lock files and
  dpkg's status are skipped. dpkg's own writes (an install, an update, a
  removal) are expected; any other write is sent as a watched-file write
  (see below). The rule names `/var/lib/dpkg` rather than its `info`
  folder so it loads on hosts without dpkg, like the `pm_pkg` rules: a
  watch needs only the folder above it to exist.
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

- Version 3: the `pm_pkg` rules log each run of dpkg, of the maintainer
  scripts it runs from `/var/lib/dpkg`, and of pam-auth-update and ucf. The
  agent uses them to tell a Debian package update that rewrites a PAM file
  or sshd_config from a person doing it (see below).
- Version 4: the `pm_pkginfo` rule logs writes to the maintainer scripts
  and file lists under `/var/lib/dpkg/info`, so a script edited to run
  something else at the next update is seen, and its run is not taken as
  a package's.

Hosts with version 1 rules keep working: su is still counted, and
permission changes outside the watched files are simply not reported until
the rules are updated.

## Package updates that change PAM or sshd_config

A package update can rewrite files under `/etc/pam.d` or
`/etc/ssh/sshd_config`; on Debian, pam-auth-update does this each time
libpam-runtime is upgraded. PatchMon checks two things for such a change:
who wrote the file (the audit log), and what the file now holds (the
configs check). The first decides whether the write raises a
sensitive-file alert; the two together decide whether the change raises
config drift. `/etc/pam.d/common-*` belong to no package (pam-auth-update
makes them), so any change to their content raises config drift; the
audit chain only spares them the sensitive-file alert.

### Who wrote it

On Debian and Ubuntu, a write to PAM or sshd_config raises no
sensitive-file alert when the agent can show that dpkg or a dpkg
maintainer script made it:

- the audit log links the writer, or its parent, to a maintainer script
  (`/var/lib/dpkg/info/<package>.postinst` and the like) that dpkg ran, or
  to a program such a script ran, through the `pm_pkg` events, within 30 minutes; or
- the writer is still running, started before the write, and descends from
  such a script that is also still running; or
- the writer is `/usr/bin/dpkg` itself.

A new package's `preinst` runs from the control files dpkg unpacked to
`/var/lib/dpkg/tmp.ci`. The `tar` that unpacks them is not logged as
dpkg's, so root writing a script there cannot be told apart: those scripts
start no chain, and what they write alerts. Package updates write PAM from
`postinst`, which runs from `/var/lib/dpkg/info`.

Each step of that chain must have the parent it started with and the same
audit session. A running process that started after the logged one is
taken as a reused process id, not the same process. Start times are
compared against the boot time; if the system clock was stepped (by NTP,
say) or the host rebooted since the last read, the agent drops what it
knew about earlier scripts rather than match on shifted times. The same
goes for the temporary files package tools write next to sshd_config and
PAM files: exactly `.dpkg-new`, `.dpkg-old`, `.dpkg-dist`, `.dpkg-tmp`,
`.ucf-new`, `.ucf-old`, `.ucf-dist`, `.pam-new` and `.pam-old` (and the
rpm, pacman and apk names). Any other name next to sshd_config, such as
`sshd_config.bak`, counts as an ordinary write.

A dpkg write is only taken as an update if the package behind it is a
version an apt source offers (`apt-cache madison`):

- a maintainer script's writes count for the package the script belongs
  to, which the agent takes from the script's path when dpkg started the
  chain. A script that starts another package's script does not change
  it;
- dpkg's own writes count for the packages that own the file
  (`dpkg-query -S`, or ucf's registry for sshd_config);
- that package's installed version (`dpkg-query -W`) and every version of
  it in `/var/log/dpkg.log` and `dpkg.log.1` since its dpkg run started
  must be offered. A package with neither, purged and its log lines gone,
  is taken as local;
- a write with no package name, by dpkg to a file no package owns or by
  a script whose path carries none, needs every
  version dpkg installed, configured, removed, purged or ran triggers of
  since its run started to be offered, and at least one such line.

Anything else, such as a `.deb` installed with `dpkg -i`, or a log,
`dpkg-query` or `apt-cache` the agent cannot read, turns this off for that
read, and every dpkg write to a watched file alerts. A host with a dpkg
database (`/var/lib/dpkg/status`) but no `dpkg-query` on the PATH counts
as having installed a local package.

A maintainer script that something other than dpkg wrote (an edit, a
copy, a new file in `/var/lib/dpkg/info`) starts no chain when it runs: it
runs what was written, not what the package shipped. dpkg writing the
script again, as an upgrade or `--reinstall` does, ends that. The agent
keeps the edited scripts between reads and across restarts, up to 1024.
If more are edited, the oldest are dropped and every maintainer script is
taken as edited from then on, so no run proves a package update, until
the agent's `security-audit.json` state file is removed. The write
itself is sent as a watched-file write and raises a sensitive-file alert,
and a read with such a write proves no package update (see What it
holds).

Programs dpkg runs that are not maintainer scripts, such as
`--pre-invoke` and `--post-invoke` hooks, start no chain, as they run any
command they are given (unless the hook runs a maintainer script by its
path; see Limits).

Writes by pacman, apk and the FreeBSD `pkg` program, and by rpm, dnf, yum
and zypper, to PAM or sshd_config always alert: the agent cannot check
where their packages came from. Writes by pacman and apk to other files
you added to the watch list are left out when the program is at its
system path (`/usr/bin/pacman`, `/sbin/apk` or `/usr/sbin/apk`); a program
with the same name anywhere else alerts. rpm and the tools that run it,
and FreeBSD `pkg` and `pkg-static`, are never left out: they run package
code inside themselves (`rpm --eval` and rpm macros, `pkg`'s package Lua
scripts), which can write anything.

Any write to account files, sudoers, `/etc/ld.so.preload` or `/root/.ssh`
alerts, whoever made it, a maintainer script or the package program
itself included: a package can ship those files, so installing a crafted
package is a way to change them. A sudo update that replaces an unchanged
`/etc/sudoers` alerts for the same reason.

The agent sends at most 1000 groups of watched-file writes per read (one
group per file, program, user, operation and package flag, with a count).
Past that it keeps the groups that are not by a package first, so a
person's edit is not pushed out by a large upgrade. A read that was cut short is no proof
that only a package wrote a file.

### What it holds

The configs check records every change to PAM and sshd_config. When the
file's content changes, the agent also asks the package database whether
the new content is what the owning package shipped, from a trusted source:

- Debian and Ubuntu: the file's MD5 matches the one dpkg recorded for the
  conffile (or, for sshd_config, the one ucf recorded for the package
  ucf lists as its owner), and the installed version of that package is
  one an apt source offers.
- RHEL, Fedora, Rocky, SUSE: the file's digest matches the one in the rpm
  database, and the package's header is signed by a key imported into rpm
  (`rpm -q gpg-pubkey`).

A changed PAM file or sshd_config goes into the baseline without config
drift only when the package that owns it changed at that time and the
agent shows the package wrote it:

- on Debian and Ubuntu with the sensitive file changes check
  (`file_access`) on, the audit log in the same report shows only dpkg or
  a maintainer script wrote it. The content check is not enough here, as
  root can rewrite the records it trusts (see Limits). A read that failed,
  was cut short, followed a local package install or saw a write to
  `/var/lib/dpkg/info` by anything but dpkg proves nothing, and there is
  no fall back to the content check, so stopping auditd does not help. An
  agent too old to report the local package check is taken as having seen
  a local install;
- on RHEL, Fedora, Rocky and SUSE, the content checks out as above, with
  `file_access` on or off: the audit log cannot show rpm wrote a file
  (rpm runs package code inside itself, see above), so the signed digest is
  the proof there;
- with `file_access` off, or on an agent that cannot run it, the content
  checks out as above.

The agent reports which package database vouched for the file. A host
with dpkg (`dpkg-query`, or `/var/lib/dpkg/status`) is never checked
against rpm, so a Debian host cannot be moved to the rpm rule by hiding
dpkg. FreeBSD has no content check: a change to PAM or sshd_config there
always raises config drift.

Otherwise it raises config drift, which names the update but says it did
not prove the change. An edit after the update, even one line, fails the
content check.

`file_access` is not on by default, as it needs auditd. Turn it on (on
the host's Security tab, or for many hosts at once with **Bulk settings**)
to have package updates attributed from the audit log. On rpm-family
hosts an update that changes PAM or sshd_config still raises the
sensitive-file alert, as the audit log cannot show rpm wrote it, but no
config drift when the content checks out.

### Limits

- Root can make a trusted package run write what it wants: add a profile
  to `/usr/share/pam-configs` and reinstall libpam-runtime, or set a dpkg
  hook that runs a maintainer script by its path. Such a write passes the
  audit chain, so it raises no sensitive-file alert, and no config drift
  for a file a package owns; `/etc/pam.d/common-*` still raise config
  drift (below). The configs check lists the change in the host's history.
- Edited maintainer scripts are seen only through the `pm_pkginfo` audit
  events (version 4 rules). An edit made while auditing is off
  (`auditctl -e 0`, auditd stopped), or while the agent is down for more
  than 2 hours (it then resumes from the end of the log), leaves no mark,
  and a later run of the script is taken as a package update. The same
  gap applies to every audit-log check.
- The content check trusts the package database. Root can rewrite the
  checksums dpkg or ucf recorded, add a `[trusted=yes]` or local apt
  source, repack a `.deb` with the same version as one a source offers,
  import an rpm key, or copy a signature header. The file is then listed as
  a package's, and with `file_access` off it raises no config drift. The
  local package check trusts the same database and apt
  sources, and `dpkg.log` for writes with no package name.
- During an upgrade dpkg runs the old version's `prerm`. Only the new
  version is checked, as apt sources drop old versions, so a local package
  installed earlier can write through its `prerm` when an offered version
  replaces it.
- `/etc/pam.d/common-*` on Debian are written by pam-auth-update, not
  shipped by a package, so they never pass the content check and always
  raise config drift when their content changes; the audit chain spares
  them only the sensitive-file alert.
- A process id the system reuses is caught while the new process runs. If
  a process takes a finished script's process id and has ended before the
  agent reads the log, its children can pass as the script's. This needs
  root and the same audit session as the script.
- The configs check and the audit log are read one after the other. A
  package write that falls between the two reads raises config drift once
  for a real update (unless `file_access` is off and the content check
  passes). This errs on the side of an alert.
- Hosts on version 2 rules get no audit attribution until updated, so with
  `file_access` on a maintainer script's write to PAM or sshd_config
  raises config drift. Press **Install auditd and rules** on the host's
  Security tab to update them.
- Older agents send no content check and no package-script flag. With
  this server their hosts raise config drift each time an update changes
  PAM or sshd_config, and rpm-family hosts now get sensitive-file alerts
  for package writes to PAM and sshd_config. On Debian and Ubuntu the
  config drift stops once the agent is updated; the rpm alerts stay, as
  described above.

These are the only rules PatchMon uses. The agent has the same text built in,
and a test keeps this page and the agent in step.

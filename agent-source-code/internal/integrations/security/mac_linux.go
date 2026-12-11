//go:build linux

package security

import (
	"bufio"
	"context"
	"errors"
	"io/fs"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"
)

// The mac_denials check counts SELinux and AppArmor denials since the last
// accepted report. It reads auditd's log when auditd runs (denials go there
// then), else the kernel's messages in the journal. Its read position is
// its own (security-mac.json), so it never disturbs the audit checks.
const (
	macStateFile  = "security-mac.json"
	macMaxBytes   = 32 << 20 // audit.log bytes read per report
	macMaxEntries = 50000    // journal entries read per report
)

// Where the kernel reports the active LSM.
const (
	selinuxEnforceFile   = "/sys/fs/selinux/enforce"
	selinuxConfigFile    = "/etc/selinux/config"
	apparmorEnabledFile  = "/sys/module/apparmor/parameters/enabled"
	apparmorProfilesFile = "/sys/kernel/security/apparmor/profiles"
)

// kernelMatches select kernel messages (where denials land without
// auditd) and journald's own audit records. journalctl ORs them.
var kernelMatches = []string{"_TRANSPORT=kernel", "_TRANSPORT=audit"}

// kernelJournal reads kernel and audit messages from the systemd journal.
type kernelJournal interface {
	Available() bool
	// Tail returns the cursor of the newest matching entry, or "" when none.
	Tail(ctx context.Context) (string, error)
	// Read calls fn with the message of up to limit entries after cursor
	// (or, with no cursor, since the unix time since) and returns the last
	// entry's cursor.
	Read(ctx context.Context, cursor string, since int64, limit int, fn func(msg string)) (string, error)
}

// macPos is where the mac_denials check resumes.
type macPos struct {
	Source string `json:"source"` // "audit" or "journal"
	logPos
	Cursor  string    `json:"cursor,omitempty"`
	Since   int64     `json:"since,omitempty"`
	SavedAt time.Time `json:"saved_at"`
}

func (h *procHost) macDenials(ctx context.Context, env Env) Result {
	lsm, mode := h.activeLSM()
	src := ""
	logPath := h.auditLogPath()
	if h.auditdRunning() {
		if _, err := os.Stat(h.path(logPath)); err == nil {
			src = "audit"
		}
	}
	if src == "" && h.kernelJournal != nil && h.kernelJournal.Available() {
		src = "journal"
	}
	if src == "" {
		if lsm == lsmNone || mode == "disabled" {
			// Nothing enforces, so there is nothing to miss.
			return Result{Status: StatusOK, Data: newMACTally(env.Salt).stats(lsm, mode)}
		}
		return Result{Status: StatusUnavailable, Reason: lsm + " is active, but there is no log of its denials (auditd is not running and journald is not available)"}
	}

	h.macMu.Lock()
	if h.macPos == nil {
		var p macPos
		h.loadState(macStateFile, &p)
		h.macPos = &p
	}
	pos := *h.macPos
	h.macMu.Unlock()

	t := newMACTally(env.Salt)
	var next macPos
	var err error
	switch {
	case pos.Source != src || (src == "audit" && pos.Path != logPath) || h.now().Sub(pos.SavedAt) > authStaleAfter:
		// First run, a new source or a long pause: start from the end so
		// old denials are not reported as new.
		next, err = h.macEnd(ctx, src, logPath)
	case src == "audit":
		var lp logPos
		lp, err = h.readLog(pos.logPos, macMaxBytes, func(line string, _ int64, _ bool) { t.line(line) })
		next = macPos{Source: src, logPos: lp}
	default:
		var cursor string
		cursor, err = h.kernelJournal.Read(ctx, pos.Cursor, pos.Since, macMaxEntries, t.line)
		next = pos
		if cursor != "" {
			next.Cursor, next.Since = cursor, 0
		}
	}
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return Result{Status: StatusUnavailable, Reason: "the audit log " + logPath + " is gone"}
		}
		return Result{Status: StatusError, Reason: err.Error()}
	}
	return Result{Status: StatusOK, Data: t.stats(lsm, mode), Commit: func() error { return h.saveMACPos(next) }}
}

func (h *procHost) macEnd(ctx context.Context, src, logPath string) (macPos, error) {
	if src == "audit" {
		p, err := h.logEnd(logPath)
		return macPos{Source: src, logPos: p}, err
	}
	cursor, err := h.kernelJournal.Tail(ctx)
	if err != nil {
		return macPos{}, err
	}
	p := macPos{Source: src, Cursor: cursor}
	if cursor == "" {
		p.Since = h.now().Unix()
	}
	return p, nil
}

func (h *procHost) saveMACPos(p macPos) error {
	p.SavedAt = h.now().UTC()
	h.macMu.Lock()
	defer h.macMu.Unlock()
	h.macPos = &p
	return h.saveState(macStateFile, p)
}

// activeLSM names the mandatory access control in force and its mode.
// SELinux: enforcing or permissive from the kernel, or disabled by its
// config. AppArmor: enforcing when any profile enforces, complain when all
// loaded profiles only complain, "" when no profile is loaded (or they
// cannot be listed), disabled when the module is off.
func (h *procHost) activeLSM() (lsm, mode string) {
	if b, err := os.ReadFile(h.path(selinuxEnforceFile)); err == nil {
		if strings.TrimSpace(string(b)) == "1" {
			return lsmSELinux, "enforcing"
		}
		return lsmSELinux, "permissive"
	}
	if b, err := os.ReadFile(h.path(apparmorEnabledFile)); err == nil {
		if !strings.HasPrefix(strings.TrimSpace(string(b)), "Y") {
			return lsmAppArmor, "disabled"
		}
		return lsmAppArmor, h.apparmorMode()
	}
	if selinuxConfigDisabled(h.path(selinuxConfigFile)) {
		return lsmSELinux, "disabled"
	}
	return lsmNone, ""
}

// apparmorMode summarises the loaded profiles' modes.
func (h *procHost) apparmorMode() string {
	f, err := os.Open(h.path(apparmorProfilesFile))
	if err != nil {
		return ""
	}
	defer func() { _ = f.Close() }()
	var modes []string
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		// "/usr/sbin/cupsd (enforce)"
		line := strings.TrimSpace(sc.Text())
		if i := strings.LastIndexByte(line, '('); i >= 0 && strings.HasSuffix(line, ")") {
			modes = append(modes, line[i+1:len(line)-1])
		}
	}
	switch {
	case slices.Contains(modes, "enforce"):
		return "enforcing"
	case slices.Contains(modes, "complain"):
		return "complain"
	}
	return ""
}

// selinuxConfigDisabled reports whether /etc/selinux/config says
// SELINUX=disabled (SELinux is installed but off).
func selinuxConfigDisabled(p string) bool {
	f, err := os.Open(p)
	if err != nil {
		return false
	}
	defer func() { _ = f.Close() }()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		k, v, ok := strings.Cut(strings.TrimSpace(sc.Text()), "=")
		if ok && strings.TrimSpace(k) == "SELINUX" {
			return strings.EqualFold(strings.Trim(strings.TrimSpace(v), `"'`), "disabled")
		}
	}
	return false
}

// systemKernelJournal runs journalctl for kernel and audit messages.
type systemKernelJournal struct{}

func (systemKernelJournal) Available() bool { return systemJournal{}.Available() }

func (systemKernelJournal) Tail(ctx context.Context) (string, error) {
	cursor := ""
	err := runJournal(ctx, append([]string{"-n", "1"}, kernelMatches...), 1, func(e journalEntry) { cursor = e.cursor })
	return cursor, err
}

func (systemKernelJournal) Read(ctx context.Context, cursor string, since int64, limit int, fn func(msg string)) (string, error) {
	args := slices.Clone(kernelMatches)
	switch {
	case cursor != "":
		args = append(args, "--after-cursor="+cursor)
	case since > 0:
		args = append(args, "--since=@"+strconv.FormatInt(since, 10))
	}
	last := ""
	err := runJournal(ctx, args, limit, func(e journalEntry) {
		fn(e.msg)
		last = e.cursor
	})
	return last, err
}

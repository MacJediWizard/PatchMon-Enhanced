package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/PatchMon/PatchMon/server-source-code/internal/db"
	"github.com/PatchMon/PatchMon/server-source-code/internal/security"
	"github.com/jackc/pgx/v5"
)

// CollectorMacDenials is the SELinux/AppArmor denials check (Linux).
const CollectorMacDenials = "mac_denials"

const (
	maxSecurityMacDenials = 50
	// listenerMissingReports is how many listener reports in a row an
	// expected port must be absent before listener_missing opens.
	listenerMissingReports = 3
	maxSecurityExtraPaths  = 50
	maxExtraPathLen        = 1024
)

var (
	macLSMs  = map[string]bool{"apparmor": true, "selinux": true, "none": true}
	macModes = map[string]bool{"enforcing": true, "permissive": true, "complain": true, "disabled": true, "": true}
	fileOps  = map[string]bool{"": true, "write": true, "attr": true}
)

// secMacDenialsData is the mac_denials check: denials grouped by profile,
// operation and program since the last report. It carries no user names;
// exe and target have home folders aliased by the agent.
type secMacDenialsData struct {
	LSM       string         `json:"lsm"`
	Mode      string         `json:"mode"`
	Total     int            `json:"total"`
	Denials   []secMacDenial `json:"denials"`
	Truncated bool           `json:"truncated"`
}

type secMacDenial struct {
	LSM     string `json:"lsm"`
	Profile string `json:"profile"`
	Op      string `json:"op"`
	Class   string `json:"class"`
	Denied  string `json:"denied"`
	Comm    string `json:"comm"`
	Exe     string `json:"exe"`
	Target  string `json:"target"`
	Count   int    `json:"count"`
}

func validateMacDenials(d *secMacDenialsData) error {
	if !macLSMs[d.LSM] || !macModes[d.Mode] {
		return invalidf("collector mac_denials: unknown lsm or mode")
	}
	if d.Total < 0 || len(d.Denials) > maxSecurityMacDenials {
		return invalidf("collector mac_denials: too many entries or negative total")
	}
	for _, x := range d.Denials {
		if !macLSMs[x.LSM] || x.LSM == "none" || x.Count < 0 {
			return invalidf("collector mac_denials: bad denial")
		}
		if err := errors.Join(checkStr("denial profile", x.Profile), checkStr("denial op", x.Op), checkStr("denial class", x.Class),
			checkStr("denial denied", x.Denied), checkStr("denial comm", x.Comm), checkStr("denial exe", x.Exe),
			checkStr("denial target", x.Target)); err != nil {
			return err
		}
	}
	return nil
}

// macDenialKey is the baseline key of a denial group: lsm|profile|op|comm.
func macDenialKey(lsm, profile, op, comm string) string {
	return boundProcessKey(lsm + "|" + profile + "|" + op + "|" + comm)
}

// macDenialLabel is how a denial shows in the MAC_DENIALS factor.
func macDenialLabel(x secMacDenial) string {
	name := x.Comm
	if name == "" {
		name = "?"
	}
	return fmt.Sprintf("%s %s %s %s", x.LSM, x.Profile, x.Op, name)
}

// maxMacDenialTargets bounds the distinct targets listed in one mac_denial
// event's evidence.
const maxMacDenialTargets = 10

// checkMacDenials sorts the denial groups: a group seen before (or while the
// check learns) is known, a new one opens mac_denial. The agent groups on
// every field, so several rows can share a key (lsm|profile|op|comm): their
// counts are summed, the busiest row gives class, denied, exe and target,
// and the distinct targets are listed.
func checkMacDenials(hostID string, d *secMacDenialsData, learning bool, observe func(kind, key string, explained bool) bool,
	in *security.Input) (events []secEvent, clean bool) {
	type group struct {
		top     secMacDenial // the row with the highest count
		count   int
		targets []string
	}
	var order []string
	groups := map[string]*group{}
	for _, x := range d.Denials {
		key := macDenialKey(x.LSM, x.Profile, x.Op, x.Comm)
		g := groups[key]
		if g == nil {
			g = &group{top: x}
			groups[key] = g
			order = append(order, key)
		} else if x.Count > g.top.Count {
			g.top = x
		}
		g.count += x.Count
		if x.Target != "" && len(g.targets) < maxMacDenialTargets && !slices.Contains(g.targets, x.Target) {
			g.targets = append(g.targets, x.Target)
		}
	}
	clean = true
	for _, key := range order {
		g := groups[key]
		if !observe("mac_denial", key, learning) {
			continue
		}
		clean = false
		x := g.top
		in.MacDenials = append(in.MacDenials, macDenialLabel(x))
		ev := map[string]any{
			"lsm": x.LSM, "mode": d.Mode, "profile": x.Profile, "op": x.Op, "class": x.Class, "denied": x.Denied,
			"comm": x.Comm, "exe": x.Exe, "target": x.Target, "count": g.count,
		}
		if len(g.targets) > 1 {
			ev["targets"] = g.targets
		}
		events = append(events, secEvent{"mac_denial", "warning", "mac:" + hostID + ":" + key, ev})
	}
	return events, clean
}

// macDenialsNote is the remark shown for an ok check.
func macDenialsNote(d *secMacDenialsData) string {
	switch {
	case d.LSM == "none":
		return "no security module (SELinux or AppArmor) is active"
	case d.Truncated:
		return "more denial groups than one report holds; the rest were left out"
	}
	return ""
}

// validateFileHits checks file_access hits and perm changes.
func validateFileHits(field string, hits []secFileHit) error {
	if len(hits) > maxSecurityHits {
		return invalidf("collector file_access: too many %s", field)
	}
	for _, h := range hits {
		if err := errors.Join(checkPath(field+" path", h.Path), checkStr(field+" exe", h.Exe), checkStr(field+" user", h.User)); err != nil {
			return err
		}
		if !fileOps[h.Op] {
			return invalidf("collector file_access: op must be write or attr")
		}
		if h.Count < 0 {
			return invalidf("collector file_access: negative count")
		}
	}
	return nil
}

// pkgWriterPaths are package-manager programs that write only what the
// packages they install hold, so their own writes to watched files are
// package installs and updates, not someone editing the file. They match by
// full path, as any program can be named dpkg. Programs that run package
// code inside themselves are left out, as that code can write anything:
// rpm and the tools that run it in-process (dnf, yum, zypper, microdnf),
// through rpm --eval and Lua macros, and FreeBSD pkg and pkg-static,
// through package Lua scripts.
var pkgWriterPaths = map[string]bool{
	"/usr/bin/dpkg": true, "/bin/dpkg": true,
	"/usr/bin/pacman": true,
	"/sbin/apk":       true, "/usr/sbin/apk": true,
}

// dpkgWriterPaths are the pkgWriterPaths the agent can check: it reports
// local_pkgs when dpkg installed a package no apt source offers.
var dpkgWriterPaths = map[string]bool{"/usr/bin/dpkg": true, "/bin/dpkg": true}

// pkgAlwaysAlert reports whether a write to p alerts whoever made it, a
// package program included: account files, sudo, ld.so.preload and root's
// SSH keys, as a package can ship any of these, so dpkg -i of a crafted
// package is a way to change them; and dpkg's own records (the agent sends
// only the writes there that dpkg did not make), as an edited maintainer
// script runs at the next update.
func pkgAlwaysAlert(p string) bool {
	switch p {
	case "/etc/passwd", "/etc/shadow", "/etc/group", "/etc/gshadow", "/etc/sudoers", "/etc/ld.so.preload":
		return true
	}
	return strings.HasPrefix(p, "/etc/sudoers.d/") || p == "/etc/sudoers.d" ||
		strings.HasPrefix(p, "/root/.ssh/") || p == "/root/.ssh" ||
		strings.HasPrefix(p, "/var/lib/dpkg/")
}

// pkgScriptWrite reports whether a hit is a dpkg run, or a maintainer
// script it started, writing a file the configs check also watches: PAM
// and sshd_config. The agent sets pkg_op only from the audit exec chain
// from dpkg or /proc ancestry to a script it logged, never from timing.
func pkgScriptWrite(h secFileHit) bool {
	return pkgGuardedConfig(h.Path) && (h.PkgOp || dpkgWriterPaths[h.Exe])
}

// pkgExplainedWrite reports whether a file_access hit is a package update,
// so it raises no sensitive_file_change and is not scored. localPkgs is the
// agent's local_pkgs: dpkg installed, in this read, a package version no
// apt source offers, so a dpkg write may be a crafted package.
//
//   - Accounts, sudo, ld.so.preload and root's SSH keys: never.
//   - PAM and sshd_config: only dpkg or a maintainer script (pkgScriptWrite),
//     and only when no local package was installed. pacman, apk, pkg
//     and rpm writes to them alert, as their packages cannot be checked.
//   - Other watched files: pacman, apk or dpkg at its system path, dpkg
//     only when no local package was installed. rpm and FreeBSD pkg run
//     package code inside themselves, so their writes always alert.
func pkgExplainedWrite(h secFileHit, localPkgs bool) bool {
	switch {
	case pkgAlwaysAlert(h.Path):
		return false
	case pkgGuardedConfig(h.Path):
		return !localPkgs && pkgScriptWrite(h)
	}
	return pkgWriterPaths[h.Exe] && (!localPkgs || !dpkgWriterPaths[h.Exe])
}

// pkgTempSuffixes are the names package tools write next to a config before
// moving it into place (dpkg, ucf, pam-auth-update) or keep beside it (rpm,
// pacman, apk). A write to p plus one of these counts as a write to p.
var pkgTempSuffixes = []string{
	".dpkg-new", ".dpkg-old", ".dpkg-dist", ".dpkg-tmp",
	".ucf-new", ".ucf-old", ".ucf-dist",
	".pam-new", ".pam-old",
	".rpmnew", ".rpmsave", ".rpmorig",
	".pacnew", ".pacsave", ".apk-new",
}

// pkgTempOf returns the config a package tool's temporary file stands for
// (sshd_config.ucf-new -> sshd_config), and false for any other name.
func pkgTempOf(p string) (string, bool) {
	for _, s := range pkgTempSuffixes {
		if base, ok := strings.CutSuffix(p, s); ok && base != "" && !strings.HasSuffix(base, "/") {
			return base, true
		}
	}
	return "", false
}

// pkgGuardedConfig reports whether a path is one a package update is let
// to change without an alert only with proof: a PAM file, or sshd_config
// and the temporary files package tools write next to it
// (sshd_config.ucf-new, sshd_config.dpkg-new). Other names beside it, the
// sshd_config.d folder, and files in folders below /etc/pam.d (which PAM
// does not read; the agent does not verify them either) are not.
func pkgGuardedConfig(p string) bool {
	if base, ok := pkgTempOf(p); ok {
		p = base
	}
	name, ok := strings.CutPrefix(p, "/etc/pam.d/")
	return (ok && name != "" && !strings.Contains(name, "/")) || p == "/etc/ssh/sshd_config"
}

// localPkgs is the read's local_pkgs. An agent that leaves it out (one
// from before the field) does not check, so its dpkg writes prove nothing.
func (f secFileAccessData) localPkgs() bool { return f.LocalPkgs == nil || *f.LocalPkgs }

// pkgProven reports whether a package change to a PAM file or sshd_config
// is shown to be the package's: by the audit log when file_access is on
// (auditProof), else by the content check.
func pkgProven(verified, auditProof, auditExplains bool) bool {
	if auditProof {
		return auditExplains
	}
	return verified
}

// pkgConfigWrites records, per written path, whether dpkg or a maintainer
// script wrote it (pkg) and whether anything else did (other). It is the
// audit proof that a package update, not someone else, changed a PAM file
// or sshd_config.
type pkgConfigWrites map[string]struct{ pkg, other bool }

// newPkgConfigWrites builds the proof from one file_access read. A read
// that installed a local package, or that was cut short (some writes left
// out), proves nothing.
func newPkgConfigWrites(f secFileAccessData) pkgConfigWrites {
	if f.localPkgs() || f.Truncated {
		return nil
	}
	w := pkgConfigWrites{}
	for _, h := range f.Hits {
		if h.Op == "attr" || !pkgGuardedConfig(h.Path) {
			continue
		}
		e := w[h.Path]
		if pkgScriptWrite(h) {
			e.pkg = true
		} else {
			e.other = true
		}
		w[h.Path] = e
	}
	return w
}

// explains reports whether config path p was written by a package and by
// nothing else. Writes to a package tool's temporary name next to it
// (common-auth.pam-new, sshd_config.ucf-new) count for p; other names do
// not.
func (w pkgConfigWrites) explains(p string) bool {
	pkg := false
	for hp, e := range w {
		if base, ok := pkgTempOf(hp); hp != p && (!ok || base != p) {
			continue
		}
		if e.other {
			return false
		}
		pkg = pkg || e.pkg
	}
	return pkg
}

// sensitiveFileSample is how many paths one event names.
const sensitiveFileSample = 5

// sensitiveFileEvents opens one sensitive_file_change per program per
// report for writes to the pm_file watch list, so a run that touches many
// files raises one alert. The event names the most-changed path and a
// sample of the others. Package updates are left out (pkgExplainedWrite);
// the configs check lists those changes and takes them into the baseline
// only when the package explains them.
// perm_changes are not used here: they cover whole system folders, and
// config_perm_change already reports watched files whose mode or owner
// changed.
func sensitiveFileEvents(hostID string, hits []secFileHit, localPkgs bool) []secEvent {
	type group struct {
		ev    map[string]any
		paths []string
	}
	var order []string
	groups := map[string]*group{}
	for _, h := range hits {
		if pkgExplainedWrite(h, localPkgs) {
			continue
		}
		key := "sfc:" + hostID + ":" + boundProcessKey(h.Exe)
		g, ok := groups[key]
		if !ok {
			op := h.Op
			if op == "" {
				op = "write"
			}
			g = &group{ev: map[string]any{"path": h.Path, "exe": h.Exe, "user": h.User, "op": op, "count": 0}}
			groups[key] = g
			order = append(order, key)
		}
		g.ev["count"] = g.ev["count"].(int) + max(h.Count, 1)
		if h.Op == "attr" && h.Path == g.ev["path"] {
			g.ev["op"] = "attr"
		}
		if !slices.Contains(g.paths, h.Path) {
			g.paths = append(g.paths, h.Path)
		}
	}
	out := make([]secEvent, 0, len(order))
	for _, key := range order {
		g := groups[key]
		if len(g.paths) > 1 {
			g.ev["files"] = len(g.paths)
			g.ev["paths"] = g.paths[:min(len(g.paths), sensitiveFileSample)]
		}
		out = append(out, secEvent{"sensitive_file_change", "warning", key, g.ev})
	}
	return out
}

// fileAttr is a watched file's mode, owner and modified time, kept to tell a
// permission change from a content change.
type fileAttr struct {
	Path   string  `json:"path"`
	SHA256 string  `json:"sha256"`
	Mode   string  `json:"mode"`
	Owner  string  `json:"owner"`
	Mtime  *string `json:"mtime"` // UTC, no zone, for a TIMESTAMP column
	Pkg    string  `json:"pkg"`   // owning package, "" when none or unknown
	mtime  string  // RFC 3339 for evidence
}

// parseMtime reads an agent's RFC 3339 modified time. A missing or bad one
// is "not reported".
func parseMtime(v string) (stored, rfc string, ok bool) {
	if v == "" || len(v) > 64 {
		return "", "", false
	}
	t, err := time.Parse(time.RFC3339Nano, v)
	if err != nil {
		return "", "", false
	}
	t = t.UTC()
	return t.Format("2006-01-02T15:04:05.000"), t.Format(time.RFC3339), true
}

func newFileAttr(p, sha, mode, owner, mtime, pkg string) fileAttr {
	a := fileAttr{Path: p, SHA256: strings.ToLower(sha), Mode: mode, Owner: owner, Pkg: pkg}
	if d, rfc, ok := parseMtime(mtime); ok {
		a.Mtime, a.mtime = &d, rfc
	}
	return a
}

// checkPermChanges compares mode and owner with the last report: the same
// content with a new mode or owner opens config_perm_change. A file that
// became writable by everyone is flagged as a regression.
func checkPermChanges(hostID, kind string, prev map[string]db.ListHostSecurityFileAttrsRow, cur []fileAttr, in *security.Input) []secEvent {
	var out []secEvent
	for _, a := range cur {
		p, ok := prev[kind+"\x00"+a.Path]
		if !ok || a.SHA256 == "" || p.Sha256 != a.SHA256 {
			continue
		}
		modeChanged := a.Mode != "" && p.Mode != "" && a.Mode != p.Mode
		ownerChanged := a.Owner != "" && p.Owner != "" && a.Owner != p.Owner
		if !modeChanged && !ownerChanged {
			continue
		}
		in.PermChanges = append(in.PermChanges, a.Path)
		ev := map[string]any{"path": a.Path, "kind": kind, "mode_before": p.Mode, "mode": a.Mode, "owner_before": p.Owner,
			"owner": a.Owner, "world_writable": worldWritable(a.Mode) && !worldWritable(p.Mode)}
		if a.mtime != "" {
			ev["mtime"] = a.mtime
		}
		out = append(out, secEvent{"config_perm_change", "warning", "perm:" + hostID + ":" + kind + ":" + a.Path, ev})
	}
	return out
}

// syncFileAttrs stores the current attributes of one kind. A partial set
// (cut short by the agent) only updates; a full set also drops the rest.
func syncFileAttrs(ctx context.Context, q *db.Queries, hostID, kind string, cur []fileAttr, partial bool) error {
	paths := []string{}
	var rows []fileAttr
	seen := map[string]bool{}
	for _, a := range cur {
		if seen[a.Path] {
			continue
		}
		seen[a.Path] = true
		paths = append(paths, a.Path)
		rows = append(rows, a)
	}
	if !partial {
		if err := q.DeleteHostSecurityFileAttrsNotIn(ctx, db.DeleteHostSecurityFileAttrsNotInParams{HostID: hostID, Kind: kind, Paths: paths}); err != nil {
			return fmt.Errorf("DeleteHostSecurityFileAttrsNotIn: %w", err)
		}
	}
	if len(rows) == 0 {
		return nil
	}
	b, err := json.Marshal(rows)
	if err != nil {
		return err
	}
	if err := q.UpsertHostSecurityFileAttrs(ctx, db.UpsertHostSecurityFileAttrsParams{HostID: hostID, Kind: kind, Attrs: b}); err != nil {
		return fmt.Errorf("UpsertHostSecurityFileAttrs: %w", err)
	}
	return nil
}

// listenerKeyPort splits a numbered listener key ("tcp:22"). Program keys
// ("udp:ephemeral:chronyd") are not numbered.
func listenerKeyPort(key string) (proto string, port int, ok bool) {
	proto, p, found := strings.Cut(key, ":")
	if !found || (proto != "tcp" && proto != "udp") {
		return "", 0, false
	}
	n, err := strconv.Atoi(p)
	if err != nil || n < 1 || n > 65535 {
		return "", 0, false
	}
	return proto, n, true
}

// expectedListeners are the listener keys a report must show. A pinned key
// is always expected. An accepted key, or a learned one once calibration is
// over, is expected only while it is a fixed port (below the random range;
// a random port changes when its program restarts) and only if the last
// full report showed it or it is already being counted as missing. Keys of
// ports that went away before that (learned long ago and kept alive by
// unchanged reports) are not expected, so they raise nothing.
func expectedListeners(sources map[string]string, autoLearn bool, prevPresent map[string]bool, misses map[string]listenerMiss) map[string]bool {
	out := map[string]bool{}
	for key, src := range sources {
		_, port, ok := listenerKeyPort(key)
		if !ok {
			continue
		}
		recent := prevPresent[key] || misses[key].N > 0
		switch src {
		case "pinned":
			out[key] = true
		case "accepted":
			if port < security.EphemeralPortMin && recent {
				out[key] = true
			}
		case "learned":
			if !autoLearn && port < security.EphemeralPortMin && recent {
				out[key] = true
			}
		}
	}
	return out
}

// listenerMissResult is what one full listeners report did to the streaks.
type listenerMissResult struct {
	misses  map[string]listenerMiss
	events  []secEvent
	labels  []string
	resolve []string // condition keys of listener_missing events to close
}

// checkListenerMisses counts, per expected key, the reports in a row it was
// absent. At listenerMissingReports the event opens; it closes when the
// port is back. prevProc names the program last seen on each key.
func checkListenerMisses(hostID string, expected, present map[string]bool, misses map[string]listenerMiss, prevProc map[string]string) listenerMissResult {
	r := listenerMissResult{misses: map[string]listenerMiss{}}
	for _, key := range slices.Sorted(maps.Keys(expected)) {
		if present[key] {
			if misses[key].N >= listenerMissingReports {
				r.resolve = append(r.resolve, "lmiss:"+hostID+":"+key)
			}
			continue
		}
		m := misses[key]
		m.N = min(m.N+1, 1<<20)
		if m.Proc == "" {
			m.Proc = prevProc[key]
		}
		r.misses[key] = m
		n, proc := m.N, m.Proc
		if n < listenerMissingReports {
			continue
		}
		proto, port, _ := listenerKeyPort(key)
		label := fmt.Sprintf("%s/%d", proto, port)
		if proc != "" {
			label += " " + proc
		}
		r.labels = append(r.labels, label)
		r.events = append(r.events, secEvent{"listener_missing", "warning", "lmiss:" + hostID + ":" + key,
			map[string]any{"key": key, "proto": proto, "port": port, "proc": proc, "misses": n}})
	}
	return r
}

// parseListenerMisses reads host_security_state.listener_misses.
func parseListenerMisses(raw []byte) map[string]listenerMiss {
	out := map[string]listenerMiss{}
	if len(raw) > 0 {
		_ = json.Unmarshal(raw, &out)
	}
	return out
}

// listenerMiss is one expected port's streak of reports without it, and the
// program last seen on it (the listener rows are replaced on the first miss).
type listenerMiss struct {
	N    int    `json:"n"`
	Proc string `json:"proc,omitempty"`
}

// ValidateExtraPaths checks admin-chosen watch paths: absolute, clean, under
// /etc, /opt, /srv, /usr/local/etc or /var/www, no "..", no control
// characters, a glob only in the last part (and no "**"), at most 50. It
// returns them sorted without duplicates. The agent applies the same rules
// (validExtraPath) and silently skips a path that fails them, so the two
// must agree.
func ValidateExtraPaths(paths []string) ([]string, error) {
	roots := []string{"/etc/", "/opt/", "/srv/", "/usr/local/etc/", "/var/www/"}
	seen := map[string]bool{}
	out := []string{}
	for _, raw := range paths {
		p := strings.TrimSpace(raw)
		if p == "" {
			return nil, invalidf("a path is empty")
		}
		if len(p) > maxExtraPathLen || strings.ContainsFunc(p, func(r rune) bool { return r < 0x20 || r == 0x7f || r == '\\' }) {
			return nil, invalidf("%q is too long or has a character that is not allowed", p)
		}
		if !strings.HasPrefix(p, "/") {
			return nil, invalidf("%q must be an absolute path", p)
		}
		if slices.Contains(strings.Split(p, "/"), "..") {
			return nil, invalidf("%q must not contain ..", p)
		}
		if path.Clean(p) != p {
			return nil, invalidf("%q is not a clean path (no //, /./ or trailing /)", p)
		}
		if !slices.ContainsFunc(roots, func(r string) bool { return strings.HasPrefix(p, r) }) {
			return nil, invalidf("%q must be under /etc, /opt, /srv, /usr/local/etc or /var/www", p)
		}
		dir, base := path.Split(p)
		if strings.ContainsAny(dir, "*?[]") {
			return nil, invalidf("%q: a wildcard is allowed only in the file name", p)
		}
		if strings.ContainsAny(base, "*?[]") {
			if strings.Contains(base, "**") {
				return nil, invalidf("%q: ** is not supported; use one * per file name", p)
			}
			if _, err := path.Match(base, ""); err != nil {
				return nil, invalidf("%q: bad wildcard pattern", p)
			}
		}
		if !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	if len(out) > maxSecurityExtraPaths {
		return nil, invalidf("at most %d paths", maxSecurityExtraPaths)
	}
	slices.Sort(out)
	return out, nil
}

func parsePathList(raw []byte) []string {
	out := []string{}
	if len(raw) > 0 {
		_ = json.Unmarshal(raw, &out)
	}
	return out
}

// agentExtraPaths is the list the agent gets: MergeExtraPaths of the host's
// and the global paths.
func agentExtraPaths(ctx context.Context, q *db.Queries, hostID string) ([]string, error) {
	global, err := q.GetSecurityExtraConfigPaths(ctx)
	if err != nil {
		return nil, err
	}
	host, err := q.GetHostSecurityExtraPaths(ctx, hostID)
	if err != nil {
		return nil, err
	}
	out, _ := MergeExtraPaths(parsePathList(host), parsePathList(global))
	return out, nil
}

// MergeExtraPaths merges a host's own extra paths with the global ones, host
// paths first, re-checking each (a stored entry that no longer passes is
// left out). The agent keeps at most 50, so the merge stops there: dropped
// lists the global paths that did not fit, in order. effective is sorted.
func MergeExtraPaths(host, global []string) (effective, dropped []string) {
	effective, dropped = []string{}, []string{}
	for _, p := range append(slices.Clone(host), global...) {
		v, err := ValidateExtraPaths([]string{p})
		if err != nil || slices.Contains(effective, v[0]) {
			continue
		}
		if len(effective) == maxSecurityExtraPaths {
			if !slices.Contains(dropped, v[0]) {
				dropped = append(dropped, v[0])
			}
			continue
		}
		effective = append(effective, v[0])
	}
	slices.Sort(effective)
	return effective, dropped
}

// GlobalExtraPaths returns the fleet-wide extra watch paths.
func (s *SecurityStore) GlobalExtraPaths(ctx context.Context) ([]string, error) {
	raw, err := s.db.DB(ctx).Queries.GetSecurityExtraConfigPaths(ctx)
	if err != nil {
		return nil, err
	}
	return parsePathList(raw), nil
}

// ErrNoSettingsRow means the settings row does not exist yet.
var ErrNoSettingsRow = errors.New("settings are not initialised")

// SetGlobalExtraPaths validates and saves the fleet-wide extra watch paths.
func (s *SecurityStore) SetGlobalExtraPaths(ctx context.Context, paths []string) ([]string, error) {
	clean, err := ValidateExtraPaths(paths)
	if err != nil {
		return nil, err
	}
	b, err := json.Marshal(clean)
	if err != nil {
		return nil, err
	}
	n, err := s.db.DB(ctx).Queries.SetSecurityExtraConfigPaths(ctx, b)
	if err != nil {
		return nil, err
	}
	if n == 0 {
		return nil, ErrNoSettingsRow
	}
	return clean, nil
}

// HostExtraPaths returns a host's own extra watch paths. It returns
// pgx.ErrNoRows when the host does not exist.
func (s *SecurityStore) HostExtraPaths(ctx context.Context, hostID string) ([]string, error) {
	raw, err := s.db.DB(ctx).Queries.GetHostSecurityExtraPaths(ctx, hostID)
	if err != nil {
		return nil, err
	}
	return parsePathList(raw), nil
}

// SetHostExtraPaths validates and saves a host's own extra watch paths.
func (s *SecurityStore) SetHostExtraPaths(ctx context.Context, hostID string, paths []string) ([]string, error) {
	clean, err := ValidateExtraPaths(paths)
	if err != nil {
		return nil, err
	}
	b, err := json.Marshal(clean)
	if err != nil {
		return nil, err
	}
	n, err := s.db.DB(ctx).Queries.SetHostSecurityExtraPaths(ctx, db.SetHostSecurityExtraPathsParams{Paths: b, ID: hostID})
	if err != nil {
		return nil, err
	}
	if n == 0 {
		return nil, ErrSecurityNotFound
	}
	return clean, nil
}

// SecurityFileView is one watched file's last known attributes and where it
// stands against the baseline.
type SecurityFileView struct {
	Kind      string     `json:"kind"` // config or unit
	Path      string     `json:"path"`
	SHA256    string     `json:"sha256"`
	Mode      string     `json:"mode"`
	Owner     string     `json:"owner"`
	Pkg       string     `json:"pkg"`   // "" when no package owns it or the agent has not said yet
	Mtime     *time.Time `json:"mtime"` // nil when the agent does not send it
	UpdatedAt time.Time  `json:"updated_at"`
	// State is one of the FileState* values.
	State string `json:"state"`
	// EventID is the open event behind a world_writable, changed or
	// perm_changed state, when there is one.
	EventID string `json:"event_id,omitempty"`
}

// The states of a watched file, most urgent first.
const (
	FileStateWorldWritable = "world_writable" // anyone on the host can edit it
	FileStateChanged       = "changed"        // an open config_drift or unit_change
	FileStatePermChanged   = "perm_changed"   // an open config_perm_change
	FileStatePinned        = "pinned"
	FileStateAccepted      = "accepted"
	FileStateLearned       = "learned"
	FileStateNew           = "new" // not in the baseline yet
)

// fileStateEventTypes are the open events that set a file's state.
var fileStateEventTypes = []string{"config_world_writable", "config_drift", "unit_change", "config_perm_change"}

// fileEvents are the ids of a file's open events, by what they mean.
type fileEvents struct{ worldWritable, changed, permChanged string }

// fileEventKey indexes fileEvents by kind and path.
func fileEventKey(kind, path string) string { return kind + "\x00" + path }

// openFileEvents indexes the open file events by the kind and path in their
// evidence (unit_change condition keys are hashed, so the key cannot be
// used). Rows come oldest first, so the newest event of a kind wins.
func openFileEvents(rows []db.ListOpenHostSecurityEventsOfTypesRow) map[string]fileEvents {
	out := map[string]fileEvents{}
	for _, r := range rows {
		var ev struct {
			Path string `json:"path"`
			Kind string `json:"kind"`
		}
		if json.Unmarshal(r.Evidence, &ev) != nil || ev.Path == "" {
			continue
		}
		kind := "config"
		if r.Type == "unit_change" || (r.Type == "config_perm_change" && ev.Kind == "unit") {
			kind = "unit"
		}
		k := fileEventKey(kind, ev.Path)
		f := out[k]
		switch r.Type {
		case "config_world_writable":
			f.worldWritable = r.ID
		case "config_drift", "unit_change":
			f.changed = r.ID
		case "config_perm_change":
			f.permChanged = r.ID
		}
		out[k] = f
	}
	return out
}

// fileState says where one watched file stands. A file anyone can edit is
// the worst state whatever the baseline says, and is read from the stored
// mode (units that anyone can edit open no event of their own). Then an open
// content change, then a permission change, then the baseline source of the
// file's current content. keys maps baseline keys of the file's kind to
// their source; a unit's key is bounded the way ingest stores it.
func fileState(kind, path, sha, mode string, keys map[string]string, open fileEvents) (state, eventID string) {
	switch {
	case worldWritable(mode):
		return FileStateWorldWritable, open.worldWritable
	case open.changed != "":
		return FileStateChanged, open.changed
	case open.permChanged != "":
		return FileStatePermChanged, open.permChanged
	}
	key := path + "@" + sha
	if kind == "unit" {
		key = boundProcessKey(key)
	}
	switch keys[key] {
	case "pinned":
		return FileStatePinned, ""
	case "accepted":
		return FileStateAccepted, ""
	case "learned":
		return FileStateLearned, ""
	}
	return FileStateNew, ""
}

// Files lists the host's watched config files and units with mode, owner,
// package and modified time, and each one's state.
func (s *SecurityStore) Files(ctx context.Context, hostID string) ([]SecurityFileView, error) {
	q := s.db.DB(ctx).Queries
	rows, err := q.ListHostSecurityFileAttrs(ctx, hostID)
	if err != nil {
		return nil, err
	}
	keyRows, err := q.ListHostSecurityBaselineKeys(ctx, hostID)
	if err != nil {
		return nil, err
	}
	keys := map[string]map[string]string{"config": {}, "unit": {}}
	for _, k := range keyRows {
		if m, ok := keys[k.Kind]; ok {
			m[k.Key] = k.Source
		}
	}
	evRows, err := q.ListOpenHostSecurityEventsOfTypes(ctx, db.ListOpenHostSecurityEventsOfTypesParams{HostID: hostID, Types: fileStateEventTypes})
	if err != nil {
		return nil, err
	}
	open := openFileEvents(evRows)
	out := make([]SecurityFileView, 0, len(rows))
	for _, r := range rows {
		state, eventID := fileState(r.Kind, r.Path, r.Sha256, r.Mode, keys[r.Kind], open[fileEventKey(r.Kind, r.Path)])
		out = append(out, SecurityFileView{Kind: r.Kind, Path: r.Path, SHA256: r.Sha256, Mode: r.Mode, Owner: r.Owner, Pkg: r.Pkg,
			Mtime: pgTimePtr(r.Mtime), UpdatedAt: r.UpdatedAt.Time, State: state, EventID: eventID})
	}
	return out, nil
}

// StopExpectingListener forgets the port of a listener_missing event, so it
// is no longer expected, and closes the event.
func (s *SecurityStore) StopExpectingListener(ctx context.Context, hostID, eventID string) (string, error) {
	var key string
	err := s.inHostTx(ctx, hostID, func(q *db.Queries) error {
		ev, err := q.GetHostSecurityEvent(ctx, db.GetHostSecurityEventParams{ID: eventID, HostID: hostID})
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrSecurityNotFound
			}
			return err
		}
		k, ok := strings.CutPrefix(ev.ConditionKey, "lmiss:"+hostID+":")
		if ev.Type != "listener_missing" || !ok {
			return ErrSecurityNotAcceptable
		}
		if _, _, ok := listenerKeyPort(k); !ok {
			return ErrSecurityNotAcceptable
		}
		key = k
		if _, err := q.DeleteHostSecurityBaselineKey(ctx, db.DeleteHostSecurityBaselineKeyParams{HostID: hostID, Kind: "listener", Key: k}); err != nil {
			return err
		}
		if err := q.ClearHostSecurityAcceptedHash(ctx, db.ClearHostSecurityAcceptedHashParams{HostID: hostID, Collector: CollectorListeners}); err != nil {
			return err
		}
		_, err = q.ResolveHostSecurityEvent(ctx, db.ResolveHostSecurityEventParams{HostID: hostID, ConditionKey: ev.ConditionKey})
		return err
	})
	return key, err
}

// listenerMisses runs checkListenerMisses against the listeners the last
// full report stored, read before this report replaces them: they decide
// which keys are expected and name the program last seen on a missing port.
func listenerMisses(ctx context.Context, q *db.Queries, hostID string, sources map[string]string, autoLearn bool,
	present map[string]bool, misses map[string]listenerMiss) (listenerMissResult, error) {
	rows, err := q.ListHostSecurityListeners(ctx, hostID)
	if err != nil {
		return listenerMissResult{}, err
	}
	prevPresent := map[string]bool{}
	prevProc := map[string]string{}
	for _, r := range rows {
		key := fmt.Sprintf("%s:%d", r.Proto, r.Port)
		prevPresent[key] = true
		if prevProc[key] == "" {
			prevProc[key] = r.Proc
		}
	}
	expected := expectedListeners(sources, autoLearn, prevPresent, misses)
	return checkListenerMisses(hostID, expected, present, misses, prevProc), nil
}

// unitPermChanges checks and stores the systemd units' mode and owner.
func unitPermChanges(ctx context.Context, q *db.Queries, hostID string, data json.RawMessage, learning bool,
	loadAttrs func() (map[string]db.ListHostSecurityFileAttrsRow, error), in *security.Input) ([]secEvent, error) {
	var d secUnitsData
	if err := decode(CollectorSystemdUnits, data, &d); err != nil {
		return nil, err
	}
	attrs := make([]fileAttr, 0, len(d.Units))
	for _, u := range d.Units {
		attrs = append(attrs, newFileAttr(u.Path, u.SHA256, u.Mode, u.Owner, "", u.Pkg))
	}
	prev, err := loadAttrs()
	if err != nil {
		return nil, err
	}
	var events []secEvent
	if !learning {
		events = checkPermChanges(hostID, "unit", prev, attrs, in)
	}
	return events, syncFileAttrs(ctx, q, hostID, "unit", attrs, d.Truncated)
}

// coreConfigGlobs are the files each OS's agent watched before the watch
// list grew. A path here that the host never reported before is a new
// file, such as a dropped sudoers.d or cron.d entry, so it is always drift.
// The lists are per OS: /etc/pam.d/su was core on FreeBSD, but a Linux
// agent first reports it only after the upgrade, as an old file.
var (
	linuxCoreConfigGlobs = []string{
		"/etc/passwd", "/etc/shadow", "/etc/group", "/etc/gshadow",
		"/etc/sudoers", "/etc/sudoers.d/*",
		"/etc/ssh/sshd_config", "/etc/ssh/sshd_config.d/*",
		"/etc/hosts", "/etc/resolv.conf", "/etc/ld.so.preload",
		"/etc/crontab", "/etc/cron.d/*", "/var/spool/cron/crontabs/*", "/var/spool/cron/*",
		"/etc/pam.d/sshd", "/etc/pam.d/sudo", "/etc/pam.d/common-auth", "/etc/pam.d/system-auth",
	}
	freebsdCoreConfigGlobs = []string{
		"/etc/master.passwd", "/etc/passwd", "/etc/group",
		"/usr/local/etc/sudoers", "/usr/local/etc/sudoers.d/*", "/usr/local/etc/doas.conf",
		"/etc/ssh/sshd_config", "/etc/ssh/sshd_config.d/*",
		"/etc/hosts", "/etc/resolv.conf",
		"/etc/crontab", "/etc/cron.d/*", "/usr/local/etc/cron.d/*", "/var/cron/tabs/*",
		"/etc/pam.d/sshd", "/etc/pam.d/su", "/etc/pam.d/system", "/etc/pam.d/login",
		"/etc/login.conf", "/etc/rc.conf",
	}
)

// coreConfigGlobsFor returns the core list for a host's os_type. The
// FreeBSD agent runs on FreeBSD and pfSense; every other non-Windows host
// runs the Linux agent.
func coreConfigGlobsFor(osType string) []string {
	switch strings.ToLower(osType) {
	case "freebsd", "pfsense":
		return freebsdCoreConfigGlobs
	default:
		return linuxCoreConfigGlobs
	}
}

func coreConfigPath(p, osType string) bool {
	// The Windows agent watches only the hosts file, on whichever drive.
	if strings.HasSuffix(strings.ToLower(p), "/windows/system32/drivers/etc/hosts") {
		return true
	}
	return slices.ContainsFunc(coreConfigGlobsFor(osType), func(g string) bool {
		ok, _ := path.Match(g, p)
		return ok
	})
}

// firstSightLearn reports whether a config path the host has never
// reported should be learned without drift. A newer agent or an added
// extra path starts watching files that were always there, so their first
// report is not a change. It is drift still for a core path, and for a new
// file next to a non-core path the host already baselined (a new pam.d or
// conf.d entry after the first report).
func firstSightLearn(p, osType string, seen map[string]time.Time, prevAttrs map[string]bool) bool {
	if _, ok := seen[p]; ok || prevAttrs[p] || coreConfigPath(p, osType) {
		return false
	}
	dir := path.Dir(p)
	for q := range seen {
		if path.Dir(q) == dir && !coreConfigPath(q, osType) {
			return false
		}
	}
	for q := range prevAttrs {
		if path.Dir(q) == dir && !coreConfigPath(q, osType) {
			return false
		}
	}
	return true
}

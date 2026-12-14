package store

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/PatchMon/PatchMon/server-source-code/internal/db"
	"github.com/PatchMon/PatchMon/server-source-code/internal/security"
)

// Persistence checks: SSH login keys, systemd units, kernel modules and
// privileged programs. Each learns its own baseline kind for its first
// reports (keyLearnCollectors), so turning one on late does not alert on
// everything already on the host.
const (
	CollectorSSHKeys       = "ssh_keys"
	CollectorSystemdUnits  = "systemd_units"
	CollectorKernelModules = "kernel_modules"
	CollectorSetuid        = "setuid"

	maxSecuritySSHKeyFiles    = 2000
	maxSecuritySSHKeysPerFile = 200
	maxSecuritySSHKeysTotal   = 5000
	maxSecurityUnits          = 3000
	maxSecurityModules        = 2000
	maxSecuritySetuid         = 1000
	maxSetuidFixedRoots       = 64

	// maxPersistEvents and maxPersistNotes bound what one collector opens in
	// one report. Items past the cap still score and still hold the hash,
	// so they surface as earlier events are accepted.
	maxPersistEvents = 20
	maxPersistNotes  = 20

	persistTruncatedReason = "hit its size limit; part of the host was not checked"
	sshKeysCommandReason   = "sshd also takes keys from AuthorizedKeysCommand, which this check cannot see"
)

// keyLearnCollectors learn per collector: a check is learning for its first
// security.WelfordSamples+1 counted reports, whatever the host's phase.
var keyLearnCollectors = map[string]bool{
	CollectorSSHKeys: true, CollectorSystemdUnits: true, CollectorKernelModules: true, CollectorSetuid: true,
	CollectorMacDenials: true,
}

// persistMetrics are the count metrics of the persistence checks.
var persistMetrics = map[string]string{
	CollectorSSHKeys: "ssh_key_count", CollectorSystemdUnits: "unit_count", CollectorKernelModules: "module_count", CollectorSetuid: "setuid_count",
}

// seenCollectors get a "seen:<name>" counter: the persistence checks for
// their learning window, and configs for a "last confirmed" time.
var seenCollectors = map[string]bool{
	CollectorSSHKeys: true, CollectorSystemdUnits: true, CollectorKernelModules: true, CollectorSetuid: true,
	CollectorConfigs: true, CollectorMacDenials: true,
}

// setuidSweptMetric counts reports whose setuid sweep had finished a cycle.
// Until the first one, files the sweep finds outside the fixed roots are
// learned: they were on the host before the check could see them.
const setuidSweptMetric = "seen:setuid_swept"

type secSSHKeysData struct {
	Files       []secSSHKeyFile `json:"files"`
	KeysCommand bool            `json:"keys_command"`
	Truncated   bool            `json:"truncated"`
}

type secSSHKeyFile struct {
	Path       string      `json:"path"`
	User       string      `json:"user"`
	Scope      string      `json:"scope"`
	Keys       []secSSHKey `json:"keys"`
	Bad        []string    `json:"bad"`
	Principals []string    `json:"principals"`
	LinkTarget string      `json:"link_target"`
	LinkID     string      `json:"link_id"`
	Big        bool        `json:"big"`
	Unreadable bool        `json:"unreadable"` // there but unreadable: its last keys stand
	Truncated  bool        `json:"truncated"`
}

type secSSHKey struct {
	FP   string `json:"fp"`
	Type string `json:"type"`
	Opts string `json:"opts"`
}

type secUnitsData struct {
	Units     []secUnit `json:"units"`
	Absent    string    `json:"absent"`
	Truncated bool      `json:"truncated"`
}

type secUnit struct {
	Path         string     `json:"path"`
	SHA256       string     `json:"sha256"`
	Mode         string     `json:"mode"`
	Owner        string     `json:"owner"`
	Link         string     `json:"link"`
	Pkg          string     `json:"pkg"`
	PkgChangedAt *time.Time `json:"pkg_changed_at"`
	PkgUnknown   bool       `json:"pkg_unknown"`
	Scope        string     `json:"scope"`
	// Diff is the redacted change, sent for /etc units when capture is on.
	Diff *security.ConfigDiff `json:"diff"`
}

type secModulesData struct {
	Modules   []secModule `json:"modules"`
	Tainted   *uint64     `json:"tainted"`
	Boot      string      `json:"boot"`
	Absent    string      `json:"absent"`
	Truncated bool        `json:"truncated"`
}

type secModule struct {
	Name  string `json:"name"`
	Taint string `json:"taint"`
}

type secSetuidData struct {
	Files     []secSetuidFile  `json:"files"`
	Fixed     []secSetuidFixed `json:"fixed"`
	Swept     bool             `json:"swept"`
	Truncated bool             `json:"truncated"`
}

// secSetuidFixed is a folder the agent walked in full this report, to Depth
// levels below it.
type secSetuidFixed struct {
	Path  string `json:"path"`
	Depth int    `json:"depth"`
}

type secSetuidFile struct {
	secConfig
	PkgUnknown bool   `json:"pkg_unknown"`
	Priv       bool   `json:"priv"`
	Caps       string `json:"caps"`
}

var (
	sshFPPattern       = regexp.MustCompile(`^SHA256:[A-Za-z0-9+/]{43}$`)
	sshTypePattern     = regexp.MustCompile(`^[a-z0-9@.\-]{1,64}$`)
	h16Pattern         = regexp.MustCompile(`^[0-9a-f]{16}$`)
	moduleNamePattern  = regexp.MustCompile(`^[A-Za-z0-9_.\-]{1,64}$`)
	moduleTaintPattern = regexp.MustCompile(`^[A-Z]{0,8}$`)
	capsPattern        = regexp.MustCompile(`^[a-z_0-9,]*(\+[eip]{1,3})?$`)
	taintBitsPattern   = regexp.MustCompile(`^[0-9a-f]{1,16}$`)
	aliasedHomePattern = regexp.MustCompile(`^/((usr/|var/)?home/[^/]+|Users/[^/]+|root|~user_[0-9a-f]{8})/`)
)

// unitDirs are where the agent reads system units and generators from.
var unitDirs = []string{
	"/etc/systemd/system/", "/usr/lib/systemd/system/", "/lib/systemd/system/", "/usr/local/lib/systemd/system/",
	"/etc/systemd/user/", "/usr/lib/systemd/user/", "/usr/local/lib/systemd/user/",
	"/etc/systemd/system-generators/", "/usr/lib/systemd/system-generators/", "/lib/systemd/system-generators/",
	"/usr/local/lib/systemd/system-generators/", "/etc/systemd/user-generators/", "/usr/lib/systemd/user-generators/",
	"/etc/systemd/system-environment-generators/", "/usr/lib/systemd/system-environment-generators/",
	"/etc/systemd/user-environment-generators/", "/usr/lib/systemd/user-environment-generators/",
}

// setuidFixedRoots are the folders an agent that does not list its fixed
// roots checks every report (Linux and FreeBSD). Elsewhere only a finished
// background sweep proves a file is gone.
var setuidFixedRoots = []string{
	"/bin/", "/sbin/", "/usr/bin/", "/usr/sbin/", "/usr/local/bin/", "/usr/local/sbin/", "/usr/games/",
	"/usr/lib/", "/usr/libexec/", "/usr/local/lib/", "/usr/local/libexec/",
	"/tmp/", "/var/tmp/", "/dev/shm/",
}

// isAliasedHomePath reports whether p is under a home folder as the agent
// reports one: a home root with the user name replaced, /root, or the
// "/~user_xxxxxxxx" form for homes elsewhere.
func isAliasedHomePath(p, rel string) bool {
	m := aliasedHomePattern.FindString(p)
	return m != "" && strings.HasPrefix(p[len(m):], rel)
}

// h16 is the first 16 hex of the SHA-256 of s.
func h16(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:8])
}

// splitPathKey splits "path@sha[;caps=..]" at the last "@".
func splitPathKey(k string) (path, rest string) {
	i := strings.LastIndexByte(k, '@')
	if i < 0 {
		return k, ""
	}
	return k[:i], k[i+1:]
}

// pkgExplains reports whether pkg changed after the last time the server
// confirmed the previous state of this path, and no later than this report.
func pkgExplains(pkg string, changedAt *time.Time, since, collectedAt time.Time, slack time.Duration) bool {
	if pkg == "" || changedAt == nil {
		return false
	}
	return !changedAt.Before(since.Add(-slack)) && !changedAt.After(collectedAt.Add(slack))
}

// pkgWindow answers "since when" for pkgExplains: the newest of the last
// time a known key of the path was seen and the last counted report of the
// collector, or two intervals before this report when neither exists.
type pkgWindow struct {
	lastSeenByPath map[string]map[string]time.Time // kind -> path -> last_seen
	seenAt         map[string]time.Time            // "seen:<collector>" -> updated_at
	collectedAt    time.Time
	slack          time.Duration
}

func (w pkgWindow) since(kind, path, collector string) time.Time {
	s := w.lastSeenByPath[kind][path]
	if t := w.seenAt["seen:"+collector]; t.After(s) {
		s = t
	}
	if s.IsZero() {
		return w.collectedAt.Add(-w.slack)
	}
	return s
}

func (w pkgWindow) explains(kind, collector, path, pkg string, changedAt *time.Time) bool {
	return pkgExplains(pkg, changedAt, w.since(kind, path, collector), w.collectedAt, w.slack)
}

// persistScan sorts one persistence collector's set against its baseline
// kind and gathers what the report learns, opens and records.
type persistScan struct {
	name, kind, hostID string
	known              map[string]bool
	learning           bool
	clean              bool
	touch, refresh     [][2]string
	current            map[string]bool // keys known after this report
	events             []rankedEvent
	notes              []secEvent
	diffs              []secConfigDiff // diffs of the events finish kept
}

type rankedEvent struct {
	ev   secEvent
	path string
	diff *secConfigDiff
}

func newPersistScan(name, kind, hostID string, known map[string]bool, learning bool) *persistScan {
	return &persistScan{name: name, kind: kind, hostID: hostID, known: known, learning: learning, clean: true, current: map[string]bool{}}
}

// seen refreshes a known key or learns one while the collector is learning.
// It reports false when the key is new and must be judged by the caller.
func (p *persistScan) seen(key string) bool {
	switch {
	case p.known[key]:
		p.refresh = append(p.refresh, [2]string{p.kind, key})
	case p.learning:
		p.touch = append(p.touch, [2]string{p.kind, key})
	default:
		return false
	}
	p.current[key] = true
	return true
}

// learn adds a key without an event.
func (p *persistScan) learn(key string) {
	if !p.known[key] {
		p.touch = append(p.touch, [2]string{p.kind, key})
	}
	p.current[key] = true
}

// note learns key and records an info persistence_note (no points, no alert).
func (p *persistScan) note(key, reason string, fields map[string]any) {
	p.learn(key)
	if len(p.notes) >= maxPersistNotes {
		return
	}
	ev := map[string]any{"check": p.name, "reason": reason}
	for k, v := range fields {
		ev[k] = v
	}
	p.notes = append(p.notes, secEvent{"persistence_note", "info",
		boundProcessKey("note:" + p.hostID + ":" + p.name + ":" + key), ev})
}

// open holds the hash and queues an event; finish applies the cap.
func (p *persistScan) open(ev secEvent, path string) {
	p.clean = false
	p.events = append(p.events, rankedEvent{ev: ev, path: path})
}

// finish returns the events to write: at most maxPersistEvents, critical
// first, then by path.
func (p *persistScan) finish() []secEvent {
	slices.SortStableFunc(p.events, func(a, b rankedEvent) int {
		ra, rb := severityRank(a.ev.severity), severityRank(b.ev.severity)
		if ra != rb {
			return ra - rb
		}
		return strings.Compare(a.path, b.path)
	})
	out := make([]secEvent, 0, min(len(p.events), maxPersistEvents)+len(p.notes))
	for i, e := range p.events {
		if i == maxPersistEvents {
			break
		}
		out = append(out, e.ev)
		if e.diff != nil {
			p.diffs = append(p.diffs, *e.diff)
		}
	}
	return append(out, p.notes...)
}

func severityRank(s string) int {
	switch s {
	case "critical":
		return 0
	case "warning":
		return 1
	}
	return 2
}

// --- ssh_keys ---------------------------------------------------------------

func validateSSHKeys(d *secSSHKeysData) error {
	bad := func(format string, args ...any) error {
		return invalidf("collector ssh_keys: "+format, args...)
	}
	if len(d.Files) > maxSecuritySSHKeyFiles {
		return bad("too many files")
	}
	total := 0
	for _, f := range d.Files {
		if err := checkPath("ssh_keys path", f.Path); err != nil {
			return err
		}
		switch f.Scope {
		case "", "principals":
			if !isHashedUser(f.User) {
				return bad("user must be a hashed user name")
			}
		case "ca":
			if f.User != "" {
				return bad("a ca file has no user")
			}
		default:
			return bad("unknown scope %q", f.Scope)
		}
		n := len(f.Keys) + len(f.Bad) + len(f.Principals)
		if n > maxSecuritySSHKeysPerFile {
			return bad("too many entries in one file")
		}
		total += n
		for _, k := range f.Keys {
			if !sshFPPattern.MatchString(k.FP) || !sshTypePattern.MatchString(k.Type) || (k.Opts != "" && !h16Pattern.MatchString(k.Opts)) {
				return bad("keys must be fingerprints with a type and hashed options")
			}
		}
		for _, h := range slices.Concat(f.Bad, f.Principals) {
			if !h16Pattern.MatchString(h) {
				return bad("unreadable lines and principals must be hashes")
			}
		}
		if f.LinkID != "" && !h16Pattern.MatchString(f.LinkID) {
			return bad("link_id must be a hash")
		}
		if f.LinkTarget != "" {
			if err := checkPath("ssh_keys link_target", f.LinkTarget); err != nil {
				return err
			}
			if f.LinkID == "" {
				return bad("link_target needs link_id")
			}
		}
		if (f.Big || f.LinkTarget != "" || f.Unreadable) && n > 0 {
			return bad("a symlinked, oversized or unreadable file has no entries")
		}
	}
	if total > maxSecuritySSHKeysTotal {
		return bad("too many entries")
	}
	return nil
}

// sshEntry is one login entry of an authorized_keys, principals or CA file.
type sshEntry struct {
	key   string // baseline key
	label string // for the NEW_SSH_KEY factor
	fp    string // "" for entries that are not a key
	sk    *secSSHKey
}

func sshEntries(f secSSHKeyFile) []sshEntry {
	user := f.User
	if f.Scope == "ca" {
		user = "ca"
	}
	var out []sshEntry
	switch {
	case f.Big:
		out = append(out, sshEntry{key: user + "|big:" + f.Path, label: user + " file too large to check"})
	case f.LinkTarget != "":
		out = append(out, sshEntry{key: user + "|link:" + f.Path + "#" + f.LinkID, label: user + " symlink to " + f.LinkTarget})
	}
	for i := range f.Keys {
		k := &f.Keys[i]
		if f.Scope == "ca" {
			out = append(out, sshEntry{key: "ca|" + k.FP, label: "trusted CA " + k.FP, fp: k.FP, sk: k})
			continue
		}
		out = append(out, sshEntry{key: user + "|" + k.FP + "|" + k.Opts, label: user + " " + k.Type + " " + k.FP, fp: k.FP, sk: k})
	}
	for _, b := range f.Bad {
		out = append(out, sshEntry{key: user + "|bad:" + b, label: user + " unreadable line"})
	}
	for _, p := range f.Principals {
		out = append(out, sshEntry{key: user + "|principal:" + p, label: user + " principal"})
	}
	for i := range out {
		out[i].key = boundProcessKey(out[i].key)
	}
	return out
}

// validSSHBaselineKey checks an Accept entry of an ssh_key_change event
// against the key forms ingest builds, for the event's user and scope.
func validSSHBaselineKey(k, user, scope string) bool {
	if len(k) > maxProcessKey {
		return false
	}
	if scope == "ca" {
		rest, ok := strings.CutPrefix(k, "ca|")
		if !ok {
			return false
		}
		// A CA file has the same bad-line, oversized and symlink entries as a
		// user's file, and plain fingerprints instead of user|fp|opts keys.
		if sshFPPattern.MatchString(rest) {
			return true
		}
		return !strings.HasPrefix(rest, "principal:") && validSSHFileEntry(rest)
	}
	if !isHashedUser(user) {
		return false
	}
	rest, ok := strings.CutPrefix(k, user+"|")
	if !ok {
		return false
	}
	if validSSHFileEntry(rest) {
		return true
	}
	fp, opts, ok := strings.Cut(rest, "|")
	return ok && sshFPPattern.MatchString(fp) && (opts == "" || h16Pattern.MatchString(opts))
}

// validSSHFileEntry checks the part after "<user>|" of an entry that is not
// a key: a bad line, a principal, an oversized file or a symlink.
func validSSHFileEntry(rest string) bool {
	if v, ok := strings.CutPrefix(rest, "bad:"); ok {
		return h16Pattern.MatchString(v)
	}
	if v, ok := strings.CutPrefix(rest, "principal:"); ok {
		return h16Pattern.MatchString(v)
	}
	if v, ok := strings.CutPrefix(rest, "big:"); ok {
		return checkPath("path", v) == nil
	}
	if v, ok := strings.CutPrefix(rest, "link:"); ok {
		i := strings.LastIndexByte(v, '#')
		return i > 0 && checkPath("path", v[:i]) == nil && h16Pattern.MatchString(v[i+1:])
	}
	return false
}

// sshKeyUser is the user part of an ssh_key baseline key ("ca" for CA keys).
func sshKeyUser(k string) string {
	u, _, _ := strings.Cut(k, "|")
	return u
}

// sshKeyFP is the fingerprint in a "user|fp|opts" or "ca|fp" key, or "".
func sshKeyFP(k string) string {
	parts := strings.Split(k, "|")
	if len(parts) >= 2 && strings.HasPrefix(parts[1], "SHA256:") {
		return parts[1]
	}
	return ""
}

// checkSSHKeys sorts an ssh_keys report. relearn holds the fingerprints the
// host had before a salt rotation; in that report they are learned again,
// and so are entries that cannot be matched across salts.
func checkSSHKeys(p *persistScan, d *secSSHKeysData, relearn map[string]bool, in *security.Input) {
	for _, f := range d.Files {
		var fresh []sshEntry
		for _, e := range sshEntries(f) {
			if p.seen(e.key) {
				continue
			}
			if relearn != nil && (e.fp == "" || relearn[e.fp]) {
				p.learn(e.key)
				continue
			}
			fresh = append(fresh, e)
		}
		if len(fresh) == 0 {
			continue
		}
		keys := make([]string, 0, len(fresh))
		shown := []map[string]any{}
		for _, e := range fresh {
			keys = append(keys, e.key)
			in.NewSSHKeys = append(in.NewSSHKeys, e.label)
			if e.sk != nil {
				shown = append(shown, map[string]any{"fp": e.sk.FP, "type": e.sk.Type, "opts": e.sk.Opts})
			}
		}
		slices.Sort(keys)
		severity := "warning"
		if f.Scope == "ca" {
			severity = "critical"
		}
		p.open(secEvent{"ssh_key_change", severity, boundProcessKey("ssh:" + p.hostID + ":" + f.Path + "#" + h16(strings.Join(keys, "\n"))),
			map[string]any{"path": f.Path, "user": f.User, "scope": f.Scope, "keys": shown, "bad": len(f.Bad), "principals": len(f.Principals),
				"big": f.Big, "link_target": f.LinkTarget, "accept": keys}}, f.Path)
	}
}

// pruneSSHKeys lists the superseded ssh_key keys of a full report: keys of a
// user in the report that the report no longer shows, and CA keys gone from
// a report that has a CA file. A user (or the CA scope) with any unreadable
// key file is skipped: the report cannot say which old keys that file holds.
func pruneSSHKeys(p *persistScan, d *secSSHKeysData, keySource map[string]string) []string {
	users, hasCA := map[string]bool{}, false
	blocked := map[string]bool{}
	for _, f := range d.Files {
		u := f.User
		if f.Scope == "ca" {
			hasCA, u = true, "ca"
		} else {
			users[u] = true
		}
		if f.Unreadable {
			blocked[u] = true
		}
	}
	var out []string
	for k, src := range keySource {
		if src == "pinned" || p.current[k] {
			continue
		}
		u := sshKeyUser(k)
		if !blocked[u] && (users[u] || (u == "ca" && hasCA)) {
			out = append(out, k)
		}
	}
	return out
}

// --- systemd_units ----------------------------------------------------------

func validateUnits(d *secUnitsData) error {
	if len(d.Units) > maxSecurityUnits {
		return invalidf("collector systemd_units: too many entries")
	}
	if err := checkStr("systemd_units absent", d.Absent); err != nil {
		return err
	}
	for _, u := range d.Units {
		if err := errors.Join(checkPath("unit path", u.Path), checkSHA("unit sha256", u.SHA256), checkStr("unit mode", u.Mode),
			checkStr("unit owner", u.Owner), checkStr("unit pkg", u.Pkg)); err != nil {
			return err
		}
		if strings.HasPrefix(u.Link, "/") {
			if err := checkPath("unit link", u.Link); err != nil {
				return err
			}
		} else if err := checkStr("unit link", u.Link); err != nil {
			return err
		}
		switch u.Scope {
		case "":
			if !slices.ContainsFunc(unitDirs, func(d string) bool { return strings.HasPrefix(u.Path, d) }) {
				return invalidf("collector systemd_units: path outside unit dirs")
			}
		case "user":
			if !isAliasedHomePath(u.Path, ".config/systemd/user/") {
				return invalidf("collector systemd_units: path outside unit dirs")
			}
		default:
			return invalidf("collector systemd_units: path outside unit dirs")
		}
	}
	return nil
}

func checkUnits(p *persistScan, d *secUnitsData, w pkgWindow, in *security.Input) {
	for _, u := range d.Units {
		key := boundProcessKey(u.Path + "@" + u.SHA256)
		if u.Scope == "" && worldWritable(u.Mode) {
			// Mode is not part of the key: a unit anyone can edit is a risk
			// however long it has been like that.
			p.clean = false
			in.WorldWritable = append(in.WorldWritable, u.Path)
		}
		if p.seen(key) {
			continue
		}
		if u.PkgUnknown {
			// The owner lookup failed this time: judge it next report.
			p.clean = false
			continue
		}
		if u.Scope == "user" {
			// Runs only as that user: recorded, not scored.
			p.note(key, "user_unit", map[string]any{"path": u.Path, "sha256": u.SHA256, "link": u.Link})
			continue
		}
		if w.explains("unit", CollectorSystemdUnits, u.Path, u.Pkg, u.PkgChangedAt) {
			in.Context.UpdatedPackages[u.Pkg] = true
			in.ExplainedFiles = append(in.ExplainedFiles, u.Path)
			p.learn(key)
			continue
		}
		in.UnitChanges = append(in.UnitChanges, u.Path)
		evKey := boundProcessKey("unit:" + p.hostID + ":" + u.Path + "@" + u.SHA256)
		p.open(secEvent{"unit_change", "warning", evKey,
			map[string]any{"path": u.Path, "sha256": u.SHA256, "link": u.Link, "pkg": u.Pkg, "mode": u.Mode, "owner": u.Owner}}, u.Path)
		if u.Diff != nil {
			p.events[len(p.events)-1].diff = &secConfigDiff{Source: "unit", Path: u.Path, SHA256Before: u.Diff.FromSHA256,
				SHA256After: u.SHA256, Diff: u.Diff, EventKey: evKey}
		}
	}
}

// prunePathKeys lists the superseded keys of a path-keyed kind (unit,
// setuid) after a full report: for a path whose current key is known, every
// other key of that path; for a known path the report no longer shows, all
// its keys (absent reports whether that path may be judged gone).
func prunePathKeys(p *persistScan, reportPaths map[string]bool, keySource map[string]string, absent func(path string) bool) []string {
	currentPaths := map[string]bool{}
	for k := range p.current {
		path, _ := splitPathKey(k)
		currentPaths[path] = true
	}
	var out []string
	for k, src := range keySource {
		if src == "pinned" || p.current[k] {
			continue
		}
		path, _ := splitPathKey(k)
		switch {
		case currentPaths[path]:
			out = append(out, k)
		case !reportPaths[path] && absent(path):
			out = append(out, k)
		}
	}
	return out
}

// --- kernel_modules ---------------------------------------------------------

// Kernel taint bits a module can explain: P proprietary (0), F forced (1),
// C staging (10), O out-of-tree (12), E unsigned (13).
var taintLetterBits = map[rune]uint64{'P': 1 << 0, 'F': 1 << 1, 'C': 1 << 10, 'O': 1 << 12, 'E': 1 << 13}

const moduleTaintMask = 1<<0 | 1<<1 | 1<<10 | 1<<12 | 1<<13

func validateModules(d *secModulesData) error {
	if len(d.Modules) > maxSecurityModules {
		return invalidf("collector kernel_modules: too many modules")
	}
	if d.Boot != "" && !h16Pattern.MatchString(d.Boot) {
		return invalidf("collector kernel_modules: boot must be a hash")
	}
	if err := checkStr("kernel_modules absent", d.Absent); err != nil {
		return err
	}
	for _, m := range d.Modules {
		if !moduleNamePattern.MatchString(m.Name) || !moduleTaintPattern.MatchString(m.Taint) {
			return invalidf("collector kernel_modules: invalid module name or taint")
		}
	}
	return nil
}

// taintFlags spells taint bits as the kernel's letters.
func taintFlags(bits uint64) string {
	var b strings.Builder
	for _, l := range "PFCOE" {
		if bits&taintLetterBits[l] != 0 {
			b.WriteRune(l)
		}
	}
	return b.String()
}

// moduleKey is a module's baseline key: its name for an in-tree, signed
// module, and name|taint once it carries an out-of-tree, unsigned or forced
// taint, so a known name loaded again as a different (tainted) module is
// judged afresh.
func moduleKey(name, taint string) string {
	if !strings.ContainsAny(taint, "OEPFC") {
		return name
	}
	return name + "|" + taint
}

func checkModules(p *persistScan, d *secModulesData, in *security.Input) {
	var visible uint64
	for _, m := range d.Modules {
		for _, l := range m.Taint {
			visible |= taintLetterBits[l]
		}
		key := moduleKey(m.Name, m.Taint)
		if p.seen(key) {
			continue
		}
		if key == m.Name {
			// In-tree and signed, such as Docker's overlay or a USB driver
			// loaded on demand: recorded, not scored.
			p.note(m.Name, "module_loaded", map[string]any{"module": m.Name, "taint": m.Taint})
			continue
		}
		in.NewModules = append(in.NewModules, m.Name)
		p.open(secEvent{"new_kernel_module", "warning", "mod:" + p.hostID + ":" + m.Name,
			map[string]any{"module": m.Name, "taint": m.Taint}}, m.Name)
	}
	if d.Tainted == nil || d.Truncated {
		// Without the full module list (cut off, or a taint the agent could
		// not read) a visible owner may be missing: no hidden-taint verdict.
		return
	}
	// Userspace cannot clear taint bits, so a module that hid itself from the
	// module list still leaves its bit with no visible owner.
	hidden := *d.Tainted & moduleTaintMask &^ visible
	if hidden == 0 {
		return
	}
	bits := strconv.FormatUint(hidden, 16)
	key := "taint:" + d.Boot + ":" + bits
	if p.seen(key) {
		return
	}
	in.HiddenTaint = true
	p.open(secEvent{"kernel_taint", "warning", "taint:" + p.hostID + ":" + d.Boot + ":" + bits,
		map[string]any{"bits": bits, "flags": taintFlags(hidden), "boot": d.Boot}}, key)
}

// --- setuid -----------------------------------------------------------------

func validateSetuid(d *secSetuidData) error {
	if len(d.Files) > maxSecuritySetuid || len(d.Fixed) > maxSetuidFixedRoots {
		return invalidf("collector setuid: too many entries")
	}
	for _, r := range d.Fixed {
		if err := checkPath("setuid fixed root", r.Path); err != nil {
			return err
		}
		if r.Depth < 1 || r.Depth > 16 {
			return invalidf("collector setuid: invalid fixed root depth")
		}
	}
	for _, f := range d.Files {
		if err := errors.Join(checkPath("setuid path", f.Path), checkSHA("setuid sha256", f.SHA256), checkStr("setuid pkg", f.Pkg),
			checkStr("setuid mode", f.Mode), checkStr("setuid owner", f.Owner)); err != nil {
			return err
		}
		if len(f.Caps) > 512 || !capsPattern.MatchString(f.Caps) {
			return invalidf("collector setuid: invalid caps")
		}
		m, err := strconv.ParseUint(f.Mode, 8, 32)
		if f.Caps == "" && (err != nil || m&0o6000 == 0) {
			return invalidf("collector setuid: mode is not setuid/setgid and no caps")
		}
	}
	return nil
}

func setuidKey(path, sha, caps string) string {
	k := path + "@" + sha
	if caps != "" {
		k += ";caps=" + caps
	}
	return boundProcessKey(k)
}

// checkSetuid sorts the reported files. Until the agent's background sweep
// has finished a cycle once (sweptOnce), files outside the fixed roots are
// what the sweep is still discovering on the host as it was: they are
// learned quietly rather than reported as new.
func checkSetuid(p *persistScan, d *secSetuidData, sweptOnce bool, w pkgWindow, in *security.Input) {
	knownPaths := map[string]bool{}
	for k := range p.known {
		path, _ := splitPathKey(k)
		knownPaths[path] = true
	}
	for _, f := range d.Files {
		key := setuidKey(f.Path, f.SHA256, f.Caps)
		if p.seen(key) {
			continue
		}
		if !sweptOnce && !knownPaths[f.Path] && !setuidCovered(f.Path, d) {
			p.learn(key)
			continue
		}
		if f.PkgUnknown {
			p.clean = false
			continue
		}
		if w.explains("setuid", CollectorSetuid, f.Path, f.Pkg, f.PkgChangedAt) {
			// A package database mtime can be forged by root, so an explained
			// change stays visible as a note.
			in.ExplainedFiles = append(in.ExplainedFiles, f.Path)
			p.note(key, "setuid_explained", map[string]any{"path": f.Path, "pkg": f.Pkg, "sha256": f.SHA256})
			continue
		}
		if !f.Priv {
			// Runs only as its non-system owner: recorded, not scored.
			p.note(key, "setuid_unprivileged", map[string]any{"path": f.Path, "mode": f.Mode, "owner": f.Owner})
			continue
		}
		isNew := !knownPaths[f.Path]
		severity := "warning"
		if isNew {
			severity = "critical"
		}
		in.SetuidChanges = append(in.SetuidChanges, security.SetuidChange{Path: f.Path, New: isNew})
		p.open(secEvent{"setuid_change", severity, boundProcessKey("suid:" + p.hostID + ":" + f.Path + "@" + f.SHA256),
			map[string]any{"path": f.Path, "sha256": f.SHA256, "mode": f.Mode, "owner": f.Owner, "pkg": f.Pkg, "caps": f.Caps, "new": isNew}}, f.Path)
	}
}

// setuidCovered says whether the agent's walk of its fixed roots this report
// reaches path, so a file there that is missing from the report is gone. An
// agent that lists its roots is held to their depth; an older one is
// trusted for everything under the roots it always walked.
func setuidCovered(path string, d *secSetuidData) bool {
	if d.Fixed == nil {
		return slices.ContainsFunc(setuidFixedRoots, func(r string) bool { return strings.HasPrefix(path, r) })
	}
	return slices.ContainsFunc(d.Fixed, func(r secSetuidFixed) bool {
		rel, ok := strings.CutPrefix(path, strings.TrimSuffix(r.Path, "/")+"/")
		return ok && rel != "" && strings.Count(rel, "/") < r.Depth
	})
}

// --- shared ingest step -------------------------------------------------------

// persistResult is what one persistence collector's data contributed.
type persistResult struct {
	scan      *persistScan
	note      string // shown as the check's reason (absent, keys command)
	truncated bool
	swept     bool // setuid: the agent's sweep finished a cycle
	metric    float64
	prune     []string // superseded keys to delete
}

// ingestPersist decodes, validates and sorts one persistence collector.
func ingestPersist(name, hostID string, data []byte, known map[string]map[string]bool, keySource map[string]map[string]string,
	learning bool, relearnSSH map[string]bool, sweptOnce bool, w pkgWindow, in *security.Input) (*persistResult, error) {
	r := &persistResult{}
	switch name {
	case CollectorSSHKeys:
		var d secSSHKeysData
		if err := decode(name, data, &d); err != nil {
			return nil, err
		}
		if err := validateSSHKeys(&d); err != nil {
			return nil, err
		}
		r.scan = newPersistScan(name, "ssh_key", hostID, known["ssh_key"], learning)
		checkSSHKeys(r.scan, &d, relearnSSH, in)
		for _, f := range d.Files {
			r.metric += float64(len(f.Keys))
		}
		r.truncated = d.Truncated || slices.ContainsFunc(d.Files, func(f secSSHKeyFile) bool { return f.Truncated })
		if d.KeysCommand {
			r.note = sshKeysCommandReason
		}
		if !r.truncated && !learning && relearnSSH == nil {
			r.prune = pruneSSHKeys(r.scan, &d, keySource["ssh_key"])
		}
	case CollectorSystemdUnits:
		var d secUnitsData
		if err := decode(name, data, &d); err != nil {
			return nil, err
		}
		if err := validateUnits(&d); err != nil {
			return nil, err
		}
		r.scan = newPersistScan(name, "unit", hostID, known["unit"], learning)
		checkUnits(r.scan, &d, w, in)
		r.metric, r.note, r.truncated = float64(len(d.Units)), d.Absent, d.Truncated
		if !r.truncated && !learning {
			paths := map[string]bool{}
			for _, u := range d.Units {
				paths[u.Path] = true
			}
			r.prune = prunePathKeys(r.scan, paths, keySource["unit"], func(string) bool { return true })
		}
	case CollectorKernelModules:
		var d secModulesData
		if err := decode(name, data, &d); err != nil {
			return nil, err
		}
		if err := validateModules(&d); err != nil {
			return nil, err
		}
		r.scan = newPersistScan(name, "module", hostID, known["module"], learning)
		checkModules(r.scan, &d, in)
		// Unloaded modules stay known: nothing is pruned.
		r.metric, r.note, r.truncated = float64(len(d.Modules)), d.Absent, d.Truncated
	case CollectorSetuid:
		var d secSetuidData
		if err := decode(name, data, &d); err != nil {
			return nil, err
		}
		if err := validateSetuid(&d); err != nil {
			return nil, err
		}
		r.scan = newPersistScan(name, "setuid", hostID, known["setuid"], learning)
		checkSetuid(r.scan, &d, sweptOnce, w, in)
		r.metric, r.truncated, r.swept = float64(len(d.Files)), d.Truncated, d.Swept
		if !r.truncated && !learning {
			paths := map[string]bool{}
			for _, f := range d.Files {
				paths[f.Path] = true
			}
			r.prune = prunePathKeys(r.scan, paths, keySource["setuid"], func(path string) bool {
				return d.Swept || setuidCovered(path, &d)
			})
		}
	default:
		return nil, fmt.Errorf("not a persistence collector: %s", name)
	}
	return r, nil
}

// deleteBaselineKeys removes superseded keys of one kind.
func deleteBaselineKeys(ctx context.Context, q *db.Queries, hostID, kind string, keys []string) error {
	for _, k := range keys {
		if _, err := q.DeleteHostSecurityBaselineKey(ctx, db.DeleteHostSecurityBaselineKeyParams{HostID: hostID, Kind: kind, Key: k}); err != nil {
			return err
		}
	}
	return nil
}

// --- HIGH_FD per-program baseline ----------------------------------------------

// maxFDBaselines bounds how many programs one host learns open-file counts
// for; stale ones are pruned after securityFDBaselineRetention.
const (
	maxFDBaselines = 256
	maxFDKey       = 256
)

// checkFDExe checks an agent's executable path, which may end in " (deleted)".
func checkFDExe(exe string) error {
	return checkPath("process exe", strings.TrimSuffix(exe, " (deleted)"))
}

func isTmpExe(exe string) bool {
	return strings.HasPrefix(exe, "/tmp/") || strings.HasPrefix(exe, "/var/tmp/") || strings.HasPrefix(exe, "/dev/shm/")
}

// fdKey is the baseline metric of a process: its executable when the agent
// sends one (a name can be set by any program), else its folded name.
func fdKey(h secHighFD) string {
	k := "fd:" + processName(h.Name)
	if h.Exe != "" {
		k = "fd:" + h.Exe
	}
	if len(k) <= maxFDKey {
		return k
	}
	cut := maxFDKey
	for cut > 0 && !utf8.RuneStart(k[cut]) {
		cut--
	}
	return k[:cut]
}

// highFDProcs scores the processes report's open-file list against each
// program's learned normal. The admin threshold is a floor: a program must
// be above it and above its own normal. Deleted and temp-folder programs
// keep the fixed rule, since that is where an impostor would sit. samples
// are this report's per-program maxima, learned as baseline-only metrics.
func highFDProcs(list []secHighFD, stats map[string]security.Stats, fdThreshold int, tuning security.Tuning) (procs []string, samples map[string]float64, err error) {
	fdMax := map[string]secHighFD{}
	var noBaseline []secHighFD
	for _, h := range list {
		if err := checkStr("process name", h.Name); err != nil {
			return nil, nil, err
		}
		if h.Exe != "" {
			if err := checkFDExe(h.Exe); err != nil {
				return nil, nil, err
			}
			if strings.HasSuffix(h.Exe, " (deleted)") || isTmpExe(h.Exe) {
				noBaseline = append(noBaseline, h)
				continue
			}
		}
		k := fdKey(h)
		if cur, ok := fdMax[k]; !ok || h.FDs > cur.FDs {
			fdMax[k] = h
		}
	}
	for _, h := range noBaseline {
		if h.FDs > fdThreshold {
			procs = append(procs, h.Name)
		}
	}
	tracked := 0
	for k := range stats {
		if strings.HasPrefix(k, "fd:") {
			tracked++
		}
	}
	samples = map[string]float64{}
	for _, k := range slices.Sorted(maps.Keys(fdMax)) {
		h := fdMax[k]
		st, ok := stats[k]
		if !ok {
			if tracked >= maxFDBaselines {
				// No room for a baseline: judge it by the fixed threshold
				// alone, so a flood of new names cannot hide a high count.
				if h.FDs > fdThreshold {
					procs = append(procs, h.Name)
				}
				continue
			}
			tracked++
		}
		if h.FDs > fdThreshold && tuning.Excess(st, float64(h.FDs)) > 0 {
			procs = append(procs, h.Name)
		}
		samples[k] = float64(h.FDs)
	}
	return procs, samples, nil
}

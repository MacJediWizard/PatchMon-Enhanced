//go:build linux || freebsd || windows

package security

import (
	"cmp"
	"path"
	"slices"
	"strings"
)

// The process_tree check looks for programs started by programs that should
// not start them (a web server running a shell), known crypto-miner names,
// and programs running from temporary or deleted files. It matches program
// names (comm) and executable paths only: command lines and environments are
// never read.

// Pattern ids and severities, matching the server.
const (
	patWebShell       = "web_shell"
	patDBShell        = "db_shell"
	patCronDownloader = "cron_downloader"
	patMinerName      = "miner_name"
	patRunningFromTmp = "running_from_tmp"
	patDeletedExe     = "deleted_exe"

	sevCritical = "critical"
	sevWarning  = "warning"
)

func nameSet(names ...string) map[string]bool {
	m := make(map[string]bool, len(names))
	for _, n := range names {
		m[n] = true
	}
	return m
}

// Name sets, compared against the lower-cased program name (".exe" dropped on
// Windows) and against the same name with a trailing version removed.
var (
	unixShells = nameSet("sh", "bash", "dash", "zsh", "ksh", "mksh", "csh", "tcsh", "ash", "fish", "busybox")
	winShells  = nameSet("cmd", "powershell", "pwsh", "wscript", "cscript", "mshta")

	unixWeb = nameSet("nginx", "apache2", "httpd", "lighttpd", "caddy", "php-fpm", "php-cgi", "uwsgi", "gunicorn", "hhvm", "traefik")
	winWeb  = nameSet("w3wp", "httpd", "nginx", "php-cgi")

	unixDB = nameSet("mysqld", "mariadbd", "postgres", "postmaster", "mongod", "redis-server", "memcached", "clickhouse-server")
	winDB  = nameSet("sqlservr", "mysqld", "postgres", "redis-server", "mongod")

	// Windows has no cron set: Task Scheduler children cannot be told apart
	// reliably.
	unixCron = nameSet("cron", "crond", "anacron", "atd", "fcron")

	unixFetch = nameSet("curl", "wget", "nc", "ncat", "netcat", "socat", "fetch", "tftp")
	winFetch  = nameSet("certutil", "bitsadmin", "curl")

	miners = nameSet("xmrig", "xmr-stak", "minerd", "cpuminer", "ethminer", "nbminer", "t-rex", "lolminer", "kdevtmpfsi", "kinsing")

	// interpreters started by a web server are reported at warning severity
	// (CGI scripts are legitimate but rare), unless the web server is
	// itself an app server for the same language.
	interpreters = map[string]string{
		"perl": "perl", "python": "python", "python2": "python", "python3": "python",
		"ruby": "ruby", "php": "php", "node": "node",
	}
	// appServerLang names the language an app server runs, so its own
	// interpreter children are not flagged.
	appServerLang = map[string]string{
		"gunicorn": "python", "uwsgi": "python",
		"php-fpm": "php", "php-cgi": "php", "hhvm": "php",
	}

	unixTmpDirs = []string{"/tmp/", "/var/tmp/", "/dev/shm/"}
	winTmpDirs  = []string{"/appdata/local/temp/", "/windows/temp/"}

	// systemDirs hold package-managed programs: a deleted binary under them
	// is normally a package upgrade waiting for a restart.
	systemDirs = []string{"/usr/", "/bin/", "/sbin/", "/lib", "/opt/", "/snap/", "/nix/"}
)

// procNode is one process as the process_tree check sees it.
type procNode struct {
	PID, PPID int32
	Comm      string // the kernel's short name, or the image name on Windows
	Exe       string // absolute executable path; "" when unreadable
	// Start orders processes for the PID-reuse guard: a parent cannot have
	// started after its child. Units are per platform; 0 means unknown.
	Start int64
	AgeS  int64 // seconds since start; 0 when unknown
	// Deleted marks a Linux process whose executable was deleted.
	Deleted bool
}

// procSets are the name sets for one platform.
type procSets struct {
	windows                      bool
	shells, web, db, cron, fetch map[string]bool
	tmpDirs                      []string
	runningFromTmpSeverity       string
}

func setsFor(windows bool) procSets {
	if windows {
		return procSets{windows: true, shells: winShells, web: winWeb, db: winDB, cron: map[string]bool{},
			fetch: winFetch, tmpDirs: winTmpDirs, runningFromTmpSeverity: sevWarning}
	}
	return procSets{shells: unixShells, web: unixWeb, db: unixDB, cron: unixCron,
		fetch: unixFetch, tmpDirs: unixTmpDirs, runningFromTmpSeverity: sevCritical}
}

// isMember reports whether name, or name without a trailing version, is
// in set ("php-fpm8.2" and "python3.11" match "php-fpm" and "python").
func isMember(set map[string]bool, name string) bool {
	return name != "" && (set[name] || set[stripVersion(name)])
}

// stripVersion drops a trailing version: digits and dots, then a "-" or
// "_" separator. A name that is all version is returned unchanged.
func stripVersion(name string) string {
	s := strings.TrimRight(name, "0123456789.")
	s = strings.TrimRight(s, "-_")
	if s == "" {
		return name
	}
	return s
}

// normName lower-cases a program name, drops ".exe" on Windows and a trailing
// ':' (some daemons rename themselves "postgres:").
func normName(name string, windows bool) string {
	n := strings.ToLower(strings.TrimSpace(name))
	if windows {
		n = strings.TrimSuffix(n, ".exe")
	}
	return strings.TrimRight(n, ":")
}

// slashPath turns a Windows path into the forward-slash form the server
// accepts ("C:/Windows/..."). Unix paths are returned as they are.
func slashPath(p string, windows bool) string {
	if windows {
		return strings.ReplaceAll(p, `\`, "/")
	}
	return p
}

// procView is a node's names, normalized once per scan.
type procView struct {
	node    procNode
	comm    string // normalized comm
	exeBase string // normalized executable basename
	exe     string // slash-form executable path, not aliased
	display string // the name sent in chains
}

func newProcView(n procNode, windows bool) procView {
	v := procView{node: n, comm: normName(n.Comm, windows), exe: slashPath(n.Exe, windows)}
	if v.exe != "" {
		v.exeBase = normName(path.Base(v.exe), windows)
	}
	v.display = v.comm
	switch {
	case v.display == "":
		v.display = v.exeBase
	case len(n.Comm) == 15 && strings.HasPrefix(v.exeBase, v.comm):
		// Linux cuts comm to 15 bytes; the executable name is the full one.
		v.display = v.exeBase
	}
	if base := stripVersion(v.display); base != v.display && knownName(base) {
		v.display = base
	}
	return v
}

// knownName reports whether n is in any pattern set, so its version can be
// dropped from the chain without losing information.
func knownName(n string) bool {
	for _, set := range []map[string]bool{unixShells, winShells, unixWeb, winWeb, unixDB, winDB, unixCron, unixFetch, winFetch, miners} {
		if set[n] {
			return true
		}
	}
	_, ok := interpreters[n]
	return ok
}

// in reports whether the process's comm or executable name is in set.
func (v procView) in(set map[string]bool) bool {
	return isMember(set, v.comm) || isMember(set, v.exeBase)
}

// lang is the interpreter language of the process, or "".
func (v procView) lang() string {
	for _, n := range []string{v.comm, v.exeBase} {
		if l, ok := interpreters[n]; ok {
			return l
		}
		if l, ok := interpreters[stripVersion(n)]; ok {
			return l
		}
	}
	return ""
}

// runsLang reports whether the process is an app server for, or the
// interpreter of, language l.
func (v procView) runsLang(l string) bool {
	if v.lang() == l {
		return true
	}
	for _, n := range []string{v.comm, v.exeBase} {
		if appServerLang[n] == l || appServerLang[stripVersion(n)] == l {
			return true
		}
	}
	return false
}

// procMatch is a match before aggregation.
type procMatch struct {
	ProcessMatch
	key  string
	node procNode
}

// classify applies the pattern table to every process. user returns the
// account name running a process (it is hashed here, and only asked for
// matches); hash returns the sha256 of a process's executable or "".
func classify(nodes map[int32]procNode, env Env, user func(procNode) string, hash func(procNode) string, windows bool) *ProcessTreeStats {
	sets := setsFor(windows)
	views := make(map[int32]procView, len(nodes))
	pids := make([]int32, 0, len(nodes))
	for pid, n := range nodes {
		views[pid] = newProcView(n, windows)
		pids = append(pids, pid)
	}
	slices.Sort(pids)

	out := &ProcessTreeStats{Scanned: len(pids), Matches: []ProcessMatch{}}
	byKey := map[string]*procMatch{}
	var order []string
	for _, pid := range pids {
		v := views[pid]
		if v.in(sets.shells) {
			out.Shells++
		}
		chain := ancestry(views, v)
		m, ok := match(sets, chain)
		if !ok {
			continue
		}
		if prev, seen := byKey[m.key]; seen {
			prev.Count++
			continue
		}
		m.Comm = cleanString(v.display)
		if v.exe != "" {
			m.Exe = cleanString(aliasHome(v.exe, env.Salt))
		}
		for i, e := range m.ChainExes {
			m.ChainExes[i] = cleanString(aliasHome(e, env.Salt))
		}
		m.PID = pid
		m.AgeS = max(v.node.AgeS, 0)
		m.Count = 1
		m.node = v.node
		byKey[m.key] = &m
		order = append(order, m.key)
	}

	all := make([]*procMatch, 0, len(order))
	for _, k := range order {
		all = append(all, byKey[k])
	}
	slices.SortFunc(all, func(a, b *procMatch) int {
		return cmp.Or(cmp.Compare(sevRank(a.Severity), sevRank(b.Severity)),
			cmp.Compare(a.Pattern, b.Pattern), cmp.Compare(a.key, b.key))
	})
	if len(all) > maxProcMatches {
		all = all[:maxProcMatches]
		out.Truncated = true
	}
	// Users and hashes are looked up only for what is sent.
	for _, m := range all {
		if len(env.Salt) > 0 && user != nil {
			if name := user(m.node); name != "" {
				m.User = HashUser(env.Salt, name)
			}
		}
		if hash != nil && m.Exe != "" {
			switch m.Pattern {
			case patMinerName, patRunningFromTmp, patDeletedExe:
				m.SHA256 = hash(m.node)
			}
		}
		out.Matches = append(out.Matches, m.ProcessMatch)
	}
	return out
}

func sevRank(s string) int {
	if s == sevCritical {
		return 0
	}
	return 1
}

// ancestry returns v and its parents, child first, at most maxChain long. It
// stops at PID 0 or 1, a missing parent, a loop, or a parent that started
// after its child (the parent PID was reused).
func ancestry(views map[int32]procView, v procView) []procView {
	chain := []procView{v}
	seen := map[int32]bool{v.node.PID: true}
	cur := v
	for len(chain) < maxChain {
		ppid := cur.node.PPID
		if ppid <= 1 || seen[ppid] {
			break
		}
		p, ok := views[ppid]
		if !ok {
			break
		}
		if p.node.Start != 0 && cur.node.Start != 0 && p.node.Start > cur.node.Start {
			break
		}
		seen[ppid] = true
		chain = append(chain, p)
		cur = p
	}
	return chain
}

// match returns the first pattern in table order that chain[0] matches.
func match(sets procSets, chain []procView) (procMatch, bool) {
	child := chain[0]
	shellish := child.in(sets.shells) || child.in(sets.fetch)

	if shellish || child.lang() != "" {
		if d := ancestorIn(chain, sets.web); d > 0 {
			switch {
			case shellish:
				return parentMatch(patWebShell, sevCritical, chain[:d+1]), true
			case !sameLangBetween(chain[:d+1], child.lang()):
				return parentMatch(patWebShell, sevWarning, chain[:d+1]), true
			}
		}
	}
	if shellish {
		if d := ancestorIn(chain, sets.db); d > 0 {
			return parentMatch(patDBShell, sevCritical, chain[:d+1]), true
		}
	}
	if child.in(sets.fetch) {
		if d := ancestorIn(chain, sets.cron); d > 0 {
			return parentMatch(patCronDownloader, sevWarning, chain[:d+1]), true
		}
	}
	if child.in(miners) {
		return exeMatch(patMinerName, sevCritical, chain), true
	}
	if child.exe != "" && underAny(child.exe, sets.tmpDirs, sets.windows) {
		return exeMatch(patRunningFromTmp, sets.runningFromTmpSeverity, chain), true
	}
	if !sets.windows && child.node.Deleted && child.exe != "" && !underAny(child.exe, systemDirs, false) {
		return exeMatch(patDeletedExe, sevWarning, chain), true
	}
	return procMatch{}, false
}

// ancestorIn returns the depth of the nearest parent in set, or 0.
func ancestorIn(chain []procView, set map[string]bool) int {
	for d := 1; d < len(chain); d++ {
		if chain[d].in(set) {
			return d
		}
	}
	return 0
}

// sameLangBetween reports whether any parent up to and including the web
// server runs language l (a gunicorn worker starting python, a node web app
// starting node).
func sameLangBetween(chain []procView, l string) bool {
	for _, v := range chain[1:] {
		if v.runsLang(l) {
			return true
		}
	}
	return false
}

func underAny(p string, dirs []string, fold bool) bool {
	if fold {
		p = strings.ToLower(p)
	}
	for _, d := range dirs {
		if fold {
			if strings.Contains(p, d) {
				return true
			}
		} else if strings.HasPrefix(p, d) {
			return true
		}
	}
	return false
}

// parentMatch builds a match keyed by its chain signature: the process, the
// matching parent and the processes between them, cut to four names
// (the first three and the matching parent).
func parentMatch(pattern, severity string, chain []procView) procMatch {
	m := procMatch{ProcessMatch: ProcessMatch{Pattern: pattern, Severity: severity}}
	fillChain(&m, chain)
	m.key = pattern + ":" + chainSignature(m.Chain)
	return m
}

// exeMatch builds a match keyed by the executable path (the name when the
// path is unknown). Its chain is the full ancestry, for context.
func exeMatch(pattern, severity string, chain []procView) procMatch {
	m := procMatch{ProcessMatch: ProcessMatch{Pattern: pattern, Severity: severity}}
	fillChain(&m, chain)
	k := chain[0].exe
	if k == "" {
		k = chain[0].display
	}
	m.key = pattern + ":" + k
	return m
}

// fillChain sets Chain, and ChainExes when every executable in it is known.
func fillChain(m *procMatch, chain []procView) {
	m.Chain = make([]string, len(chain))
	exes := make([]string, 0, len(chain))
	for i, v := range chain {
		m.Chain[i] = cleanString(v.display)
		if v.exe != "" {
			exes = append(exes, v.exe)
		}
	}
	if len(exes) == len(chain) {
		m.ChainExes = exes // aliased in classify once the salt is known
	}
}

// chainSignature is the key suffix for a parent-based match: chain joined
// with ">", cut to the first three names and the last when it is longer
// than four. The server rebuilds the baseline key the same way.
func chainSignature(chain []string) string {
	if len(chain) > 4 {
		chain = []string{chain[0], chain[1], chain[2], chain[len(chain)-1]}
	}
	return strings.Join(chain, ">")
}

// homeRoots are the Unix directories that hold one folder per user.
var homeRoots = []string{"/home/", "/usr/home/", "/var/home/", "/Users/"}

// sharedProfiles are Windows profile folders that do not name a person.
var sharedProfiles = nameSet("public", "default", "default user", "all users")

// aliasHome replaces the user name in a home-directory path with the
// HashUser pseudonym ("/home/alice/x" -> "/home/user_1a2b3c4d/x"), or with
// "~" when there is no salt. Windows paths must already use forward slashes.
func aliasHome(p string, salt []byte) string {
	alias := func(name string) string {
		if len(salt) == 0 {
			return "~"
		}
		return HashUser(salt, name)
	}
	if len(p) >= 3 && p[1] == ':' && p[2] == '/' {
		rest := p[3:]
		if len(rest) < 6 || !strings.EqualFold(rest[:6], "users/") {
			return p
		}
		name, tail, hasTail := strings.Cut(rest[6:], "/")
		if name == "" || sharedProfiles[strings.ToLower(name)] {
			return p
		}
		out := p[:3] + rest[:6] + alias(name)
		if hasTail {
			out += "/" + tail
		}
		return out
	}
	for _, root := range homeRoots {
		rest, ok := strings.CutPrefix(p, root)
		if !ok {
			continue
		}
		name, tail, hasTail := strings.Cut(rest, "/")
		if name == "" {
			return p
		}
		out := root + alias(name)
		if hasTail {
			out += "/" + tail
		}
		return out
	}
	return p
}

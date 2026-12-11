package security

// Config change diffs. When the server turns it on (security_config's
// config_diffs), the configs and systemd_units checks send a redacted,
// size-capped diff of an allowlisted login, sudo, PAM, cron, preload or
// systemd unit file when it changes. Password files and every path outside
// the allowlist are never read for content.

import (
	"encoding/json"
	"path"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"
)

// Diff limits.
const (
	maxDiffFileLen       = 64 << 10 // larger files are reported too_large
	maxDiffLineRunes     = 240
	maxDiffLines         = 200
	maxDiffBytes         = 16 << 10
	maxDiffJSONBytes     = 24 << 10
	maxDiffsPerReport    = 20
	maxDiffReportBytes   = 128 << 10
	maxBaselineLineFiles = 100
	maxBaselineFileBytes = 64 << 10
	maxLCSCells          = 250_000
	diffContext          = 3
)

// Diff statuses, matching the server.
const (
	DiffOK         = "ok"
	DiffTooLarge   = "too_large"
	DiffBinary     = "binary"
	DiffWithheld   = "withheld"
	DiffTooMany    = "too_many"
	DiffHiddenOnly = "hidden_only"
)

// diffAllowGlobs are the config files whose content may be diffed. Only
// paths configGlobs already watches produce diffs.
var diffAllowGlobs = []string{
	"/etc/ssh/sshd_config", "/etc/ssh/sshd_config.d/*",
	"/etc/ssh/ssh_config", "/etc/ssh/ssh_config.d/*",
	"/etc/sudoers", "/etc/sudoers.d/*",
	"/usr/local/etc/sudoers", "/usr/local/etc/sudoers.d/*", "/usr/local/etc/doas.conf",
	"/etc/pam.d/*", "/etc/security/limits.conf", "/etc/profile",
	"/etc/postgresql/*/*/pg_hba.conf", "/var/lib/pgsql/data/pg_hba.conf", "/var/db/postgres/data*/pg_hba.conf",
	"/etc/crontab", "/etc/cron.d/*",
	"/var/spool/cron/crontabs/*", "/var/spool/cron/*",
	"/var/cron/tabs/*", "/usr/local/etc/cron.d/*",
	"/etc/ld.so.preload",
}

// diffDenyPaths are never read for content, whatever the allowlist says.
var diffDenyPaths = []string{
	"/etc/shadow", "/etc/gshadow", "/etc/master.passwd", "/etc/passwd", "/etc/group",
	"/etc/spwd.db", "/etc/pwd.db", "/etc/hosts", "/etc/resolv.conf", "/etc/rc.conf", "/etc/login.conf",
}

// diffDenied reports whether p is on the hard deny list.
func diffDenied(p string) bool {
	if slices.Contains(diffDenyPaths, p) {
		return true
	}
	base := strings.ToLower(path.Base(p))
	if strings.Contains(base, "shadow") || strings.Contains(base, "passwd") || strings.Contains(base, "master.passwd") {
		return true
	}
	for _, s := range []string{".pem", ".key", ".crt"} {
		if strings.HasSuffix(base, s) {
			return true
		}
	}
	return false
}

// diffAllowed reports whether PatchMon may read a watched file's content to
// send a redacted diff. Everything else is metadata only. For units the
// caller also checks that the unit is a regular system file (no Scope, no
// Link); see unitDiffAllowed.
func diffAllowed(p string, unit bool) bool {
	if p == "" || p != path.Clean(p) || !strings.HasPrefix(p, "/") || diffDenied(p) {
		return false
	}
	if unit {
		dir := path.Dir(p)
		if dir != "/etc/systemd/system" {
			if path.Dir(dir) != "/etc/systemd/system" || !strings.HasSuffix(dir, ".d") {
				return false
			}
		}
		switch path.Ext(p) {
		case ".service", ".timer", ".socket", ".path", ".conf":
			return true
		}
		return false
	}
	for _, g := range diffAllowGlobs {
		if ok, _ := path.Match(g, p); ok {
			return true
		}
	}
	return false
}

// unitDiffAllowed is diffAllowed for a unit: a regular system unit file in
// /etc/systemd/system. Vendor units, links and user units get no diff.
func unitDiffAllowed(u Unit) bool {
	return u.Scope == "" && u.Link == "" && diffAllowed(u.Path, true)
}

// ---------------------------------------------------------------------------
// Redaction. Keep in step with server-source-code/internal/security/configdiff.go;
// both modules test the same testdata/redact_vectors.json.

const redactedMark = "[REDACTED]"

var (
	shadowLineRe = regexp.MustCompile(`^[^:\s]+:\$[0-9a-z]+\$`)
	cryptRe      = regexp.MustCompile(`\$(1|2[abxy]?|5|6|7|y|gy|sha1|md5|argon2(id|i|d)?)\$[^\s:'"]+`)
	authHeaderRe = regexp.MustCompile(`(?i)\b((?:proxy-)?authorization\s*[:=]\s*)\S.*$`)
	customHdrRe  = regexp.MustCompile(`(?i)\b((?:x-[a-z0-9-]*(?:auth|token|key|secret|signature)[a-z0-9-]*|api-key|apikey)\s*:\s*)\S+`)
	schemeTokRe  = regexp.MustCompile(`(?i)\b(bearer|basic|token)\s+[A-Za-z0-9._~+/=-]{8,}`)
	urlRe        = regexp.MustCompile(`(?i)\b[a-z][a-z0-9+.-]*://[^\s"'<>]+`)
	curlUserRe   = regexp.MustCompile(`(\s(?:-u|--user)\s+[^\s:]+:)\S+`)
	mysqlPassRe  = regexp.MustCompile(`\b((?:mysql|mysqldump|mysqladmin|mariadb|mariadb-dump)\b[^|;&]*?\s-p)(\S+)`)
	sshpassRe    = regexp.MustCompile(`(sshpass\s+-p\s*)\S+`)
	secretKeyRe  = regexp.MustCompile(`(?i)(pass(word|wd|phrase)?|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|psk|credential|community|auth[_-]?token|client[_-]?secret)`)
	assignKeyRe  = regexp.MustCompile(`[A-Za-z_][A-Za-z0-9_.-]*=`)
	longFlagRe   = regexp.MustCompile(`(?:^|\s)--([A-Za-z][A-Za-z0-9_-]*)\s+`)
	hexBlobRe    = regexp.MustCompile(`^[0-9a-fA-F]{32,}$`)
	b64BlobRe    = regexp.MustCompile(`^[A-Za-z0-9+/_-]{32,}={0,2}$`)
	telegramRe   = regexp.MustCompile(`^bot\d+:.+`)
)

var safeValues = map[string]bool{
	"yes": true, "no": true, "true": true, "false": true, "on": true, "off": true,
	"without-password": true, "prohibit-password": true, "forced-commands-only": true, "any": true, "none": true,
}

var safeKeys = map[string]bool{
	"passwd_tries": true, "passwd_timeout": true, "passprompt": true, "password_hash": true,
	"passwordauthentication": true, "permitemptypasswords": true, "kbdinteractiveauthentication": true,
	"challengeresponseauthentication": true, "port": true, "retry": true, "minlen": true, "difok": true,
	"remember": true, "rounds": true, "ucredit": true, "lcredit": true, "dcredit": true, "ocredit": true,
}

var urlSecretQueryKeys = map[string]bool{"sig": true, "signature": true, "key": true, "k": true, "code": true, "hash": true, "auth": true}

// secretKey reports whether an assignment or directive name holds a secret.
func secretKey(k string) bool {
	k = strings.TrimLeft(k, "-")
	return secretKeyRe.MatchString(k) && !safeKeys[strings.ToLower(k)]
}

// safeValue reports whether v is a fixed keyword that is kept as is.
func safeValue(v string) bool {
	return safeValues[strings.ToLower(strings.Trim(v, `"'`))]
}

// isBlob reports whether a token looks like key material: long hex, or long
// base64 with mixed case and a digit. Real paths are never blobs.
func isBlob(tok string) bool {
	if strings.HasPrefix(tok, "/") && !strings.HasPrefix(tok, "//") {
		return false
	}
	if hexBlobRe.MatchString(tok) {
		return true
	}
	if !b64BlobRe.MatchString(tok) {
		return false
	}
	var d, u, l bool
	for _, c := range tok {
		switch {
		case c >= '0' && c <= '9':
			d = true
		case c >= 'A' && c <= 'Z':
			u = true
		case c >= 'a' && c <= 'z':
			l = true
		}
	}
	return d && u && l
}

// redactURL applies the URL rules to one URL.
func redactURL(u string) string {
	i := strings.Index(u, "://")
	if i < 0 {
		return u
	}
	scheme, rest := u[:i+3], u[i+3:]
	end := strings.IndexAny(rest, "/?#")
	if end < 0 {
		end = len(rest)
	}
	authority, tail := rest[:end], rest[end:]
	if at := strings.LastIndex(authority, "@"); at >= 0 {
		userinfo := authority[:at]
		if user, _, ok := strings.Cut(userinfo, ":"); ok {
			authority = user + ":" + redactedMark + authority[at:]
		}
	}
	host := strings.ToLower(authority)
	if at := strings.LastIndex(host, "@"); at >= 0 {
		host = host[at+1:]
	}
	if c := strings.LastIndex(host, ":"); c >= 0 && !strings.Contains(host[c:], "]") {
		host = host[:c]
	}
	frag := ""
	if h := strings.Index(tail, "#"); h >= 0 {
		tail, frag = tail[:h], tail[h:]
	}
	pth, query, hasQuery := strings.Cut(tail, "?")
	segs := strings.Split(pth, "/")
	// Known webhook hosts: every segment after the fixed prefix is secret.
	keep := -1
	switch {
	case host == "hooks.slack.com" && len(segs) > 1 && segs[1] == "services":
		keep = 2
	case (host == "discord.com" || host == "discordapp.com" || strings.HasSuffix(host, ".discord.com")) &&
		len(segs) > 2 && segs[1] == "api" && segs[2] == "webhooks":
		keep = 3
	case host == "hc-ping.com":
		keep = 1
	case host == "outlook.office.com" && len(segs) > 1 && segs[1] == "webhook":
		keep = 2
	}
	for j, s := range segs {
		if s == "" {
			continue
		}
		if (keep >= 0 && j >= keep) || isBlob(s) || telegramRe.MatchString(s) {
			segs[j] = redactedMark
		}
	}
	out := scheme + authority + strings.Join(segs, "/")
	if hasQuery {
		parts := strings.Split(query, "&")
		for j, p := range parts {
			k, v, ok := strings.Cut(p, "=")
			if !ok || v == "" || v == redactedMark {
				continue
			}
			if secretKey(k) || urlSecretQueryKeys[strings.ToLower(k)] || isBlob(v) {
				parts[j] = k + "=" + redactedMark
			}
		}
		out += "?" + strings.Join(parts, "&")
	}
	return out + frag
}

// valueEnd returns the end of a value starting at s[i:]: a quoted string
// keeps its quotes, otherwise the value runs to whitespace or a shell
// separator.
func valueEnd(s string, i int) (start, end int) {
	if i < len(s) && (s[i] == '"' || s[i] == '\'') {
		q := s[i]
		if j := strings.IndexByte(s[i+1:], q); j >= 0 {
			return i + 1, i + 1 + j
		}
		return i + 1, len(s)
	}
	j := i
	for j < len(s) && !strings.ContainsRune(" \t\"';&|", rune(s[j])) {
		j++
	}
	return i, j
}

// redactAssignments applies rule 6: KEY=value, --key value and a directive
// whose first token is a secret-named key.
func redactAssignments(p, s string) string {
	// KEY=value anywhere on the line (also --key=value).
	var b strings.Builder
	last := 0
	for _, m := range assignKeyRe.FindAllStringIndex(s, -1) {
		if m[0] < last {
			continue
		}
		key := s[m[0] : m[1]-1]
		vs, ve := valueEnd(s, m[1])
		v := s[vs:ve]
		if !secretKey(key) || v == "" || v == redactedMark || safeValue(v) {
			continue
		}
		b.WriteString(s[last:vs])
		b.WriteString(redactedMark)
		last = ve
	}
	b.WriteString(s[last:])
	s = b.String()

	// --key value flags.
	b.Reset()
	last = 0
	for _, m := range longFlagRe.FindAllStringSubmatchIndex(s, -1) {
		if m[0] < last {
			continue
		}
		key := s[m[2]:m[3]]
		vs, ve := valueEnd(s, m[1])
		v := s[vs:ve]
		if !secretKey(key) || v == "" || strings.HasPrefix(v, "-") || v == redactedMark || safeValue(v) {
			continue
		}
		b.WriteString(s[last:vs])
		b.WriteString(redactedMark)
		last = ve
	}
	b.WriteString(s[last:])
	s = b.String()

	// A directive: first token is the key, the rest of the line its value.
	// PAM lines start with a type ("password"), so this form is skipped there.
	if strings.HasPrefix(p, "/etc/pam.d/") {
		return s
	}
	trimmed := strings.TrimLeft(s, " \t")
	lead := s[:len(s)-len(trimmed)]
	first, rest, ok := strings.Cut(trimmed, " ")
	if !ok {
		first, rest, ok = strings.Cut(trimmed, "\t")
	}
	if !ok || strings.HasPrefix(first, "#") || strings.Contains(first, "=") || !secretKey(first) {
		return s
	}
	v := strings.TrimSpace(rest)
	// A value that starts with a flag is a command line (sshpass -p ...),
	// handled by the flag rules.
	if v == "" || v == redactedMark || safeValue(v) || strings.HasPrefix(v, "=") || strings.HasPrefix(v, "-") {
		return s
	}
	sep := trimmed[len(first) : len(trimmed)-len(strings.TrimLeft(rest, " \t"))]
	return lead + first + sep + redactedMark
}

// redactBlobs applies rule 7 to every token split on whitespace and "'=,.
func redactBlobs(s string) string {
	var b strings.Builder
	tok := 0
	flush := func(end int) {
		if end > tok {
			t := s[tok:end]
			if isBlob(t) {
				b.WriteString(redactedMark)
			} else {
				b.WriteString(t)
			}
		}
	}
	for i := 0; i < len(s); i++ {
		if strings.IndexByte(" \t\"'=,", s[i]) >= 0 {
			flush(i)
			b.WriteByte(s[i])
			tok = i + 1
		}
	}
	flush(len(s))
	return b.String()
}

// redactLine applies rules 2 to 7 to one line of path p.
func redactLine(p, s string) string {
	s = cryptRe.ReplaceAllString(s, redactedMark)
	s = authHeaderRe.ReplaceAllString(s, "${1}"+redactedMark)
	s = customHdrRe.ReplaceAllString(s, "${1}"+redactedMark)
	s = schemeTokRe.ReplaceAllString(s, "${1} "+redactedMark)
	s = urlRe.ReplaceAllStringFunc(s, redactURL)
	s = curlUserRe.ReplaceAllString(s, "${1}"+redactedMark)
	s = mysqlPassRe.ReplaceAllString(s, "${1}"+redactedMark)
	s = sshpassRe.ReplaceAllString(s, "${1}"+redactedMark)
	s = redactAssignments(p, s)
	s = redactBlobs(s)
	return s
}

// cutLine shortens a line to maxDiffLineRunes runes.
func cutLine(s string) string {
	if utf8.RuneCountInString(s) <= maxDiffLineRunes {
		return s
	}
	r := []rune(s)
	return string(r[:maxDiffLineRunes-1]) + "…"
}

// redactLines redacts every line of path p: PEM blocks collapse to one line,
// then rules 2 to 7 run per line, then long lines are cut. n counts the
// values hidden.
func redactLines(p string, lines []string) (out []string, n int) {
	out = make([]string, 0, len(lines))
	inPEM := false
	for _, l := range lines {
		if inPEM {
			if strings.Contains(l, "-----END") {
				inPEM = false
			}
			continue
		}
		if strings.Contains(l, "-----BEGIN") {
			out = append(out, "[REDACTED key block]")
			n++
			inPEM = !strings.Contains(l[strings.Index(l, "-----BEGIN")+10:], "-----END")
			continue
		}
		r := redactLine(p, l)
		n += strings.Count(r, redactedMark) - strings.Count(l, redactedMark)
		out = append(out, cutLine(r))
	}
	return out, n
}

// ---------------------------------------------------------------------------
// Diff.

// diffOp is one step of an edit script: ' ' equal, '-' old only, '+' new only.
type diffOp struct {
	op       byte
	old, new int // 0-based indexes; -1 where not applicable
}

// editScript is a deterministic line edit script from a to b.
func editScript(a, b []string) []diffOp {
	pre := 0
	for pre < len(a) && pre < len(b) && a[pre] == b[pre] {
		pre++
	}
	suf := 0
	for suf < len(a)-pre && suf < len(b)-pre && a[len(a)-1-suf] == b[len(b)-1-suf] {
		suf++
	}
	ops := make([]diffOp, 0, len(a)+len(b))
	for i := range pre {
		ops = append(ops, diffOp{' ', i, i})
	}
	ma, mb := a[pre:len(a)-suf], b[pre:len(b)-suf]
	if len(ma)*len(mb) <= maxLCSCells {
		n, m := len(ma), len(mb)
		// lcs[i][j] = LCS length of ma[i:] and mb[j:].
		lcs := make([][]int32, n+1)
		for i := range lcs {
			lcs[i] = make([]int32, m+1)
		}
		for i := n - 1; i >= 0; i-- {
			for j := m - 1; j >= 0; j-- {
				if ma[i] == mb[j] {
					lcs[i][j] = lcs[i+1][j+1] + 1
				} else {
					lcs[i][j] = max(lcs[i+1][j], lcs[i][j+1])
				}
			}
		}
		i, j := 0, 0
		for i < n || j < m {
			switch {
			case i < n && j < m && ma[i] == mb[j]:
				ops = append(ops, diffOp{' ', pre + i, pre + j})
				i++
				j++
			case j < m && (i == n || lcs[i][j+1] > lcs[i+1][j]):
				ops = append(ops, diffOp{'+', -1, pre + j})
				j++
			default:
				ops = append(ops, diffOp{'-', pre + i, -1})
				i++
			}
		}
	} else {
		for i := range ma {
			ops = append(ops, diffOp{'-', pre + i, -1})
		}
		for j := range mb {
			ops = append(ops, diffOp{'+', -1, pre + j})
		}
	}
	for k := range suf {
		ops = append(ops, diffOp{' ', len(a) - suf + k, len(b) - suf + k})
	}
	return ops
}

// diffLines returns the unified-diff lines (3 lines of context) from before
// to after, capped at maxDiffLines lines, maxDiffBytes of text and
// maxDiffJSONBytes of JSON. added and removed always count the full change.
func diffLines(before, after []string) (lines []DiffLine, added, removed int, truncated bool) {
	ops := editScript(before, after)
	show := make([]bool, len(ops))
	for i, o := range ops {
		if o.op == ' ' {
			continue
		}
		if o.op == '+' {
			added++
		} else {
			removed++
		}
		for k := max(0, i-diffContext); k <= min(len(ops)-1, i+diffContext); k++ {
			show[k] = true
		}
	}
	textBytes, jsonBytes := 0, 2
	for i, o := range ops {
		if !show[i] {
			continue
		}
		var l DiffLine
		switch o.op {
		case ' ':
			l = DiffLine{Op: " ", N: o.new + 1, Text: after[o.new]}
		case '+':
			l = DiffLine{Op: "+", N: o.new + 1, Text: after[o.new]}
		default:
			l = DiffLine{Op: "-", N: o.old + 1, Text: before[o.old]}
		}
		enc, _ := json.Marshal(l)
		if len(lines) >= maxDiffLines || textBytes+len(l.Text) > maxDiffBytes || jsonBytes+len(enc)+1 > maxDiffJSONBytes {
			truncated = true
			break
		}
		lines = append(lines, l)
		textBytes += len(l.Text)
		jsonBytes += len(enc) + 1
	}
	return lines, added, removed, truncated
}

// ---------------------------------------------------------------------------
// Baseline.

// diffBaseline is the previous redacted content of the diffable files.
type diffBaseline struct {
	Version int                     `json:"version"` // 1; 0 means "never seeded"
	Files   map[string]baselineFile `json:"files"`   // path -> sha (+ redacted lines when kept)
}

type baselineFile struct {
	SHA256 string   `json:"sha256"`
	Lines  []string `json:"lines,omitempty"`
	Known  bool     `json:"known"` // Lines hold the previous content
}

// splitContent splits file content into lines without their newline.
func splitContent(b []byte) []string {
	s := string(b)
	s = strings.TrimSuffix(s, "\n")
	if s == "" {
		return []string{}
	}
	lines := strings.Split(s, "\n")
	for i, l := range lines {
		lines[i] = strings.TrimSuffix(l, "\r")
	}
	return lines
}

// classifyContent returns the diff status of content (nil = too large) and, for
// "ok", the redacted lines and the number of values hidden.
func classifyContent(p string, content []byte) (status string, lines []string, n int) {
	if content == nil {
		return DiffTooLarge, nil, 0
	}
	if strings.IndexByte(string(content), 0) >= 0 || !utf8.Valid(content) {
		return DiffBinary, nil, 0
	}
	raw := splitContent(content)
	for _, l := range raw {
		if shadowLineRe.MatchString(l) {
			return DiffWithheld, nil, 0
		}
	}
	lines, n = redactLines(p, raw)
	return DiffOK, lines, n
}

// buildDiff compares a file's current content with its baseline entry and
// returns the diff to send (nil for none) and the file's next baseline
// entry. content is nil when the file is too large to read. Before the
// baseline is seeded no diff is sent; a path missing from a seeded baseline
// is a new file and diffs from empty; a changed file whose previous content
// is unknown gets no diff.
func buildDiff(p string, content []byte, sha string, prev *baselineFile, seeded bool) (*ConfigDiff, baselineFile) {
	status, lines, _ := classifyContent(p, content)
	next := baselineFile{SHA256: sha}
	if status == DiffOK {
		size := 0
		for _, l := range lines {
			size += len(l) + 1
		}
		if size <= maxBaselineFileBytes {
			next.Lines, next.Known = lines, true
		}
	}
	if !seeded {
		return nil, next
	}
	var from string
	var old []string
	switch {
	case prev == nil:
		old = []string{}
	case prev.SHA256 == sha:
		return nil, next
	case !prev.Known:
		return nil, next
	default:
		from, old = prev.SHA256, prev.Lines
	}
	d := &ConfigDiff{Status: status, FromSHA256: from}
	if status != DiffOK {
		return d, next
	}
	d.Lines, d.Added, d.Removed, d.Truncated = diffLines(old, lines)
	if d.Added == 0 && d.Removed == 0 && prev != nil {
		return &ConfigDiff{Status: DiffHiddenOnly, FromSHA256: from}, next
	}
	for _, l := range d.Lines {
		d.Redacted += strings.Count(l.Text, redactedMark)
	}
	return d, next
}

// diffJob is one allowlisted file to diff.
type diffJob struct {
	path    string
	content []byte // nil = too large
	sha     string
}

// runDiffs builds the diffs for jobs (sorted by path) against base,
// applying the per-report caps, and returns the diffs by path and the
// baseline to commit. keep lists paths that are still watched but could not
// be read this tick: their baseline entries carry over, so the next good
// read is not mistaken for a new file.
func runDiffs(jobs []diffJob, keep []string, base *diffBaseline) (map[string]*ConfigDiff, *diffBaseline) {
	seeded := base.Version == 1
	next := &diffBaseline{Version: 1, Files: make(map[string]baselineFile, len(jobs))}
	diffs := map[string]*ConfigDiff{}
	okCount, bytes, withLines := 0, 0, 0
	for _, j := range jobs {
		var prev *baselineFile
		if e, ok := base.Files[j.path]; ok {
			prev = &e
		}
		d, entry := buildDiff(j.path, j.content, j.sha, prev, seeded)
		if entry.Known {
			if withLines >= maxBaselineLineFiles {
				entry.Lines, entry.Known = nil, false
			} else {
				withLines++
			}
		}
		next.Files[j.path] = entry
		if d == nil {
			continue
		}
		enc, _ := json.Marshal(d)
		if okCount >= maxDiffsPerReport || bytes+len(enc) > maxDiffReportBytes {
			d = &ConfigDiff{Status: DiffTooMany, FromSHA256: d.FromSHA256, Added: d.Added, Removed: d.Removed}
			enc, _ = json.Marshal(d)
		} else if d.Status == DiffOK {
			okCount++
		}
		bytes += len(enc)
		diffs[j.path] = d
	}
	for _, p := range keep {
		e, ok := base.Files[p]
		if _, done := next.Files[p]; !ok || done {
			continue
		}
		if e.Known {
			if withLines >= maxBaselineLineFiles {
				e.Lines, e.Known = nil, false
			} else {
				withLines++
			}
		}
		next.Files[p] = e
	}
	return diffs, next
}

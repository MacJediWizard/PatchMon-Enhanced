package security

// Config change diffs sent by agents. The agent redacts before sending; the
// server checks the path is allowlisted, validates the shape, re-applies the
// redaction rules as defense in depth and caps the stored size. Keep the
// allowlist and redaction rules in step with
// agent-source-code/internal/integrations/security/configdiff.go; both
// modules test the same testdata/redact_vectors.json.

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"path"
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Diff statuses, matching the agent.
const (
	DiffOK         = "ok"
	DiffTooLarge   = "too_large"
	DiffBinary     = "binary"
	DiffWithheld   = "withheld"
	DiffTooMany    = "too_many"
	DiffHiddenOnly = "hidden_only"
)

// Diff limits.
const (
	maxDiffLineRunes  = 240
	maxDiffLines      = 200
	maxDiffBytes      = 16 << 10
	maxDiffLineNo     = 100000
	maxDiffCount      = 100000
	maxStoredDiffJSON = 32 << 10
)

// DiffLine is one line of a unified diff.
type DiffLine struct {
	Op   string `json:"op"`   // " ", "+", "-"
	N    int    `json:"n"`    // 1-based line number in the new file (" ", "+") or old file ("-")
	Text string `json:"text"` // redacted, <= 240 runes
}

// ConfigDiff is the redacted diff an agent sends for a changed file.
type ConfigDiff struct {
	Status     string     `json:"status"`
	FromSHA256 string     `json:"from_sha256"`
	Lines      []DiffLine `json:"lines,omitempty"`
	Added      int        `json:"added"`
	Removed    int        `json:"removed"`
	Redacted   int        `json:"redacted"`
	Truncated  bool       `json:"truncated,omitempty"`
}

// diffAllowGlobs are the config files whose content may be diffed.
var diffAllowGlobs = []string{
	"/etc/ssh/sshd_config", "/etc/ssh/sshd_config.d/*",
	"/etc/sudoers", "/etc/sudoers.d/*",
	"/usr/local/etc/sudoers", "/usr/local/etc/sudoers.d/*", "/usr/local/etc/doas.conf",
	"/etc/pam.d/sshd", "/etc/pam.d/sudo", "/etc/pam.d/common-auth", "/etc/pam.d/system-auth",
	"/etc/pam.d/su", "/etc/pam.d/system", "/etc/pam.d/login",
	"/etc/crontab", "/etc/cron.d/*",
	"/var/spool/cron/crontabs/*", "/var/spool/cron/*",
	"/var/cron/tabs/*", "/usr/local/etc/cron.d/*",
	"/etc/ld.so.preload",
}

// diffDenyPaths are never accepted for content, whatever the allowlist says.
var diffDenyPaths = []string{
	"/etc/shadow", "/etc/gshadow", "/etc/master.passwd", "/etc/passwd", "/etc/group",
	"/etc/spwd.db", "/etc/pwd.db", "/etc/hosts", "/etc/resolv.conf", "/etc/rc.conf", "/etc/login.conf",
}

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

// DiffAllowed reports whether a diff of path may be stored: an allowlisted
// login, sudo, PAM, cron or preload file, or (unit) a unit file directly in
// /etc/systemd/system or one of its drop-in folders.
func DiffAllowed(p string, unit bool) bool {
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

// Redaction (rules 2 to 7 of the agent).

const redactedMark = "[REDACTED]"

var (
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

// RedactLine re-applies the agent's per-line redaction rules to one stored
// line of path p, and reports whether it changed anything.
func RedactLine(p, s string) (string, bool) {
	r := redactLine(p, s)
	return r, r != s
}

// cutLine shortens a line to maxDiffLineRunes runes.
func cutLine(s string) string {
	if utf8.RuneCountInString(s) <= maxDiffLineRunes {
		return s
	}
	r := []rune(s)
	return string(r[:maxDiffLineRunes-1]) + "…"
}

var errBadDiff = errors.New("invalid config diff")

func badDiff(format string, a ...any) error {
	return fmt.Errorf("%w: %s", errBadDiff, fmt.Sprintf(format, a...))
}

// ValidateDiff checks the shape of a diff an agent sent.
func ValidateDiff(d *ConfigDiff) error {
	if d == nil {
		return badDiff("missing")
	}
	switch d.Status {
	case DiffOK, DiffTooLarge, DiffBinary, DiffWithheld, DiffTooMany, DiffHiddenOnly:
	default:
		return badDiff("unknown status %q", d.Status)
	}
	if d.Status != DiffOK && len(d.Lines) > 0 {
		return badDiff("status %s carries lines", d.Status)
	}
	if len(d.Lines) > maxDiffLines {
		return badDiff("%d lines", len(d.Lines))
	}
	if d.FromSHA256 != "" {
		if len(d.FromSHA256) != 64 {
			return badDiff("from_sha256 must be a sha256 hex digest")
		}
		if _, err := hex.DecodeString(d.FromSHA256); err != nil {
			return badDiff("from_sha256 must be a sha256 hex digest")
		}
	}
	for _, c := range []int{d.Added, d.Removed, d.Redacted} {
		if c < 0 || c > maxDiffCount {
			return badDiff("count %d out of range", c)
		}
	}
	total := 0
	for i, l := range d.Lines {
		if l.Op != " " && l.Op != "+" && l.Op != "-" {
			return badDiff("line %d: op %q", i, l.Op)
		}
		if l.N < 1 || l.N > maxDiffLineNo {
			return badDiff("line %d: n %d", i, l.N)
		}
		if !utf8.ValidString(l.Text) {
			return badDiff("line %d: not utf-8", i)
		}
		if utf8.RuneCountInString(l.Text) > maxDiffLineRunes {
			return badDiff("line %d: too long", i)
		}
		for _, r := range l.Text {
			if r != '\t' && unicode.IsControl(r) {
				return badDiff("line %d: control character", i)
			}
		}
		total += len(l.Text)
	}
	if total > maxDiffBytes {
		return badDiff("%d bytes of text", total)
	}
	return nil
}

// PrepareDiff re-redacts and re-caps a validated diff in place and returns
// the JSON of its lines for storage. ok is false only when nothing valid is
// left to store.
func PrepareDiff(p string, d *ConfigDiff) (lines []byte, ok bool) {
	had := len(d.Lines) > 0
	out := make([]DiffLine, 0, len(d.Lines))
	total := 0
	for _, l := range d.Lines {
		t, changed := RedactLine(p, l.Text)
		if changed {
			d.Redacted += max(1, strings.Count(t, redactedMark)-strings.Count(l.Text, redactedMark))
		}
		t = cutLine(t)
		if total+len(t) > maxDiffBytes {
			d.Truncated = true
			break
		}
		total += len(t)
		out = append(out, DiffLine{Op: l.Op, N: l.N, Text: t})
	}
	d.Redacted = min(d.Redacted, maxDiffCount)
	for {
		b, err := json.Marshal(out)
		if err != nil {
			return nil, false
		}
		if len(b) <= maxStoredDiffJSON {
			if had && len(out) == 0 {
				return nil, false
			}
			d.Lines = out
			return b, true
		}
		out = out[:len(out)-1]
		d.Truncated = true
	}
}

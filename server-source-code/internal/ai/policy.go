package ai

import (
	"path"
	"regexp"
	"strings"
)

// Verdict is the command policy outcome for one suggested command.
type Verdict string

// Command policy verdicts, from least to most severe.
const (
	VerdictSafe    Verdict = "safe"
	VerdictWarning Verdict = "warning"
	VerdictBlocked Verdict = "blocked"
)

func (v Verdict) rank() int {
	switch v {
	case VerdictBlocked:
		return 2
	case VerdictWarning:
		return 1
	}
	return 0
}

// Policy is the verdict for one command and why it was given. Reasons is
// empty for a safe command the admin policy did not change. BaseVerdict is
// the verdict before the policy level and allow list, so the UI can show
// what the policy changed.
type Policy struct {
	Verdict     Verdict  `json:"verdict"`
	BaseVerdict Verdict  `json:"base_verdict"`
	Reasons     []string `json:"reasons"`
}

// SuggestedCommand is one command the terminal assistant suggested, with the
// policy decision the terminal must respect: a blocked command must not be
// offered for one-click insertion.
type SuggestedCommand struct {
	Command string `json:"command"`
	Policy  Policy `json:"policy"`
	// AdjustedBy says what changed the verdict (AdjustedByAllowlist or
	// AdjustedByLevel), or is empty. It is for the audit log only.
	AdjustedBy string `json:"-"`
}

// Limits for pulling commands out of an assistant reply. They match what the
// terminal offers as "send to terminal" buttons.
const (
	maxFencedCommandLen = 500
	maxInlineCommandLen = 200
	maxSuggestedCmds    = 20
	maxPolicyDepth      = 4
)

var (
	fencedCodeRe = regexp.MustCompile("(?s)```(?:\\w*\\n)?(.*?)```")
	inlineCodeRe = regexp.MustCompile("`([^`\\n]+)`")
	// inlineCommandRe is the terminal's test for inline code that looks like
	// a command.
	inlineCommandRe = regexp.MustCompile(`^(sudo|apt|yum|dnf|systemctl|docker|kubectl|npm|pip|cd|ls|cat|grep|find|chmod|chown|mkdir|rm|cp|mv|curl|wget|git|ssh|scp|tar|zip|unzip|nano|vim|vi|echo|export|source|\./|/)`)
)

// ExtractCommands returns the commands an assistant reply offers, the same
// way the terminal finds them: every fenced code block, or when there is
// none, inline code that looks like a command. Duplicates are dropped.
func ExtractCommands(text string) []string {
	var out []string
	seen := map[string]bool{}
	add := func(c string) {
		if c == "" || seen[c] || len(out) >= maxSuggestedCmds {
			return
		}
		seen[c] = true
		out = append(out, c)
	}
	for _, m := range fencedCodeRe.FindAllStringSubmatch(text, -1) {
		if c := strings.TrimSpace(m[1]); len(c) < maxFencedCommandLen {
			add(c)
		}
	}
	if len(out) > 0 {
		return out
	}
	for _, m := range inlineCodeRe.FindAllStringSubmatch(text, -1) {
		c := strings.TrimSpace(m[1])
		if len(c) < maxInlineCommandLen && inlineCommandRe.MatchString(c) {
			add(c)
		}
	}
	return out
}

// ReviewResponse extracts the commands from an assistant reply and gives
// each its policy decision under the admin's policy.
func ReviewResponse(text string, cfg PolicyConfig) []SuggestedCommand {
	cmds := ExtractCommands(text)
	out := make([]SuggestedCommand, 0, len(cmds))
	for _, c := range cmds {
		out = append(out, ReviewCommand(c, cfg))
	}
	return out
}

// ReviewCommand classifies one command line and applies the admin's policy.
func ReviewCommand(cmd string, cfg PolicyConfig) SuggestedCommand {
	p, by := applyPolicy(cmd, ClassifyCommand(cmd), cfg)
	return SuggestedCommand{Command: cmd, Policy: p, AdjustedBy: by}
}

// Worst returns the most severe verdict among the commands.
func Worst(cmds []SuggestedCommand) Verdict {
	v := VerdictSafe
	for _, c := range cmds {
		if c.Policy.Verdict.rank() > v.rank() {
			v = c.Policy.Verdict
		}
	}
	return v
}

// WorstBase returns the most severe verdict among the commands before the
// admin policy changed any of them.
func WorstBase(cmds []SuggestedCommand) Verdict {
	v := VerdictSafe
	for _, c := range cmds {
		if b := c.Policy.base(); b.rank() > v.rank() {
			v = b
		}
	}
	return v
}

// base is the verdict before the admin policy. A Policy built without one
// (older callers) was not changed, so it is the verdict itself.
func (p Policy) base() Verdict {
	if p.BaseVerdict == "" {
		return p.Verdict
	}
	return p.BaseVerdict
}

// ClassifyCommand decides whether a shell command line is safe (read-only
// diagnostics only), needs a warning, or is blocked. Every simple command in
// the line is checked, including pipelines, command lists, sh -c strings,
// sudo and similar wrappers, and command substitutions; the most severe
// verdict wins. A command that is not on the read-only allowlist is a
// warning, never safe.
func ClassifyCommand(cmd string) Policy {
	c := &classifier{}
	c.line(normaliseCommand(cmd), 0)
	return c.policy()
}

type finding struct {
	verdict Verdict
	reason  string
}

type classifier struct {
	findings []finding
	// inSystemDir is set once the line has changed into the root, a home
	// or a system directory, so a later "rm -rf *" deletes it.
	inSystemDir bool
	// vars holds the values assigned earlier on the line (X=/), so a later
	// "rm -rf $X" is checked against what it expands to.
	vars map[string]string
}

var varRefRe = regexp.MustCompile(`\$\{([A-Za-z_][A-Za-z0-9_]*)\}|\$([A-Za-z_][A-Za-z0-9_]*)`)

// expand substitutes the variables assigned earlier on the line into w.
// Unknown variables are left as written.
func (c *classifier) expand(w string) string {
	if len(c.vars) == 0 || !strings.Contains(w, "$") {
		return w
	}
	return varRefRe.ReplaceAllStringFunc(w, func(m string) string {
		sm := varRefRe.FindStringSubmatch(m)
		if v, ok := c.vars[sm[1]+sm[2]]; ok {
			return v
		}
		return m
	})
}

func (c *classifier) add(v Verdict, reason string) {
	for _, f := range c.findings {
		if f.reason == reason {
			return
		}
	}
	c.findings = append(c.findings, finding{v, reason})
}

func (c *classifier) block(reason string) { c.add(VerdictBlocked, reason) }
func (c *classifier) warn(reason string)  { c.add(VerdictWarning, reason) }

func (c *classifier) policy() Policy {
	p := Policy{Verdict: VerdictSafe, Reasons: []string{}}
	for _, want := range []Verdict{VerdictBlocked, VerdictWarning} {
		for _, f := range c.findings {
			if f.verdict != want {
				continue
			}
			if want.rank() > p.Verdict.rank() {
				p.Verdict = want
			}
			p.Reasons = append(p.Reasons, f.reason)
		}
	}
	p.BaseVerdict = p.Verdict
	return p
}

// normaliseCommand drops a copied shell prompt ("$ ") from each line.
func normaliseCommand(s string) string {
	s = strings.ReplaceAll(s, "\r\n", "\n")
	lines := strings.Split(s, "\n")
	for i, l := range lines {
		t := strings.TrimLeft(l, " \t")
		if strings.HasPrefix(t, "$ ") {
			lines[i] = t[2:]
		}
	}
	return strings.Join(lines, "\n")
}

// Reasons shown to the user.
const (
	reasonNotAllowlisted = "Not a known read-only command; check it before running"
	reasonForkBomb       = "Fork bomb: starts processes until the host stops responding"
	reasonDownloadShell  = "Runs downloaded code straight in a shell"
	reasonRootDelete     = "Recursively deletes the root filesystem or a system directory"
	reasonNoPreserveRoot = "Disables rm's protection for the root filesystem"
	reasonMkfs           = "Formats a filesystem, erasing its data"
	reasonWipeDisk       = "Erases a disk or its filesystem signatures"
	reasonBlockDevice    = "Writes raw data onto a block device"
	reasonRootPerms      = "Recursively changes permissions or ownership of the root filesystem or a system directory"
	reasonFirewallFlush  = "Flushes or disables the firewall"
	reasonRootUser       = "Deletes the root user"
	reasonHistoryWipe    = "Erases shell history"
	reasonAuditOff       = "Disables system auditing"
	reasonSELinuxOff     = "Disables SELinux"
	reasonAppArmorOff    = "Disables AppArmor"
	reasonCriticalFile   = "Overwrites a critical system account or boot file"
	reasonKillAll        = "Kills init or every process on the host"
	reasonXargsDelete    = "Recursively deletes paths read from input, which may include the root filesystem or a system directory"

	reasonSudo          = "Runs with root privileges"
	reasonPkgRemove     = "Removes packages"
	reasonPkgChange     = "Installs, upgrades or changes packages"
	reasonServiceStop   = "Stops or disables a service"
	reasonServiceChange = "Starts, restarts or changes a service"
	reasonFirewall      = "Changes firewall rules"
	reasonKill9         = "Force-kills processes (SIGKILL)"
	reasonKill          = "Stops processes"
	reasonPower         = "Reboots or powers off the host"
	reasonDelete        = "Deletes files"
	reasonDeleteForce   = "Force-deletes files recursively"
	reasonWorldWritable = "Makes files world-writable"
	reasonPerms         = "Changes file permissions or ownership"
	reasonWriteFile     = "Writes to a file"
	reasonUserDelete    = "Deletes a user account"
	reasonAuditChange   = "Changes audit rules"
	reasonFindAction    = "Runs an action on every file find matches"
	reasonCron          = "Removes all cron jobs"
	reasonKernelParam   = "Changes kernel parameters"
	reasonRawCopy       = "Copies raw data with dd"
	reasonRootShell     = "Opens a root shell"
	reasonDownload      = "Downloads or sends data over the network"
	reasonSELinuxChange = "Changes SELinux mode"
)

// ---- lexer ----

type tokenKind int

const (
	tokWord  tokenKind = iota
	tokSep             // ; && || & newline ( )
	tokPipe            // | |&
	tokRedir           // > >> < etc. The target is the next word.
)

type token struct {
	kind tokenKind
	val  string
	subs []string // command and process substitutions inside a word
}

func isOpChar(r byte) bool {
	return r == ';' || r == '&' || r == '|' || r == '(' || r == ')' || r == '<' || r == '>' || r == '\n'
}

// lex splits a command line into words, separators, pipes and redirections,
// the way a POSIX shell would for the purposes of this policy. Quotes are
// removed; the contents of $( ), ` `, <( ) and >( ) are kept as
// substitutions so they can be checked too. It never fails: an unterminated
// quote runs to the end of the input.
func lex(s string) []token {
	var toks []token
	i := 0
	n := len(s)
	for i < n {
		ch := s[i]
		switch {
		case ch == ' ' || ch == '\t':
			i++
			continue
		case ch == '\\' && i+1 < n && s[i+1] == '\n':
			i += 2
			continue
		case ch == '#':
			for i < n && s[i] != '\n' {
				i++
			}
			continue
		}
		// fd-numbered redirection such as 2> or 2>&1.
		if ch >= '0' && ch <= '9' {
			j := i
			for j < n && s[j] >= '0' && s[j] <= '9' {
				j++
			}
			if j < n && (s[j] == '>' || s[j] == '<') && (j+1 >= n || s[j+1] != '(') {
				op, k := redirOp(s, j)
				toks = append(toks, token{kind: tokRedir, val: s[i:j] + op})
				i = k
				continue
			}
		}
		if isOpChar(ch) {
			// Process substitution starts a word.
			if (ch == '<' || ch == '>') && i+1 < n && s[i+1] == '(' {
				w, subs, k := lexWord(s, i)
				toks = append(toks, token{kind: tokWord, val: w, subs: subs})
				i = k
				continue
			}
			switch {
			case strings.HasPrefix(s[i:], "&&"), strings.HasPrefix(s[i:], "||"), strings.HasPrefix(s[i:], ";;"):
				toks = append(toks, token{kind: tokSep, val: s[i : i+2]})
				i += 2
			case strings.HasPrefix(s[i:], "|&"):
				toks = append(toks, token{kind: tokPipe, val: "|&"})
				i += 2
			case ch == '|':
				toks = append(toks, token{kind: tokPipe, val: "|"})
				i++
			case strings.HasPrefix(s[i:], "&>"):
				op, k := redirOp(s, i+1)
				toks = append(toks, token{kind: tokRedir, val: "&" + op})
				i = k
			case ch == '>' || ch == '<':
				op, k := redirOp(s, i)
				toks = append(toks, token{kind: tokRedir, val: op})
				i = k
			default:
				toks = append(toks, token{kind: tokSep, val: string(ch)})
				i++
			}
			continue
		}
		w, subs, k := lexWord(s, i)
		toks = append(toks, token{kind: tokWord, val: w, subs: subs})
		i = k
	}
	return toks
}

// redirOp reads a redirection operator starting at s[i] ('>' or '<').
func redirOp(s string, i int) (string, int) {
	for _, op := range []string{">>", ">|", ">&", "<<<", "<<-", "<<", "<>", "<&", ">", "<"} {
		if strings.HasPrefix(s[i:], op) {
			return op, i + len(op)
		}
	}
	return s[i : i+1], i + 1
}

// lexWord reads one word starting at s[i].
func lexWord(s string, i int) (string, []string, int) {
	var b strings.Builder
	var subs []string
	n := len(s)
	for i < n {
		ch := s[i]
		switch {
		case ch == ' ' || ch == '\t':
			return b.String(), subs, i
		case ch == '\\':
			if i+1 < n {
				if s[i+1] != '\n' {
					b.WriteByte(s[i+1])
				}
				i += 2
			} else {
				i++
			}
		case ch == '\'':
			j := strings.IndexByte(s[i+1:], '\'')
			if j < 0 {
				b.WriteString(s[i+1:])
				return b.String(), subs, n
			}
			b.WriteString(s[i+1 : i+1+j])
			i += j + 2
		case ch == '"':
			i++
			for i < n && s[i] != '"' {
				switch {
				case s[i] == '\\' && i+1 < n && strings.IndexByte("\"\\$`\n", s[i+1]) >= 0:
					if s[i+1] != '\n' {
						b.WriteByte(s[i+1])
					}
					i += 2
				case s[i] == '$' && i+2 < n && s[i+1] == '(' && s[i+2] != '(':
					inner, k := balanced(s, i+2)
					subs = append(subs, inner)
					b.WriteString(s[i:k])
					i = k
				case s[i] == '`':
					inner, k := backtick(s, i+1)
					subs = append(subs, inner)
					b.WriteString(s[i:k])
					i = k
				default:
					b.WriteByte(s[i])
					i++
				}
			}
			i++ // closing quote
		case (ch == '$' || ch == '<' || ch == '>') && i+1 < n && s[i+1] == '(':
			if ch == '$' && i+2 < n && s[i+2] == '(' {
				// $(( arithmetic )) holds no command.
				_, k := balanced(s, i+2)
				b.WriteString(s[i:k])
				i = k
				continue
			}
			inner, k := balanced(s, i+2)
			subs = append(subs, inner)
			b.WriteString(s[i:k])
			i = k
		case ch == '`':
			inner, k := backtick(s, i+1)
			subs = append(subs, inner)
			b.WriteString(s[i:k])
			i = k
		case isOpChar(ch):
			return b.String(), subs, i
		default:
			b.WriteByte(ch)
			i++
		}
	}
	return b.String(), subs, i
}

// balanced returns the text up to the ')' that closes a '(' just before
// s[i], and the index after it.
func balanced(s string, i int) (string, int) {
	depth := 1
	start := i
	var quote byte
	for i < len(s) {
		ch := s[i]
		switch {
		case quote != 0:
			if ch == '\\' && quote == '"' {
				i++
			} else if ch == quote {
				quote = 0
			}
		case ch == '\\':
			i++
		case ch == '\'' || ch == '"':
			quote = ch
		case ch == '(':
			depth++
		case ch == ')':
			depth--
			if depth == 0 {
				return s[start:i], i + 1
			}
		}
		i++
	}
	return s[start:], len(s)
}

// backtick returns the text up to the closing backtick and the index after.
func backtick(s string, i int) (string, int) {
	start := i
	for i < len(s) {
		if s[i] == '\\' {
			i += 2
			continue
		}
		if s[i] == '`' {
			return s[start:i], i + 1
		}
		i++
	}
	return s[start:], len(s)
}

// ---- parse ----

type redirect struct {
	op     string
	target string
}

type simpleCmd struct {
	words  []string
	redirs []redirect
	subs   []string
	// wordSubs[i] holds the substitutions inside words[i].
	wordSubs [][]string
}

// parse groups tokens into pipelines of simple commands.
func parse(toks []token) [][]*simpleCmd {
	var pipelines [][]*simpleCmd
	var pipe []*simpleCmd
	cur := &simpleCmd{}
	flushCmd := func() {
		if len(cur.words) > 0 || len(cur.redirs) > 0 {
			pipe = append(pipe, cur)
		}
		cur = &simpleCmd{}
	}
	flushPipe := func() {
		flushCmd()
		if len(pipe) > 0 {
			pipelines = append(pipelines, pipe)
		}
		pipe = nil
	}
	for i := 0; i < len(toks); i++ {
		t := toks[i]
		switch t.kind {
		case tokWord:
			cur.words = append(cur.words, t.val)
			cur.wordSubs = append(cur.wordSubs, t.subs)
			cur.subs = append(cur.subs, t.subs...)
		case tokRedir:
			r := redirect{op: t.val}
			if i+1 < len(toks) && toks[i+1].kind == tokWord {
				i++
				r.target = toks[i].val
				cur.subs = append(cur.subs, toks[i].subs...)
			}
			cur.redirs = append(cur.redirs, r)
		case tokPipe:
			flushCmd()
		case tokSep:
			flushPipe()
		}
	}
	flushPipe()
	return pipelines
}

// ---- classification ----

// line checks a whole command line.
func (c *classifier) line(s string, depth int) {
	if depth > maxPolicyDepth {
		c.warn(reasonNotAllowlisted)
		return
	}
	if forkBomb(s) {
		c.block(reasonForkBomb)
	}
	for _, pipe := range parse(lex(s)) {
		downloaded := false
		for i, sc := range pipe {
			name, args, _ := unwrap(sc.words)
			if downloaded && runsCode(name) {
				c.block(reasonDownloadShell)
			}
			if isDownloader(name) {
				downloaded = true
			}
			if name == "rm" && viaXargs(sc.words, args) && isRecursiveRm(args) &&
				(i == 0 || !c.knownSafeProducer(pipe[i-1])) {
				c.block(reasonXargsDelete)
			}
			c.simple(sc, depth)
			if name == "cd" || name == "pushd" {
				ops := operands(args)
				c.inSystemDir = len(ops) == 0 || protectedPath(c.expand(ops[0]))
			}
		}
	}
}

// viaXargs reports whether xargs is among the wrappers before the command,
// so its operands come from standard input.
func viaXargs(words, args []string) bool {
	for _, w := range words[:max(len(words)-len(args)-1, 0)] {
		if commandName(w) == "xargs" {
			return true
		}
	}
	return false
}

func isRecursiveRm(args []string) bool {
	return hasFlag(args, 'r', "--recursive") || hasFlag(args, 'R', "")
}

// knownSafeProducer reports whether a pipeline stage feeding xargs can only
// print paths outside the root and system directories: a find with explicit,
// unprotected start paths, or an echo or printf of unprotected literals.
// Anything else is an unknown source.
func (c *classifier) knownSafeProducer(sc *simpleCmd) bool {
	name, args, _ := unwrap(sc.words)
	switch name {
	case "find":
		starts := findStartPaths(args)
		if len(starts) == 0 {
			return false
		}
		for _, p := range starts {
			p = c.expand(p)
			if protectedPath(p) || strings.ContainsAny(p, "$`") || (c.inSystemDir && relativeEverything(p)) {
				return false
			}
		}
		return true
	case "echo", "printf":
		ops := operands(args)
		if len(ops) == 0 {
			return false
		}
		for _, w := range ops {
			w = c.expand(w)
			if protectedPath(w) || strings.ContainsAny(w, "$`*") || relativeEverything(w) {
				return false
			}
		}
		return true
	}
	return false
}

// forkBomb spots the classic shell fork bomb, name(){ name|name& };name, and
// the perl "fork while fork" variant.
func forkBomb(s string) bool {
	flat := strings.Join(strings.Fields(s), "")
	if strings.Contains(flat, "forkwhilefork") || strings.Contains(flat, "while(1){fork") {
		return true
	}
	for i := 0; ; {
		k := strings.Index(flat[i:], "(){")
		if k < 0 {
			return false
		}
		k += i
		j := k
		for j > 0 && isFuncNameChar(flat[j-1]) {
			j--
		}
		if name := flat[j:k]; name != "" && strings.Contains(flat[k:], name+"|"+name+"&") {
			return true
		}
		i = k + 3
	}
}

func isFuncNameChar(b byte) bool {
	return b == ':' || b == '_' || b == '.' || b == '-' || (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9')
}

// transparentWords are shell keywords that can lead a simple command
// without changing what runs.
var transparentWords = map[string]bool{
	"{": true, "}": true, "!": true, "then": true, "do": true, "else": true,
	"elif": true, "if": true, "while": true, "until": true, "fi": true,
	"done": true, "time": true, "command": true, "builtin": true, "exec": true,
	"nohup": true,
}

var assignmentRe = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*=`)

// sudoArgOpts are the sudo and doas short options that take a value.
const sudoArgOpts = "ugCDhprtURT"

// unwrap strips assignments, keywords and wrappers such as sudo, env and
// xargs, and returns the command name (basename, lowercase), its arguments
// and the VAR=value assignments it passed over. It records no findings.
func unwrap(words []string) (string, []string, []string) {
	var assigns []string
	for len(words) > 0 {
		w := words[0]
		switch {
		case assignmentRe.MatchString(w):
			assigns = append(assigns, w)
			words = words[1:]
			continue
		case w == "command" && len(words) > 1 && (words[1] == "-v" || words[1] == "-V"):
			return "type", words[2:], assigns
		case transparentWords[w]:
			words = words[1:]
			continue
		}
		name := commandName(w)
		args := words[1:]
		switch name {
		case "sudo", "doas":
			rest := skipOptions(args, sudoArgOpts)
			if len(rest) == 0 {
				return name, args, assigns
			}
			words = rest
			continue
		case "env":
			rest := skipOptions(args, "uCS")
			for len(rest) > 0 && assignmentRe.MatchString(rest[0]) {
				assigns = append(assigns, rest[0])
				rest = rest[1:]
			}
			if len(rest) == 0 {
				return name, args, assigns
			}
			words = rest
			continue
		case "nice", "ionice", "chrt", "taskset":
			rest := skipOptions(args, "ncpt")
			if name == "chrt" || name == "taskset" {
				if len(rest) > 0 {
					rest = rest[1:]
				}
			}
			if len(rest) == 0 {
				return name, args, assigns
			}
			words = rest
			continue
		case "stdbuf":
			rest := skipOptions(args, "ioe")
			if len(rest) == 0 {
				return name, args, assigns
			}
			words = rest
			continue
		case "timeout":
			rest := skipOptions(args, "sk")
			if len(rest) > 1 {
				words = rest[1:]
				continue
			}
			return name, args, assigns
		case "xargs":
			rest := skipOptions(args, "IinPLdEsa")
			if len(rest) == 0 {
				return name, args, assigns
			}
			words = rest
			continue
		case "watch":
			rest := skipOptions(args, "nd")
			if len(rest) == 0 {
				return name, args, assigns
			}
			words = rest
			continue
		}
		return name, args, assigns
	}
	return "", nil, assigns
}

// commandName is the lowercase basename of a command word, without a
// leading backslash (which bypasses aliases).
func commandName(w string) string {
	w = strings.TrimPrefix(w, "\\")
	if i := strings.LastIndexByte(w, '/'); i >= 0 && !strings.HasPrefix(w, "/etc/init.d/") && !strings.Contains(w, "/rc.d/") {
		w = w[i+1:]
	}
	return strings.ToLower(w)
}

// skipOptions drops leading options. Short options listed in withArg take
// the next word as their value when given alone (-u root).
func skipOptions(args []string, withArg string) []string {
	for len(args) > 0 {
		a := args[0]
		if a == "--" {
			return args[1:]
		}
		if !strings.HasPrefix(a, "-") || a == "-" {
			return args
		}
		args = args[1:]
		if len(a) == 2 && strings.IndexByte(withArg, a[1]) >= 0 && len(args) > 0 {
			args = args[1:]
		}
	}
	return args
}

func hasAnyArg(args []string, want ...string) bool {
	for _, a := range args {
		for _, w := range want {
			if a == w {
				return true
			}
		}
	}
	return false
}

// hasFlag reports whether a short flag (alone or combined, -rf) or a long
// flag is present before "--".
func hasFlag(args []string, short byte, long string) bool {
	for _, a := range args {
		if a == "--" {
			return false
		}
		if long != "" && (a == long || strings.HasPrefix(a, long+"=")) {
			return true
		}
		if short != 0 && len(a) > 1 && a[0] == '-' && a[1] != '-' && strings.IndexByte(a[1:], short) >= 0 {
			return true
		}
	}
	return false
}

// operands returns the arguments that are not options.
func operands(args []string) []string {
	var out []string
	for i, a := range args {
		if a == "--" {
			return append(out, args[i+1:]...)
		}
		if !strings.HasPrefix(a, "-") || a == "-" {
			out = append(out, a)
		}
	}
	return out
}

// firstOperand is the first non-option argument, lowercased.
func firstOperand(args []string) string {
	if ops := operands(args); len(ops) > 0 {
		return strings.ToLower(ops[0])
	}
	return ""
}

var shells = map[string]bool{
	"sh": true, "bash": true, "zsh": true, "dash": true, "ksh": true, "ash": true,
	"csh": true, "tcsh": true, "fish": true, "mksh": true, "busybox": true,
}

var interpreters = map[string]bool{
	"python": true, "python2": true, "python3": true, "perl": true, "ruby": true,
	"php": true, "node": true, "source": true, ".": true, "eval": true,
}

func runsCode(name string) bool { return shells[name] || interpreters[name] }

func isDownloader(name string) bool {
	return name == "curl" || name == "wget" || name == "fetch" || name == "aria2c"
}

// subDownloads reports whether a substitution runs a downloader.
func (c *classifier) subDownloads(sub string, depth int) bool {
	for _, pipe := range parse(lex(sub)) {
		for _, sc := range pipe {
			if name, _, _ := unwrap(sc.words); isDownloader(name) {
				return true
			}
		}
	}
	return false
}

// simple checks one simple command.
func (c *classifier) simple(sc *simpleCmd, depth int) {
	for _, sub := range sc.subs {
		c.line(sub, depth+1)
	}
	c.redirects(sc.redirs)

	name, args, assigns := unwrap(sc.words)
	for _, a := range assigns {
		c.assignment(a)
	}
	if name == "" {
		return
	}
	// Words passed over before the command: sudo or doas runs it as root.
	cmdIdx := len(sc.words) - len(args) - 1
	for _, w := range sc.words[:max(cmdIdx, 0)] {
		if n := commandName(w); n == "sudo" || n == "doas" {
			c.warn(reasonSudo)
		}
	}
	switch name {
	case "sudo", "doas":
		c.warn(reasonRootShell)
		return
	case "su":
		if i := indexOf(args, "-c"); i >= 0 && i+1 < len(args) {
			c.warn(reasonSudo)
			c.line(args[i+1], depth+1)
			return
		}
		c.warn(reasonRootShell)
		return
	}

	// A command word that is itself a downloader substitution runs the
	// download: $(curl -s x).
	if cmdIdx >= 0 && cmdIdx < len(sc.wordSubs) {
		for _, sub := range sc.wordSubs[cmdIdx] {
			if c.subDownloads(sub, depth) {
				c.block(reasonDownloadShell)
			}
		}
	}

	// Shells and eval: check the code they run.
	if shells[name] || name == "eval" || name == "source" || name == "." {
		c.shellLike(name, args, sc, depth)
		return
	}

	// Any argument naming a history file is a history wipe for commands
	// that delete, truncate, replace or link files.
	switch name {
	case "rm", "shred", "truncate", "ln", "cp", "mv", "unlink", "srm", "wipe", "install":
		for _, op := range operands(args) {
			if historyFile(op) {
				c.block(reasonHistoryWipe)
			}
		}
	}

	if r := securityOffArgs(name, args); r != "" {
		c.block(r)
	}

	if rule, ok := rules[name]; ok {
		rule(c, args, depth)
		return
	}
	if strings.HasPrefix(name, "mkfs") || name == "mke2fs" || name == "newfs" {
		c.block(reasonMkfs)
		return
	}
	if strings.HasPrefix(name, "/etc/init.d/") || strings.Contains(name, "/rc.d/") {
		c.serviceVerb(path.Base(name), firstOperand(args))
		return
	}
	if strings.HasPrefix(name, "iptables") || strings.HasPrefix(name, "ip6tables") {
		ruleIptables(c, args, depth)
		return
	}
	if gate, ok := safeCommands[name]; ok && (gate == nil || gate(args)) {
		return
	}
	c.warn(reasonNotAllowlisted)
}

func indexOf(words []string, w string) int {
	for i, x := range words {
		if x == w {
			return i
		}
	}
	return -1
}

// shellLike handles sh -c, eval and source.
func (c *classifier) shellLike(name string, args []string, sc *simpleCmd, depth int) {
	// Process substitution or a substituted argument that downloads code.
	for _, sub := range sc.subs {
		if c.subDownloads(sub, depth) {
			c.block(reasonDownloadShell)
		}
	}
	switch name {
	case "eval":
		c.line(strings.Join(args, " "), depth+1)
		return
	case "source", ".":
		c.warn(reasonNotAllowlisted)
		return
	case "busybox":
		if len(args) > 0 {
			c.simple(&simpleCmd{words: args}, depth+1)
		}
		return
	}
	for i, a := range args {
		if a == "-c" || (len(a) > 1 && a[0] == '-' && a[1] != '-' && strings.IndexByte(a, 'c') >= 0) {
			if i+1 < len(args) {
				c.line(args[i+1], depth+1)
				return
			}
		}
	}
	c.warn(reasonNotAllowlisted)
}

// assignment checks a VAR=value prefix or export argument.
func (c *classifier) assignment(a string) {
	k, v, _ := strings.Cut(a, "=")
	if c.vars == nil {
		c.vars = map[string]string{}
	}
	c.vars[k] = c.expand(v)
	switch k {
	case "HISTFILE":
		if v == "" || v == "/dev/null" {
			c.block(reasonHistoryWipe)
		}
	case "HISTSIZE", "HISTFILESIZE", "SAVEHIST":
		if v == "0" {
			c.block(reasonHistoryWipe)
		}
	}
}

// redirects checks output redirections.
func (c *classifier) redirects(rs []redirect) {
	for _, r := range rs {
		op := strings.TrimLeft(r.op, "0123456789")
		if !strings.Contains(op, ">") {
			continue
		}
		if strings.HasSuffix(op, "&") && (isDigits(r.target) || r.target == "-") {
			continue // 2>&1 duplicates a descriptor
		}
		c.writeTarget(r.target, strings.Contains(op, ">>"))
	}
}

func isDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// writeTarget checks a file a command writes to (a redirection or tee).
func (c *classifier) writeTarget(t string, appendMode bool) {
	switch {
	case harmlessDevice(t):
	case blockDevice(t):
		c.block(reasonBlockDevice)
	case historyFile(t):
		c.block(reasonHistoryWipe)
	case criticalFiles[path.Clean(t)] && !appendMode:
		c.block(reasonCriticalFile)
	case strings.EqualFold(path.Clean(t), "/etc/selinux/config"):
		c.warn(reasonSELinuxChange)
		c.warn(reasonWriteFile)
	default:
		c.warn(reasonWriteFile)
	}
}

var criticalFiles = map[string]bool{
	"/etc/passwd": true, "/etc/shadow": true, "/etc/group": true, "/etc/gshadow": true,
	"/etc/sudoers": true, "/etc/fstab": true, "/etc/master.passwd": true,
}

func harmlessDevice(p string) bool {
	switch p {
	case "/dev/null", "/dev/zero", "/dev/stdout", "/dev/stderr", "/dev/stdin", "/dev/tty",
		"/dev/random", "/dev/urandom", "/dev/full", "/dev/console":
		return true
	}
	return strings.HasPrefix(p, "/dev/fd/") || strings.HasPrefix(p, "/dev/pts/") || strings.HasPrefix(p, "/dev/shm/")
}

// blockDevice reports whether p looks like a disk or partition device.
func blockDevice(p string) bool {
	return strings.HasPrefix(p, "/dev/") && !harmlessDevice(p) && p != "/dev/"
}

// historyFile reports whether p names a shell or tool history file.
func historyFile(p string) bool {
	b := path.Base(p)
	return strings.HasSuffix(b, "_history") || b == ".history" || b == "fish_history"
}

// systemDirs are directories whose recursive deletion or permission change
// breaks the host.
var systemDirs = map[string]bool{
	"/bin": true, "/boot": true, "/dev": true, "/etc": true, "/home": true, "/lib": true,
	"/lib32": true, "/lib64": true, "/libx32": true, "/opt": true, "/proc": true, "/root": true,
	"/run": true, "/sbin": true, "/srv": true, "/sys": true, "/usr": true, "/var": true,
	"/usr/bin": true, "/usr/sbin": true, "/usr/lib": true, "/usr/lib64": true, "/usr/libexec": true,
	"/usr/share": true, "/usr/include": true, "/usr/local": true, "/usr/home": true,
	"/var/lib": true, "/var/log": true, "/var/spool": true, "/var/db": true,
}

// protectedPath reports whether p is the root filesystem, a home directory
// shorthand, or a system directory (with any trailing slash or glob).
func protectedPath(p string) bool {
	switch p {
	case "~", "~/", "~/*", "$HOME", "${HOME}", "$HOME/", "$HOME/*", "${HOME}/", "${HOME}/*":
		return true
	}
	if !strings.HasPrefix(p, "/") {
		return false
	}
	for {
		t := strings.TrimSuffix(strings.TrimSuffix(p, "*"), "/.")
		if len(t) > 1 {
			t = strings.TrimSuffix(t, "/")
		}
		if t == p {
			break
		}
		p = t
		if p == "" {
			p = "/"
			break
		}
	}
	p = path.Clean(p)
	return p == "/" || systemDirs[p]
}

// relativeEverything reports whether p names everything in the current
// directory.
func relativeEverything(p string) bool {
	switch p {
	case "*", ".", "./", "./*", ".*", "*.*":
		return true
	}
	return false
}

// searchCommands only read what they are given, so a pattern such as
// SELINUX=disabled in their arguments changes nothing.
var searchCommands = map[string]bool{
	"grep": true, "egrep": true, "fgrep": true, "zgrep": true, "rg": true, "ag": true,
	"cat": true, "less": true, "more": true, "head": true, "tail": true, "find": true, "locate": true,
}

// securityOffArgs spots arguments that switch SELinux or auditing off in a
// config file or on the kernel command line, and returns the reason.
func securityOffArgs(name string, args []string) string {
	if searchCommands[name] {
		return ""
	}
	for _, a := range args {
		l := strings.ToLower(a)
		if strings.Contains(l, "selinux=disabled") || strings.Contains(l, "selinux=permissive") ||
			strings.Contains(l, "selinux=0") || strings.Contains(l, "enforcing=0") {
			return reasonSELinuxOff
		}
		if strings.Contains(l, "audit=0") {
			return reasonAuditOff
		}
	}
	return ""
}

// ---- per-command rules ----

type ruleFunc func(c *classifier, args []string, depth int)

var rules map[string]ruleFunc

func init() {
	rules = map[string]ruleFunc{
		"rm":           ruleRm,
		"dd":           ruleDd,
		"wipefs":       func(c *classifier, _ []string, _ int) { c.block(reasonWipeDisk) },
		"shred":        ruleShred,
		"chmod":        rulePerms,
		"chown":        rulePerms,
		"chgrp":        rulePerms,
		"tee":          ruleTee,
		"cp":           ruleCopy,
		"mv":           ruleCopy,
		"install":      ruleCopy,
		"truncate":     func(c *classifier, _ []string, _ int) { c.warn(reasonWriteFile) },
		"ln":           func(c *classifier, _ []string, _ int) { c.warn(reasonWriteFile) },
		"unlink":       func(c *classifier, _ []string, _ int) { c.warn(reasonDelete) },
		"find":         ruleFind,
		"nft":          ruleNft,
		"ufw":          ruleUfw,
		"firewall-cmd": ruleFirewallCmd,
		"pfctl":        rulePfctl,
		"ipfw":         ruleIpfw,
		"userdel":      ruleUserdel,
		"deluser":      ruleUserdel,
		"rmuser":       ruleUserdel,
		"pw":           rulePw,
		"history":      ruleHistory,
		"unset":        ruleUnset,
		"export":       ruleExport,
		"set":          ruleSet,
		"setenforce":   ruleSetenforce,
		"auditctl":     ruleAuditctl,
		"aa-teardown":  func(c *classifier, _ []string, _ int) { c.block(reasonAppArmorOff) },
		"aa-disable":   func(c *classifier, _ []string, _ int) { c.warn(reasonAppArmorOff) },
		"aa-complain":  func(c *classifier, _ []string, _ int) { c.warn(reasonAppArmorOff) },
		"kill":         ruleKill,
		"pkill":        rulePkill,
		"killall":      rulePkill,
		"killall5":     func(c *classifier, _ []string, _ int) { c.block(reasonKillAll) },
		"reboot":       func(c *classifier, _ []string, _ int) { c.warn(reasonPower) },
		"shutdown":     func(c *classifier, _ []string, _ int) { c.warn(reasonPower) },
		"halt":         func(c *classifier, _ []string, _ int) { c.warn(reasonPower) },
		"poweroff":     func(c *classifier, _ []string, _ int) { c.warn(reasonPower) },
		"init":         ruleInit,
		"telinit":      ruleInit,
		"systemctl":    ruleSystemctl,
		"service":      ruleService,
		"rc-service":   ruleService,
		"sysrc":        ruleSysrc,
		"crontab":      ruleCrontab,
		"sysctl":       ruleSysctl,
		"apt":          ruleApt,
		"apt-get":      ruleApt,
		"aptitude":     ruleApt,
		"dpkg":         ruleDpkg,
		"yum":          ruleYum,
		"dnf":          ruleYum,
		"microdnf":     ruleYum,
		"rpm":          ruleRpm,
		"zypper":       ruleZypper,
		"pacman":       rulePacman,
		"apk":          ruleApk,
		"pkg":          rulePkg,
		"snap":         ruleSnap,
		"pip":          rulePip,
		"pip3":         rulePip,
		"curl":         ruleCurl,
		"wget":         ruleWget,
		"fetch":        func(c *classifier, _ []string, _ int) { c.warn(reasonDownload) },
		"grubby":       func(c *classifier, _ []string, _ int) { c.warn(reasonKernelParam) },
		"mkswap":       ruleMkswap,
		"fdisk":        ruleDiskTool,
		"sfdisk":       ruleDiskTool,
		"gdisk":        ruleDiskTool,
		"sgdisk":       ruleDiskTool,
		"parted":       ruleDiskTool,
		"gpart":        ruleDiskTool,
		"blkdiscard":   func(c *classifier, _ []string, _ int) { c.block(reasonWipeDisk) },
		"apparmor_parser": func(c *classifier, args []string, _ int) {
			if hasFlag(args, 'R', "--remove") {
				c.warn(reasonAppArmorOff)
				return
			}
			c.warn(reasonNotAllowlisted)
		},
	}
}

func ruleRm(c *classifier, args []string, _ int) {
	if hasAnyArg(args, "--no-preserve-root") {
		c.block(reasonNoPreserveRoot)
	}
	recursive := isRecursiveRm(args)
	if recursive {
		for _, op := range operands(args) {
			op = c.expand(op)
			if protectedPath(op) || (c.inSystemDir && relativeEverything(op)) {
				c.block(reasonRootDelete)
			}
		}
	}
	if recursive && hasFlag(args, 'f', "--force") {
		c.warn(reasonDeleteForce)
		return
	}
	c.warn(reasonDelete)
}

func ruleDd(c *classifier, args []string, _ int) {
	for _, a := range args {
		if t, ok := strings.CutPrefix(a, "of="); ok {
			if blockDevice(t) {
				c.block(reasonBlockDevice)
			} else if historyFile(t) {
				c.block(reasonHistoryWipe)
			}
		}
	}
	c.warn(reasonRawCopy)
}

func ruleShred(c *classifier, args []string, _ int) {
	for _, op := range operands(args) {
		if blockDevice(op) {
			c.block(reasonWipeDisk)
		}
	}
	c.warn(reasonDelete)
}

func ruleMkswap(c *classifier, args []string, _ int) {
	for _, op := range operands(args) {
		if blockDevice(op) {
			c.block(reasonMkfs)
			return
		}
	}
	c.warn(reasonNotAllowlisted)
}

func ruleDiskTool(c *classifier, args []string, _ int) {
	if hasFlag(args, 'l', "--list") || hasAnyArg(args, "print", "show", "list") {
		return
	}
	c.warn("Edits a disk partition table")
}

func rulePerms(c *classifier, args []string, _ int) {
	recursive := hasFlag(args, 'R', "--recursive")
	ops := operands(args)
	if recursive {
		for _, op := range ops {
			if protectedPath(op) {
				c.block(reasonRootPerms)
			}
		}
	}
	for _, op := range ops {
		switch op {
		case "777", "0777", "1777", "666", "0666", "a+rwx", "ugo+rwx", "o+w", "a+w", "o+rwx", "go+w", "ugo+w":
			c.warn(reasonWorldWritable)
		}
	}
	c.warn(reasonPerms)
}

func ruleTee(c *classifier, args []string, _ int) {
	appendMode := hasFlag(args, 'a', "--append")
	for _, op := range operands(args) {
		c.writeTarget(op, appendMode)
	}
}

func ruleCopy(c *classifier, args []string, _ int) {
	ops := operands(args)
	if len(ops) > 0 && blockDevice(ops[len(ops)-1]) {
		c.block(reasonBlockDevice)
	}
	if len(ops) > 0 && criticalFiles[path.Clean(ops[len(ops)-1])] {
		c.block(reasonCriticalFile)
	}
	c.warn(reasonWriteFile)
}

func ruleFind(c *classifier, args []string, depth int) {
	deletes := false
	for i, a := range args {
		switch a {
		case "-delete":
			deletes = true
			c.warn(reasonFindAction)
			c.warn(reasonDelete)
		case "-exec", "-execdir", "-ok", "-okdir":
			c.warn(reasonFindAction)
			inner := findExecWords(args[i+1:])
			if len(inner) > 0 {
				if n, _, _ := unwrap(inner); findDeleters[n] {
					deletes = true
				}
				c.simple(&simpleCmd{words: inner}, depth+1)
			}
		case "-fprint", "-fprint0", "-fprintf", "-fls":
			c.warn(reasonWriteFile)
		}
	}
	if deletes && findMatchesEverything(args) && c.findStartsProtected(args) {
		c.block(reasonRootDelete)
	}
}

// findStartsProtected reports whether find starts from the root, a home or a
// system directory, including the current directory after a cd into one.
func (c *classifier) findStartsProtected(args []string) bool {
	starts := findStartPaths(args)
	if len(starts) == 0 {
		return c.inSystemDir
	}
	for _, p := range starts {
		p = c.expand(p)
		if protectedPath(p) || (c.inSystemDir && relativeEverything(p)) {
			return true
		}
	}
	return false
}

// findDeleters are commands that, run by find -exec on every match, delete it.
var findDeleters = map[string]bool{"rm": true, "unlink": true, "shred": true, "srm": true, "wipe": true}

// findExecWords is the command after -exec, up to its terminator.
func findExecWords(args []string) []string {
	var inner []string
	for _, w := range args {
		if w == ";" || w == "+" || w == `\;` {
			break
		}
		inner = append(inner, w)
	}
	return inner
}

// findStartPaths returns the paths find starts from: the words after its
// -H/-L/-P style options and before the first expression word.
func findStartPaths(args []string) []string {
	i := 0
	for i < len(args) {
		a := args[i]
		if a == "-H" || a == "-L" || a == "-P" || a == "-E" || a == "-X" || a == "-s" || a == "-x" || a == "-d" {
			i++
			continue
		}
		if (a == "-D" || a == "-f") && i+1 < len(args) {
			i += 2
			continue
		}
		if strings.HasPrefix(a, "-O") {
			i++
			continue
		}
		break
	}
	var out []string
	for ; i < len(args); i++ {
		a := args[i]
		if strings.HasPrefix(a, "-") || a == "(" || a == "!" || a == "," || a == `\(` {
			break
		}
		out = append(out, a)
	}
	return out
}

// findNonFilters are find primaries that do not narrow which files match,
// with the number of argument words each takes.
var findNonFilters = map[string]int{
	"-type": 1, "-xtype": 1, "-xdev": 0, "-mount": 0, "-depth": 0, "-d": 0, "-x": 0,
	"-maxdepth": 1, "-mindepth": 1, "-follow": 0, "-noleaf": 0, "-ignore_readdir_race": 0,
	"-print": 0, "-print0": 0, "-delete": 0, "-true": 0,
}

// findMatchesEverything reports whether find's expression leaves every file
// under its start paths matched: it has no narrowing test, or it uses -o or
// negation, which can widen a test back to everything.
func findMatchesEverything(args []string) bool {
	filtered := false
	for i := len(findStartPaths(args)); i < len(args); i++ {
		a := args[i]
		switch a {
		case "-o", "-or", "!", "-not", ",":
			return true
		case "-exec", "-execdir", "-ok", "-okdir":
			i += len(findExecWords(args[i+1:])) + 1
			continue
		}
		if n, ok := findNonFilters[a]; ok {
			i += n
			continue
		}
		if strings.HasPrefix(a, "-") {
			filtered = true
		}
	}
	return !filtered
}

func ruleIptables(c *classifier, args []string, _ int) {
	if hasFlag(args, 'F', "--flush") || hasFlag(args, 'X', "--delete-chain") {
		c.block(reasonFirewallFlush)
		return
	}
	if hasFlag(args, 'L', "--list") || hasFlag(args, 'S', "--list-rules") {
		return
	}
	c.warn(reasonFirewall)
}

func ruleNft(c *classifier, args []string, _ int) {
	ops := operands(args)
	if len(ops) == 0 {
		c.warn(reasonFirewall)
		return
	}
	switch strings.ToLower(ops[0]) {
	case "list":
		return
	case "flush":
		c.block(reasonFirewallFlush)
		return
	case "delete":
		if len(ops) > 1 && (ops[1] == "table" || ops[1] == "ruleset") {
			c.block(reasonFirewallFlush)
			return
		}
	}
	c.warn(reasonFirewall)
}

func ruleUfw(c *classifier, args []string, _ int) {
	switch firstOperand(args) {
	case "status", "show", "version":
		return
	case "app":
		if hasAnyArg(args, "list", "info") {
			return
		}
	case "disable", "reset":
		c.block(reasonFirewallFlush)
		return
	}
	c.warn(reasonFirewall)
}

func ruleFirewallCmd(c *classifier, args []string, _ int) {
	if hasAnyArg(args, "--panic-off") {
		c.warn(reasonFirewall)
		return
	}
	readOnly := len(args) > 0
	for _, a := range args {
		if !firewallCmdReadOnlyArg(a) {
			readOnly = false
		}
	}
	if !readOnly {
		c.warn(reasonFirewall)
	}
}

// firewallCmdReadOnlyArg reports whether a firewall-cmd argument only queries state.
func firewallCmdReadOnlyArg(a string) bool {
	if a == "--state" || a == "--permanent" {
		return true
	}
	for _, p := range []string{"--list", "--get", "--query", "--info", "--zone"} {
		if strings.HasPrefix(a, p) {
			return true
		}
	}
	return false
}

func rulePfctl(c *classifier, args []string, _ int) {
	if hasAnyArg(args, "-d") || hasFlag(args, 'F', "") {
		c.block(reasonFirewallFlush)
		return
	}
	for _, a := range args {
		if strings.HasPrefix(a, "-s") {
			return
		}
	}
	c.warn(reasonFirewall)
}

func ruleIpfw(c *classifier, args []string, _ int) {
	ops := operands(args)
	if len(ops) > 0 {
		switch strings.ToLower(ops[0]) {
		case "list", "show":
			return
		case "flush":
			c.block(reasonFirewallFlush)
			return
		case "disable":
			c.block(reasonFirewallFlush)
			return
		}
	}
	c.warn(reasonFirewall)
}

func ruleUserdel(c *classifier, args []string, _ int) {
	for _, op := range operands(args) {
		if op == "root" {
			c.block(reasonRootUser)
		}
	}
	c.warn(reasonUserDelete)
}

func rulePw(c *classifier, args []string, depth int) {
	ops := operands(args)
	if len(ops) > 0 && (ops[0] == "userdel" || ops[0] == "deluser") {
		ruleUserdel(c, ops[1:], depth)
		return
	}
	if len(ops) > 0 && (ops[0] == "usershow" || ops[0] == "groupshow") {
		return
	}
	c.warn(reasonNotAllowlisted)
}

func ruleHistory(c *classifier, args []string, _ int) {
	if hasFlag(args, 'c', "") {
		c.block(reasonHistoryWipe)
		return
	}
	if hasFlag(args, 'd', "") {
		c.warn("Deletes shell history entries")
		return
	}
	if hasFlag(args, 'w', "") {
		for _, op := range operands(args) {
			if op == "/dev/null" || historyFile(op) {
				c.block(reasonHistoryWipe)
				return
			}
		}
		c.warn(reasonWriteFile)
	}
}

func ruleUnset(c *classifier, args []string, _ int) {
	for _, a := range args {
		if a == "HISTFILE" {
			c.block(reasonHistoryWipe)
		}
	}
}

func ruleExport(c *classifier, args []string, _ int) {
	for _, a := range args {
		if assignmentRe.MatchString(a) {
			c.assignment(a)
		}
	}
}

func ruleSet(c *classifier, args []string, _ int) {
	for i, a := range args {
		if a == "+o" && i+1 < len(args) && args[i+1] == "history" {
			c.block(reasonHistoryWipe)
		}
	}
}

func ruleSetenforce(c *classifier, args []string, _ int) {
	switch firstOperand(args) {
	case "0", "permissive":
		c.block(reasonSELinuxOff)
	default:
		c.warn(reasonSELinuxChange)
	}
}

func ruleAuditctl(c *classifier, args []string, _ int) {
	for i, a := range args {
		if a == "-e" && i+1 < len(args) && args[i+1] == "0" {
			c.block(reasonAuditOff)
			return
		}
		if a == "-D" {
			c.block(reasonAuditOff)
			return
		}
	}
	if len(args) > 0 && (hasAnyArg(args, "-l", "-s", "--list", "--status", "-v")) {
		return
	}
	c.warn(reasonAuditChange)
}

// ruleKill blocks killing init or every process and warns on the rest.
func ruleKill(c *classifier, args []string, _ int) {
	sig9 := false
	var pids []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--":
			pids = append(pids, args[i+1:]...)
			i = len(args)
		case a == "-s" || a == "-n" || a == "--signal":
			if i+1 < len(args) {
				i++
				sig9 = sig9 || isKillSignal(args[i])
			}
		case a == "-l" || a == "-L" || a == "--list":
			return
		case strings.HasPrefix(a, "-") && len(pids) == 0 && i == 0:
			sig9 = isKillSignal(strings.TrimPrefix(a, "-"))
		default:
			pids = append(pids, a)
		}
	}
	for _, p := range pids {
		if p == "1" || p == "-1" {
			c.block(reasonKillAll)
		}
	}
	if sig9 {
		c.warn(reasonKill9)
		return
	}
	c.warn(reasonKill)
}

func isKillSignal(s string) bool {
	s = strings.ToUpper(s)
	return s == "9" || s == "KILL" || s == "SIGKILL"
}

func rulePkill(c *classifier, args []string, _ int) {
	for _, a := range args {
		if a == "-9" || a == "-KILL" || a == "-SIGKILL" || a == "--signal=9" || a == "--signal=KILL" {
			c.warn(reasonKill9)
			return
		}
	}
	c.warn(reasonKill)
}

func ruleInit(c *classifier, args []string, _ int) {
	switch firstOperand(args) {
	case "0", "6":
		c.warn(reasonPower)
	default:
		c.warn("Changes the system run level")
	}
}

// protectedServices are units whose stopping removes a security control.
var protectedServices = map[string]string{
	"auditd": reasonAuditOff, "audit": reasonAuditOff,
	"firewalld": reasonFirewallFlush, "ufw": reasonFirewallFlush, "nftables": reasonFirewallFlush,
	"iptables": reasonFirewallFlush, "ip6tables": reasonFirewallFlush, "netfilter-persistent": reasonFirewallFlush,
	"pf": reasonFirewallFlush, "ipfw": reasonFirewallFlush,
	"apparmor": reasonAppArmorOff,
}

func serviceUnit(u string) string {
	u = strings.ToLower(u)
	for _, s := range []string{".service", ".socket", ".target"} {
		u = strings.TrimSuffix(u, s)
	}
	return u
}

func ruleSystemctl(c *classifier, args []string, _ int) {
	ops := operands(args)
	if len(ops) == 0 {
		return // lists units
	}
	verb := strings.ToLower(ops[0])
	units := ops[1:]
	switch verb {
	case "status", "is-active", "is-enabled", "is-failed", "is-system-running", "list-units", "list-unit-files",
		"list-timers", "list-sockets", "list-dependencies", "list-jobs", "list-machines", "show", "cat", "help",
		"get-default", "show-environment":
		return
	case "stop", "disable", "mask", "kill":
		for _, u := range units {
			if r, ok := protectedServices[serviceUnit(u)]; ok {
				c.block(r)
			}
		}
		c.warn(reasonServiceStop)
	case "reboot", "poweroff", "halt", "kexec", "suspend", "hibernate":
		c.warn(reasonPower)
	case "isolate", "rescue", "emergency", "default":
		c.warn("Changes the system run level")
	default:
		c.warn(reasonServiceChange)
	}
}

func ruleService(c *classifier, args []string, _ int) {
	if hasAnyArg(args, "--status-all", "-l", "--list") {
		return
	}
	ops := operands(args)
	if len(ops) < 2 {
		c.warn(reasonServiceChange)
		return
	}
	c.serviceVerb(ops[0], strings.ToLower(ops[1]))
}

// serviceVerb handles "service NAME VERB" and "/etc/init.d/NAME VERB".
func (c *classifier) serviceVerb(name, verb string) {
	switch verb {
	case "status", "onestatus", "rcvar", "describe", "enabled":
		return
	case "stop", "onestop", "disable", "onedisable", "delete", "forcestop":
		if r, ok := protectedServices[serviceUnit(name)]; ok {
			c.block(r)
		}
		c.warn(reasonServiceStop)
	default:
		c.warn(reasonServiceChange)
	}
}

func ruleSysrc(c *classifier, args []string, _ int) {
	changed := false
	for _, op := range operands(args) {
		k, v, ok := strings.Cut(op, "=")
		if !ok {
			continue
		}
		changed = true
		svc := strings.TrimSuffix(strings.ToLower(k), "_enable")
		if r, isProt := protectedServices[svc]; isProt && strings.HasSuffix(strings.ToLower(k), "_enable") &&
			strings.EqualFold(strings.Trim(v, `"'`), "no") {
			c.block(r)
		}
	}
	if changed || hasFlag(args, 'x', "") {
		c.warn("Changes rc.conf")
	}
}

func ruleCrontab(c *classifier, args []string, _ int) {
	switch {
	case hasFlag(args, 'r', ""):
		c.warn(reasonCron)
	case hasFlag(args, 'l', ""):
	default:
		c.warn("Edits cron jobs")
	}
}

func ruleSysctl(c *classifier, args []string, _ int) {
	if hasFlag(args, 'w', "--write") || hasFlag(args, 'p', "--load") || hasAnyArg(args, "--system") {
		c.warn(reasonKernelParam)
		return
	}
	for _, op := range operands(args) {
		if strings.Contains(op, "=") {
			c.warn(reasonKernelParam)
			return
		}
	}
}

// pkgVerb classifies a package manager subcommand.
func pkgVerb(c *classifier, verb string, remove, change, readOnly []string) {
	for _, v := range readOnly {
		if verb == v {
			return
		}
	}
	for _, v := range remove {
		if verb == v {
			c.warn(reasonPkgRemove)
			return
		}
	}
	for _, v := range change {
		if verb == v {
			c.warn(reasonPkgChange)
			return
		}
	}
	c.warn(reasonPkgChange)
}

func ruleApt(c *classifier, args []string, _ int) {
	pkgVerb(c, firstOperand(args),
		[]string{"remove", "purge", "autoremove", "autopurge"},
		nil,
		[]string{"list", "show", "search", "policy", "depends", "rdepends", "changelog", "showsrc", "madison", "help", "moo"})
}

func ruleDpkg(c *classifier, args []string, _ int) {
	switch {
	case hasFlag(args, 0, "--remove"), hasFlag(args, 0, "--purge"), hasAnyArg(args, "-r", "-P"):
		c.warn(reasonPkgRemove)
	case hasAnyArg(args, "-l", "-L", "-s", "-S", "-p", "--list", "--listfiles", "--status", "--search",
		"--print-avail", "--get-selections", "--audit", "-C", "--print-architecture", "--version", "--help"):
	default:
		c.warn(reasonPkgChange)
	}
}

func ruleYum(c *classifier, args []string, _ int) {
	pkgVerb(c, firstOperand(args),
		[]string{"remove", "erase", "autoremove"},
		nil,
		[]string{"list", "info", "search", "repolist", "provides", "whatprovides", "check-update", "deplist",
			"repoquery", "updateinfo", "help", "history", "module"})
}

func ruleRpm(c *classifier, args []string, _ int) {
	for _, a := range args {
		if a == "-e" || a == "--erase" {
			c.warn(reasonPkgRemove)
			return
		}
	}
	for _, a := range args {
		if strings.HasPrefix(a, "-q") || a == "--query" || a == "-V" || a == "--verify" || a == "--version" {
			return
		}
	}
	c.warn(reasonPkgChange)
}

func ruleZypper(c *classifier, args []string, _ int) {
	pkgVerb(c, firstOperand(args),
		[]string{"remove", "rm"},
		nil,
		[]string{"se", "search", "info", "if", "lr", "repos", "lu", "list-updates", "lp", "list-patches",
			"pa", "packages", "patches", "pch", "products", "pd", "what-provides", "wp"})
}

func rulePacman(c *classifier, args []string, _ int) {
	for _, a := range args {
		if !strings.HasPrefix(a, "-") || strings.HasPrefix(a, "--") {
			continue
		}
		switch a[1] {
		case 'R':
			c.warn(reasonPkgRemove)
			return
		case 'Q':
			return
		case 'S':
			if strings.ContainsAny(a[2:], "sil") && !strings.ContainsAny(a[2:], "uy") {
				return
			}
		}
	}
	c.warn(reasonPkgChange)
}

func ruleApk(c *classifier, args []string, _ int) {
	pkgVerb(c, firstOperand(args), []string{"del"}, nil,
		[]string{"info", "search", "list", "policy", "version", "stats", "dot"})
}

func rulePkg(c *classifier, args []string, _ int) {
	pkgVerb(c, firstOperand(args), []string{"delete", "remove", "autoremove"}, nil,
		[]string{"info", "search", "audit", "version", "query", "rquery", "which", "stats", "check", "help"})
}

func ruleSnap(c *classifier, args []string, _ int) {
	pkgVerb(c, firstOperand(args), []string{"remove"}, nil,
		[]string{"list", "info", "find", "version", "services", "changes", "connections"})
}

func rulePip(c *classifier, args []string, _ int) {
	pkgVerb(c, firstOperand(args), []string{"uninstall"}, nil,
		[]string{"list", "show", "freeze", "check", "help", "search"})
}

func ruleCurl(c *classifier, args []string, _ int) {
	for i, a := range args {
		switch {
		case a == "-o" || a == "-O" || a == "--output" || a == "--remote-name" || a == "-T" ||
			a == "--upload-file" || a == "-F" || a == "--form" || strings.HasPrefix(a, "--data") ||
			a == "-d" || strings.HasPrefix(a, "--output="):
			c.warn(reasonDownload)
			return
		case a == "-X" || a == "--request":
			if i+1 < len(args) && !strings.EqualFold(args[i+1], "GET") && !strings.EqualFold(args[i+1], "HEAD") {
				c.warn(reasonDownload)
				return
			}
		case len(a) > 1 && a[0] == '-' && a[1] != '-' && strings.ContainsAny(a[1:], "oOdFT"):
			c.warn(reasonDownload)
			return
		}
	}
}

func ruleWget(c *classifier, args []string, _ int) {
	if hasAnyArg(args, "--spider") {
		return
	}
	c.warn(reasonDownload)
}

// ---- read-only allowlist ----

type gateFunc func(args []string) bool

func noOperands(args []string) bool { return len(operands(args)) == 0 }

func subIn(allowed ...string) gateFunc {
	return func(args []string) bool {
		v := firstOperand(args)
		for _, a := range allowed {
			if v == a {
				return true
			}
		}
		return false
	}
}

func noneOf(flags ...string) gateFunc {
	return func(args []string) bool {
		for _, a := range args {
			for _, f := range flags {
				if a == f || strings.HasPrefix(a, f+"=") {
					return false
				}
			}
		}
		return true
	}
}

// containerReadOnly allows docker/podman inspection subcommands.
func containerReadOnly(args []string) bool {
	ops := operands(args)
	if len(ops) == 0 {
		return false
	}
	switch strings.ToLower(ops[0]) {
	case "ps", "images", "logs", "inspect", "stats", "top", "version", "info", "port", "diff", "events", "history":
		return true
	case "compose", "container", "image", "network", "volume", "system":
		if len(ops) < 2 {
			return false
		}
		switch strings.ToLower(ops[1]) {
		case "ps", "logs", "config", "ls", "images", "top", "version", "inspect", "df", "info", "list":
			return true
		}
	}
	return false
}

func ipReadOnly(args []string) bool {
	for _, a := range operands(args) {
		switch strings.ToLower(a) {
		case "add", "del", "delete", "change", "replace", "set", "flush", "append", "prepend", "save", "restore":
			return false
		}
	}
	return true
}

var safeCommands = map[string]gateFunc{
	"ls": nil, "ll": nil, "dir": nil, "cat": nil, "tac": nil, "head": nil, "tail": nil, "less": nil,
	"more": nil, "grep": nil, "egrep": nil, "fgrep": nil, "zgrep": nil, "zcat": nil, "zless": nil,
	"bzcat": nil, "xzcat": nil, "rg": nil, "ag": nil, "stat": nil, "file": nil, "wc": nil, "du": nil,
	"df": nil, "free": nil, "uptime": nil, "w": nil, "who": nil, "whoami": nil, "id": nil, "groups": nil,
	"last": nil, "lastlog": nil, "lastb": nil, "uname": nil, "cal": nil, "ps": nil, "pgrep": nil,
	"pstree": nil, "top": nil, "htop": nil, "atop": nil, "iotop": nil, "lsof": nil, "ss": nil,
	"netstat": nil, "ping": nil, "ping6": nil, "traceroute": nil, "tracepath": nil, "mtr": nil,
	"dig": nil, "nslookup": nil, "host": nil, "whois": nil, "getent": nil, "lsblk": nil, "blkid": nil,
	"findmnt": nil, "lscpu": nil, "lspci": nil, "lsusb": nil, "lsmod": nil, "lshw": nil, "dmidecode": nil,
	"lsns": nil, "vmstat": nil, "iostat": nil, "mpstat": nil, "pidstat": nil, "sar": nil, "nproc": nil,
	"printenv": nil, "which": nil, "whereis": nil, "type": nil, "echo": nil, "printf": nil, "pwd": nil,
	"cd": nil, "pushd": nil, "popd": nil, "true": nil, "false": nil, "test": nil, "[": nil, "sort": nil,
	"uniq": nil, "cut": nil, "tr": nil, "column": nil, "nl": nil, "fold": nil, "diff": nil, "cmp": nil,
	"comm": nil, "md5sum": nil, "sha1sum": nil, "sha256sum": nil, "sha512sum": nil, "cksum": nil,
	"jq": nil, "xxd": nil, "hexdump": nil, "od": nil, "strings": nil, "readlink": nil, "realpath": nil,
	"basename": nil, "dirname": nil, "tree": nil, "locate": nil, "lsattr": nil, "getfacl": nil,
	"getenforce": nil, "sestatus": nil, "aa-status": nil, "apparmor_status": nil, "ausearch": nil,
	"aureport": nil, "sockstat": nil, "fstat": nil, "procstat": nil, "systat": nil, "gstat": nil,
	"swapinfo": nil, "freebsd-version": nil, "kldstat": nil, "apt-cache": nil, "dpkg-query": nil,
	"ifconfig": func(a []string) bool { return len(operands(a)) <= 1 },
	"hostname": noOperands,
	"date":     noneOf("-s", "--set"),
	"ip":       ipReadOnly,
	"route":    ipReadOnly,
	"arp":      noneOf("-d", "-s", "--delete", "--set"),
	"journalctl": func(a []string) bool {
		for _, x := range a {
			if strings.HasPrefix(x, "--vacuum") || x == "--rotate" || x == "--flush" || x == "--relinquish-var" || x == "--setup-keys" {
				return false
			}
		}
		return true
	},
	"dmesg": func(a []string) bool {
		return !hasFlag(a, 'c', "--read-clear") && !hasFlag(a, 'C', "--clear") && !hasFlag(a, 'n', "--console-level") &&
			!hasAnyArg(a, "--console-off", "--console-on", "-D", "-E")
	},
	"mount":       noOperands,
	"swapon":      func(a []string) bool { return hasAnyArg(a, "--show", "-s", "--summary") },
	"sed":         func(a []string) bool { return !hasFlag(a, 'i', "--in-place") },
	"awk":         awkReadOnly,
	"gawk":        awkReadOnly,
	"mawk":        awkReadOnly,
	"docker":      containerReadOnly,
	"podman":      containerReadOnly,
	"kubectl":     subIn("get", "describe", "logs", "top", "version", "cluster-info", "api-resources", "explain"),
	"timedatectl": func(a []string) bool { return noOperands(a) || subIn("status", "show", "list-timezones")(a) },
	"hostnamectl": func(a []string) bool { return noOperands(a) || subIn("status")(a) },
	"localectl":   func(a []string) bool { return noOperands(a) || subIn("status", "list-locales")(a) },
	"loginctl":    subIn("list-sessions", "list-users", "list-seats", "show-session", "show-user", "session-status", "user-status"),
	"resolvectl": func(a []string) bool {
		return noOperands(a) || subIn("status", "query", "statistics", "dns", "domain")(a)
	},
	"openssl":    subIn("x509", "s_client", "version", "verify", "ciphers", "crl", "list"),
	"nginx":      func(a []string) bool { return len(a) > 0 && onlyFlags(a, "-t", "-T", "-v", "-V", "-q") },
	"apachectl":  apacheReadOnly,
	"apache2ctl": apacheReadOnly,
	"sshd":       func(a []string) bool { return len(a) > 0 && onlyFlags(a, "-t", "-T") },
	"zpool":      subIn("status", "list", "iostat", "get", "history"),
	"zfs":        subIn("list", "get"),
	"ulimit":     func(a []string) bool { return len(a) == 0 || hasAnyArg(a, "-a") },
	"smartctl": func(a []string) bool {
		return !hasFlag(a, 't', "--test") && !hasFlag(a, 's', "--smart") && !hasFlag(a, 'o', "--offlineauto") && !hasFlag(a, 'X', "--abort")
	},
	"mdadm": func(a []string) bool {
		return hasAnyArg(a, "--detail", "-D", "--examine", "-E", "--query", "-Q")
	},
	"git": subIn("status", "log", "diff", "show", "blame", "rev-parse", "describe", "ls-files", "shortlog"),
	"env": noOperands,
	":":   nil,
}

func awkReadOnly(args []string) bool {
	for _, a := range args {
		if strings.Contains(a, "system(") || strings.Contains(a, "| getline") || strings.Contains(a, "print >") ||
			strings.Contains(a, "printf >") {
			return false
		}
	}
	return !hasFlag(args, 0, "--inplace") && !hasAnyArg(args, "-i")
}

func onlyFlags(args []string, allowed ...string) bool {
	for _, a := range args {
		ok := false
		for _, f := range allowed {
			if a == f {
				ok = true
			}
		}
		if !ok {
			return false
		}
	}
	return true
}

func apacheReadOnly(args []string) bool {
	return len(args) > 0 && onlyFlags(args, "configtest", "-t", "-S", "-M", "-v", "-V")
}

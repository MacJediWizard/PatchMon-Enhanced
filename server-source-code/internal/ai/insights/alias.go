package insights

import (
	"fmt"
	"net"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// HostName is one host's id and names, for aliasing.
type HostName struct {
	ID           string
	FriendlyName string
	Hostname     string
}

// Aliaser replaces host names, IP addresses and user names with labels
// (host_01, ip_01, user_01) before data is sent to the model, and puts them
// back in the reply. Labels are numbered in order of first use and mean
// nothing outside one call, so they cannot be reversed.
type Aliaser struct {
	hostByID map[string]string // host id -> label
	display  map[string]string // label -> name shown to people
	names    []nameLabel       // host names, longest first
	ips      map[string]string // address -> label
	users    map[string]string // user name -> label
	boxes    map[string]string // container name -> label
	mails    map[string]string // e-mail local part -> label
	domains  map[string]string // lower-case domain -> label
	files    map[string]string // file name -> label
	reverse  map[string]string // ip/user/container/mail/domain/file label -> original
	// raw holds label-shaped tokens that were already in host text. Restore
	// never rewrites them and no label is issued that matches one.
	raw     map[string]bool
	groups  map[string]string // group label -> group id
	words   map[string]string // host/group label -> the text it first replaced
	nGroup  int
	nHost   int
	nIP     int
	nUser   int
	nBox    int
	nMail   int
	nDomain int
	nFile   int
	// question is the last Question output, for Mentions.
	question string
}

type nameLabel struct {
	lower string
	label string
}

// GroupName is one host group's id and name, for aliasing.
type GroupName struct {
	ID   string
	Name string
}

// NewAliaser labels every host up front, so a host named in free text is
// replaced even when the data never refers to it by id.
func NewAliaser(hosts []HostName) *Aliaser {
	return NewAliaserWithGroups(hosts, nil)
}

// NewAliaserWithGroups is NewAliaser that also labels host groups
// (group_01), so a group named in free text is replaced like a host name.
func NewAliaserWithGroups(hosts []HostName, groups []GroupName) *Aliaser {
	a := &Aliaser{
		hostByID: map[string]string{}, display: map[string]string{},
		ips: map[string]string{}, users: map[string]string{}, boxes: map[string]string{}, reverse: map[string]string{},
		mails: map[string]string{}, domains: map[string]string{}, files: map[string]string{}, raw: map[string]bool{},
		groups: map[string]string{}, words: map[string]string{},
	}
	sorted := slices.Clone(hosts)
	slices.SortFunc(sorted, func(x, y HostName) int { return strings.Compare(x.ID, y.ID) })
	seen := map[string]bool{}
	for _, h := range sorted {
		label := a.Host(h.ID)
		shown := strings.TrimSpace(h.FriendlyName)
		if shown == "" {
			shown = strings.TrimSpace(h.Hostname)
		}
		if shown != "" {
			a.display[label] = shown
		}
		for _, n := range hostNameForms(h) {
			l := asciiLower(n)
			if seen[l] {
				continue // two hosts share a name; the first keeps it
			}
			seen[l] = true
			a.names = append(a.names, nameLabel{lower: l, label: label})
		}
	}
	gs := slices.Clone(groups)
	slices.SortFunc(gs, func(x, y GroupName) int { return strings.Compare(x.ID, y.ID) })
	for _, g := range gs {
		label := a.Group(g.ID, g.Name)
		n := strings.TrimSpace(g.Name)
		if len(n) < 2 || seen[asciiLower(n)] {
			continue // a host or an earlier group keeps the name
		}
		seen[asciiLower(n)] = true
		a.names = append(a.names, nameLabel{lower: asciiLower(n), label: label})
	}
	// Longest first, so web-1.example.com is replaced before web-1.
	slices.SortStableFunc(a.names, func(x, y nameLabel) int { return len(y.lower) - len(x.lower) })
	return a
}

// hostNameForms is every way a host may be written: its friendly name, its
// hostname, and the hostname's first label.
func hostNameForms(h HostName) []string {
	var out []string
	add := func(s string) {
		s = strings.TrimSpace(s)
		if len(s) >= 2 && !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	add(h.FriendlyName)
	add(h.Hostname)
	if short, _, ok := strings.Cut(strings.TrimSpace(h.Hostname), "."); ok && len(short) >= 3 {
		add(short)
	}
	return out
}

// Host returns a host id's label, giving it the next one if it is new.
func (a *Aliaser) Host(id string) string {
	if l, ok := a.hostByID[id]; ok {
		return l
	}
	l := a.nextLabel(&a.nHost, "host_%02d")
	a.hostByID[id] = l
	a.display[l] = id
	return l
}

// Group returns a host group's label, giving it the next one if it is new.
func (a *Aliaser) Group(id, name string) string {
	for l, gid := range a.groups {
		if gid == id {
			return l
		}
	}
	l := a.nextLabel(&a.nGroup, "group_%02d")
	a.groups[l] = id
	name = strings.TrimSpace(name)
	if name == "" {
		name = id
	}
	a.reverse[l] = name
	return l
}

// HostID returns the host id behind a host label. Labels that were already
// in the text before aliasing are not labels and return false.
func (a *Aliaser) HostID(label string) (string, bool) {
	if a.raw[label] {
		return "", false
	}
	for id, l := range a.hostByID {
		if l == label {
			return id, true
		}
	}
	return "", false
}

// GroupID returns the group id behind a group label.
func (a *Aliaser) GroupID(label string) (string, bool) {
	if a.raw[label] {
		return "", false
	}
	id, ok := a.groups[label]
	return id, ok
}

// Unalias returns the original text behind an issued ip, user or other
// non-host label.
func (a *Aliaser) Unalias(label string) (string, bool) {
	if a.raw[label] {
		return "", false
	}
	v, ok := a.reverse[label]
	return v, ok
}

// UnaliasText puts the original words back into a short text the model
// copied from the question: host and group labels become the text they
// replaced, other labels (such as user_01 in /home/user_01) their original.
func (a *Aliaser) UnaliasText(s string) string {
	s = dashLabelRe.ReplaceAllStringFunc(s, func(m string) string {
		if v, ok := a.Unalias(m); ok {
			return v
		}
		return m
	})
	return labelRe.ReplaceAllStringFunc(s, func(m string) string {
		if a.raw[m] {
			return m
		}
		if w, ok := a.words[m]; ok {
			return w
		}
		// Every host and group has a label up front; only those the
		// question used may be put back.
		if strings.HasPrefix(m, "host_") || strings.HasPrefix(m, "group_") {
			if !a.InQuestion(m) {
				return m
			}
			if strings.HasPrefix(m, "host_") {
				if n, ok := a.display[m]; ok {
					return n
				}
				return m
			}
		}
		if v, ok := a.reverse[m]; ok {
			return v
		}
		return m
	})
}

// InQuestion reports whether label was issued in the last Question. Hosts
// and groups are labelled up front, so a valid label alone does not mean
// the person named it.
func (a *Aliaser) InQuestion(label string) bool {
	if a.raw[label] {
		return false
	}
	return slices.Contains(labelRe.FindAllString(a.question, -1), label)
}

// Mention is a host, group or address label issued in a question.
type Mention struct {
	Kind  string `json:"kind"` // host, group or ip
	Label string `json:"label"`
	ID    string `json:"id"`   // host or group id, or the address
	Name  string `json:"name"` // the name shown to people
}

// Question aliases a person's question: home folders, host and group names
// and addresses as in Text, then e-mail addresses, domains and known user
// names. Paths are sent as typed. Mentions lists what it replaced.
func (a *Aliaser) Question(s string) string {
	out := a.KnownNames(a.Domain(a.Email(a.Text(s))))
	a.question = out
	return out
}

// Mentions lists the host, group and ip labels in the last Question, in
// order of first appearance.
func (a *Aliaser) Mentions() []Mention {
	out := []Mention{}
	seen := map[string]bool{}
	for _, m := range labelRe.FindAllString(a.question, -1) {
		if seen[m] || a.raw[m] {
			continue
		}
		seen[m] = true
		switch {
		case strings.HasPrefix(m, "host_"):
			if id, ok := a.HostID(m); ok {
				out = append(out, Mention{Kind: "host", Label: m, ID: id, Name: a.display[m]})
			}
		case strings.HasPrefix(m, "group_"):
			if id, ok := a.GroupID(m); ok {
				out = append(out, Mention{Kind: "group", Label: m, ID: id, Name: a.reverse[m]})
			}
		case strings.HasPrefix(m, "ip_"):
			if ip, ok := a.Unalias(m); ok {
				out = append(out, Mention{Kind: "ip", Label: m, ID: ip, Name: ip})
			}
		}
	}
	return out
}

// Hosts labels a list of host ids.
func (a *Aliaser) Hosts(ids []string) []string {
	out := make([]string, len(ids))
	for i, id := range ids {
		out[i] = a.Host(id)
	}
	return out
}

// IP returns an address's label.
func (a *Aliaser) IP(ip string) string {
	if l, ok := a.ips[ip]; ok {
		return l
	}
	l := a.nextLabel(&a.nIP, "ip_%02d")
	a.ips[ip] = l
	a.reverse[l] = ip
	return l
}

// User returns a user name's label. root, system names and numeric ids say
// nothing about a person and are kept, since they matter to the reading.
func (a *Aliaser) User(name string) string {
	name = strings.TrimSpace(name)
	if keepUser(name) {
		return name
	}
	if l, ok := a.users[name]; ok {
		return l
	}
	l := a.nextLabel(&a.nUser, "user_%02d")
	a.users[name] = l
	a.reverse[l] = name
	return l
}

// Container returns a Docker container name's label (container_01).
// Container names can carry customer or project names, so they never reach
// the model.
func (a *Aliaser) Container(name string) string {
	if l, ok := a.boxes[name]; ok {
		return l
	}
	l := a.nextLabel(&a.nBox, "container_%02d")
	a.boxes[name] = l
	a.reverse[l] = name
	return l
}

var systemUsers = map[string]bool{
	"root": true, "nobody": true, "daemon": true, "bin": true, "sys": true, "adm": true,
	"www-data": true, "sshd": true, "systemd-network": true, "systemd-resolve": true,
	"syslog": true, "messagebus": true, "_apt": true, "postgres": true, "mysql": true, "redis": true,
}

func keepUser(name string) bool {
	if name == "" || systemUsers[name] {
		return true
	}
	_, err := strconv.Atoi(name)
	return err == nil
}

var (
	homeDirRe = regexp.MustCompile(`/home/([A-Za-z0-9._-]+)`)
	ipv4Re    = regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}\b`)
	// Candidate IPv6 text: hex groups with at least two colons. Each match is
	// checked with net.ParseIP, so times and MAC addresses are left alone.
	ipv6Re  = regexp.MustCompile(`[0-9A-Fa-f]{0,4}(?::[0-9A-Fa-f]{0,4}){2,7}(?:%[0-9A-Za-z]+)?`)
	labelRe = regexp.MustCompile(`\b(host|ip|user|container|group)_\d{2,}\b`)
	// Labels for e-mail local parts, domains and file names.
	dashLabelRe = regexp.MustCompile(`\bdomain-\d+\.example\b|\b(?:user|file)-\d+\b`)
)

// nextLabel advances *n and returns the next label of this form that no
// host text already contains.
func (a *Aliaser) nextLabel(n *int, format string) string {
	for {
		*n++
		if l := fmt.Sprintf(format, *n); !a.raw[l] {
			return l
		}
	}
}

// noteRaw records the label-shaped tokens already in host text, so Restore
// leaves them alone instead of swapping in a real name.
func (a *Aliaser) noteRaw(s string) {
	for _, re := range []*regexp.Regexp{labelRe, dashLabelRe} {
		for _, m := range re.FindAllString(s, -1) {
			a.raw[m] = true
		}
	}
}

// Text replaces home folders, host names and IP addresses in free text. Its
// input is host text, never text this aliaser has already labelled.
func (a *Aliaser) Text(s string) string {
	if s == "" {
		return s
	}
	a.noteRaw(s)
	s = homeDirRe.ReplaceAllStringFunc(s, func(m string) string {
		return "/home/" + a.User(m[len("/home/"):])
	})
	s = a.replaceNames(s)
	s = ipv4Re.ReplaceAllStringFunc(s, func(m string) string {
		if net.ParseIP(m) == nil {
			return m
		}
		return a.IP(m)
	})
	s = ipv6Re.ReplaceAllStringFunc(s, func(m string) string {
		bare, _, _ := strings.Cut(m, "%")
		if strings.Count(bare, ":") < 2 || net.ParseIP(bare) == nil {
			return m
		}
		return a.IP(bare)
	})
	return s
}

// replaceNames swaps whole-word host names, ignoring case. A name counts as
// a word when the characters on either side cannot be part of a host name.
func (a *Aliaser) replaceNames(s string) string {
	if len(a.names) == 0 {
		return s
	}
	for _, n := range a.names {
		lower := asciiLower(s)
		if !strings.Contains(lower, n.lower) {
			continue
		}
		var b strings.Builder
		i := 0
		for {
			j := strings.Index(lower[i:], n.lower)
			if j < 0 {
				b.WriteString(s[i:])
				break
			}
			start, end := i+j, i+j+len(n.lower)
			if wordStart(s, start) && wordEnd(s, end) {
				b.WriteString(s[i:start])
				b.WriteString(n.label)
				if _, ok := a.words[n.label]; !ok {
					a.words[n.label] = s[start:end]
				}
			} else {
				b.WriteString(s[i:end])
			}
			i = end
		}
		s = b.String()
	}
	return s
}

func nameChar(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_'
}

func wordStart(s string, i int) bool {
	if i == 0 {
		return true
	}
	c := s[i-1]
	return !nameChar(c) && c != '.'
}

// wordEnd allows a following full stop only when it ends a sentence, so
// "web-1." matches but "web-1.example.com" does not.
func wordEnd(s string, i int) bool {
	if i >= len(s) {
		return true
	}
	c := s[i]
	if c == '.' {
		return i+1 >= len(s) || !nameChar(s[i+1])
	}
	return !nameChar(c)
}

// asciiLower lowers ASCII letters only, keeping byte offsets unchanged.
func asciiLower(s string) string {
	b := []byte(s)
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			b[i] = c + 'a' - 'A'
		}
	}
	return string(b)
}

// Evidence returns a copy of event evidence with every string aliased. The
// owner field is a user name.
func (a *Aliaser) Evidence(ev map[string]any) map[string]any {
	if ev == nil {
		return nil
	}
	out := make(map[string]any, len(ev))
	// Sorted keys, so labels are numbered the same way every time.
	keys := make([]string, 0, len(ev))
	for k := range ev {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	for _, k := range keys {
		v := ev[k]
		if s, ok := v.(string); ok && k == "owner" {
			out[k] = a.User(s)
			continue
		}
		out[k] = a.value(v)
	}
	return out
}

func (a *Aliaser) value(v any) any {
	switch t := v.(type) {
	case string:
		return a.Text(t)
	case map[string]any:
		return a.Evidence(t)
	case []any:
		out := make([]any, len(t))
		for i, x := range t {
			out[i] = a.value(x)
		}
		return out
	case []string:
		out := make([]string, len(t))
		for i, x := range t {
			out[i] = a.Text(x)
		}
		return out
	}
	return v
}

// Restore puts real names back into model output. Unknown labels, and
// label-shaped text that was already in host data, are left as they are.
func (a *Aliaser) Restore(s string) string {
	if s == "" {
		return s
	}
	s = dashLabelRe.ReplaceAllStringFunc(s, func(m string) string {
		if a.raw[m] {
			return m
		}
		if orig, ok := a.reverse[m]; ok {
			return orig
		}
		return m
	})
	return labelRe.ReplaceAllStringFunc(s, func(m string) string {
		if a.raw[m] {
			return m
		}
		if strings.HasPrefix(m, "host_") {
			if n, ok := a.display[m]; ok {
				return n
			}
			return m
		}
		if orig, ok := a.reverse[m]; ok {
			return orig
		}
		return m
	})
}

var (
	emailRe = regexp.MustCompile(`[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+`)
	// domainRe is a name with at least three labels ending in a word, such
	// as mail.example.com. Two-label names are left alone so file names like
	// backup.sh are not mistaken for domains.
	domainRe = regexp.MustCompile(`(?i)\b[a-z0-9-]+(?:\.[a-z0-9-]+)+\.[a-z]{2,}\b`)
)

// fileSuffixes end names that are files or units rather than domains.
var fileSuffixes = map[string]bool{
	"service": true, "socket": true, "timer": true, "mount": true, "target": true, "path": true, "slice": true,
	"scope": true, "conf": true, "cfg": true, "so": true, "sh": true, "py": true, "pl": true, "rb": true, "js": true,
	"json": true, "yaml": true, "yml": true, "xml": true, "txt": true, "log": true, "pem": true, "crt": true,
	"key": true, "gz": true, "tar": true, "zip": true, "deb": true, "rpm": true, "example": true,
}

// isLabel reports whether s is a label this aliaser issued. Text that only
// looks like a label, or that was already in host data, is not one.
func (a *Aliaser) isLabel(s string) bool {
	if s == "" || a.raw[s] {
		return false
	}
	if _, ok := a.reverse[s]; ok {
		return true
	}
	_, ok := a.display[s]
	return ok && strings.HasPrefix(s, "host_")
}

// mailLocal returns an e-mail local part's label (user-1).
func (a *Aliaser) mailLocal(local string) string {
	if l, ok := a.mails[local]; ok {
		return l
	}
	l := a.nextLabel(&a.nMail, "user-%d")
	a.mails[local] = l
	a.reverse[l] = local
	return l
}

// domainLabel returns a domain's label (domain-1.example), or the domain
// itself when it is already a label.
func (a *Aliaser) domainLabel(d string) string {
	if a.isLabel(d) {
		return d
	}
	k := asciiLower(d)
	if l, ok := a.domains[k]; ok {
		return l
	}
	l := a.nextLabel(&a.nDomain, "domain-%d.example")
	a.domains[k] = l
	a.reverse[l] = d
	return l
}

// knownHostName reports whether d is one of the hosts' names.
func (a *Aliaser) knownHostName(d string) (string, bool) {
	l := asciiLower(d)
	for _, n := range a.names {
		if n.lower == l {
			return n.label, true
		}
	}
	return "", false
}

// hostPart aliases the host side of user@host or a host list member: an
// address becomes an IP label, a PatchMon host its host label, and any
// other dotted name a domain label.
func (a *Aliaser) hostPart(h string) string {
	switch {
	case h == "" || a.isLabel(h) || h == "ALL" || strings.Trim(h, "*?") == "":
		return h
	case net.ParseIP(h) != nil:
		return a.IP(h)
	}
	if ip, bits, ok := strings.Cut(h, "/"); ok && net.ParseIP(ip) != nil {
		return a.IP(ip) + "/" + bits
	}
	if l, ok := a.knownHostName(h); ok {
		return l
	}
	if strings.Contains(h, ".") {
		return a.domainLabel(h)
	}
	return h
}

// Email replaces every user@domain in s with user-N@domain-M.example.
func (a *Aliaser) Email(s string) string {
	return emailRe.ReplaceAllStringFunc(s, func(m string) string {
		local, dom, _ := strings.Cut(m, "@")
		if a.isLabel(local) && a.isLabel(dom) {
			return m
		}
		if !a.isLabel(local) {
			local = a.mailLocal(local)
		}
		return local + "@" + a.hostPart(dom)
	})
}

// Domain replaces fully qualified names that are not PatchMon hosts with
// domain-N.example. PatchMon hosts become their host label.
func (a *Aliaser) Domain(s string) string {
	return domainRe.ReplaceAllStringFunc(s, func(m string) string {
		if l, ok := a.knownHostName(m); ok {
			return l
		}
		last := m[strings.LastIndexByte(m, '.')+1:]
		if fileSuffixes[asciiLower(last)] {
			return m
		}
		return a.domainLabel(m)
	})
}

// wellKnownFiles are package-owned names under cron.d and sudoers.d. They
// name no one and say what the file is for.
var wellKnownFiles = map[string]bool{
	"README": true, "e2scrub_all": true, "popularity-contest": true, "0hourly": true, "sysstat": true,
	"php": true, "certbot": true, "anacron": true,
}

// fileLabel returns a file name's label (file-1).
func (a *Aliaser) fileLabel(name string) string {
	if l, ok := a.files[name]; ok {
		return l
	}
	l := a.nextLabel(&a.nFile, "file-%d")
	a.files[name] = l
	a.reverse[l] = name
	return l
}

// Path aliases a file path. A per-user crontab's name is a user name; a
// file under sudoers.d or cron.d is named by whoever made it, so it becomes
// file-N unless a package ships it. Home folders, host names and addresses
// are replaced as in Text.
func (a *Aliaser) Path(p string) string {
	if p == "" {
		return p
	}
	i := strings.LastIndexByte(p, '/')
	if i < 0 || i == len(p)-1 {
		return a.Text(p)
	}
	dir, base := p[:i], p[i+1:]
	switch {
	case dir == "/var/spool/cron/crontabs" || dir == "/var/spool/cron" || dir == "/var/cron/tabs":
		return dir + "/" + a.User(base)
	case strings.HasSuffix(dir, "/sudoers.d") || strings.HasSuffix(dir, "/cron.d"):
		if wellKnownFiles[base] {
			return a.Text(p)
		}
		return a.Text(dir) + "/" + a.fileLabel(base)
	}
	return a.Text(p)
}

// Indicator aliases an incident's shared indicator for its kind.
func (a *Aliaser) Indicator(kind, ind string) string {
	switch kind {
	case "source_ip":
		if net.ParseIP(ind) != nil {
			return a.IP(ind)
		}
		return a.Text(ind)
	case "config_change", "setuid", "perm_change":
		if i := strings.LastIndexByte(ind, '@'); i > 0 {
			return a.Path(ind[:i]) + ind[i:]
		}
		return a.Path(ind)
	case "ssh_key":
		// Fingerprints are shared across hosts and name no one.
		return ind
	}
	return a.Text(ind)
}

// Config kinds ConfigText knows. KindCronSystem is a crontab with a user
// field (/etc/crontab, cron.d).
const (
	KindCronSystem = "cron_system"
	kindCron       = "cron"
	kindSudoers    = "sudoers"
	kindSSHD       = "sshd"
	kindUnit       = "unit"
)

// wellKnownGroups name roles, not people, and are kept.
var wellKnownGroups = map[string]bool{
	"sudo": true, "wheel": true, "admin": true, "staff": true, "users": true, "docker": true,
	"sshusers": true, "ssh-users": true, "nogroup": true,
}

var upperAliasRe = regexp.MustCompile(`^[A-Z][A-Z0-9_]*$`)

// cfgUser aliases a user or group name found in a config line. Labels,
// ALL, alias names, wildcards and variables are kept; a %group, !negation,
// +netgroup or :group keeps its prefix.
func (a *Aliaser) cfgUser(name string) string {
	switch {
	case name == "" || a.isLabel(name) || upperAliasRe.MatchString(name) || strings.Trim(name, "*?") == "",
		strings.HasPrefix(name, "$"), wellKnownGroups[name]:
		return name
	case strings.ContainsAny(name[:1], "%!+:#"):
		if name[0] == '#' {
			return name // sudoers #uid
		}
		return name[:1] + a.cfgUser(name[1:])
	}
	return a.User(name)
}

// cfgUserList aliases a comma-separated list of names.
func (a *Aliaser) cfgUserList(s string) string {
	parts := strings.Split(s, ",")
	for i, p := range parts {
		t := strings.TrimSpace(p)
		if t == "" {
			continue
		}
		parts[i] = strings.Replace(p, t, a.cfgUser(t), 1)
	}
	return strings.Join(parts, ",")
}

// field is one whitespace-separated word and the space before it.
type field struct{ sp, w string }

func splitFields(s string) []field {
	var out []field
	i := 0
	for i < len(s) {
		j := i
		for j < len(s) && (s[j] == ' ' || s[j] == '\t') {
			j++
		}
		k := j
		for k < len(s) && s[k] != ' ' && s[k] != '\t' {
			k++
		}
		if k == j {
			out = append(out, field{sp: s[i:j]})
			break
		}
		out = append(out, field{sp: s[i:j], w: s[j:k]})
		i = k
	}
	return out
}

func joinFields(fs []field) string {
	var b strings.Builder
	for _, f := range fs {
		b.WriteString(f.sp)
		b.WriteString(f.w)
	}
	return b.String()
}

// ConfigText aliases one line of a config file of the given kind (sshd,
// sudoers, pam, cron, cron_system, preload, unit, or "" for free text):
// addresses, host names and home folders as in Text, then e-mail addresses
// and domains, then the fields that hold user and group names. A commented
// line is aliased as if it were not commented.
func (a *Aliaser) ConfigText(kind, line string) string {
	s := a.Domain(a.Email(a.Text(line)))
	if kind != "" {
		trimmed := strings.TrimLeft(s, " \t")
		lead := s[:len(s)-len(trimmed)]
		if strings.HasPrefix(trimmed, "#") && !sudoInclude(trimmed) || kind == kindUnit && strings.HasPrefix(trimmed, ";") {
			body := strings.TrimLeft(trimmed[1:], " \t#;")
			s = s[:len(s)-len(body)] + a.configFields(kind, body)
		} else {
			s = lead + a.configFields(kind, trimmed)
		}
	}
	return a.KnownNames(s)
}

// KnownNames replaces whole-word user names and e-mail local parts this
// aliaser has already labelled, so a name seen in one field is also hidden
// where it appears in a comment or free text. Names under three characters
// are left, as they match too much.
func (a *Aliaser) KnownNames(s string) string {
	type pair struct{ name, label string }
	var ps []pair
	for n, l := range a.users {
		ps = append(ps, pair{n, l})
	}
	for n, l := range a.mails {
		ps = append(ps, pair{n, l})
	}
	// Longest first, then by name, so the result never depends on map order.
	slices.SortFunc(ps, func(x, y pair) int {
		if len(x.name) != len(y.name) {
			return len(y.name) - len(x.name)
		}
		return strings.Compare(x.name, y.name)
	})
	for _, p := range ps {
		if len(p.name) < 3 || !strings.Contains(s, p.name) {
			continue
		}
		var b strings.Builder
		i := 0
		for {
			j := strings.Index(s[i:], p.name)
			if j < 0 {
				b.WriteString(s[i:])
				break
			}
			start, end := i+j, i+j+len(p.name)
			if wordStart(s, start) && wordEnd(s, end) {
				b.WriteString(s[i:start])
				b.WriteString(p.label)
			} else {
				b.WriteString(s[i:end])
			}
			i = end
		}
		s = b.String()
	}
	return s
}

func sudoInclude(s string) bool {
	return strings.HasPrefix(s, "#include") || strings.HasPrefix(s, "#includedir")
}

func (a *Aliaser) configFields(kind, s string) string {
	switch kind {
	case kindSudoers:
		return a.sudoersFields(s)
	case kindSSHD:
		return a.sshdFields(s)
	case kindCron, KindCronSystem:
		return a.cronFields(kind == KindCronSystem, s)
	case kindUnit:
		return a.unitFields(s)
	}
	return s
}

var (
	runasRe  = regexp.MustCompile(`\(([^)]*)\)`)
	mailtoRe = regexp.MustCompile(`(mailto\s*=\s*"?)([^"\s,]+)`)
)

func (a *Aliaser) sudoersFields(s string) string {
	fs := splitFields(s)
	if len(fs) == 0 || fs[0].w == "" {
		return s
	}
	first := fs[0].w
	switch {
	case first == "permit" || first == "deny":
		return a.doasFields(fs)
	case strings.HasPrefix(first, "Defaults"):
		if rest, ok := strings.CutPrefix(first, "Defaults:"); ok {
			fs[0].w = "Defaults:" + a.cfgUserList(rest)
		} else if rest, ok := strings.CutPrefix(first, "Defaults>"); ok {
			fs[0].w = "Defaults>" + a.cfgUserList(rest)
		} else if rest, ok := strings.CutPrefix(first, "Defaults@"); ok {
			fs[0].w = "Defaults@" + a.hostList(rest)
		}
		return mailtoRe.ReplaceAllStringFunc(joinFields(fs), func(m string) string {
			sm := mailtoRe.FindStringSubmatch(m)
			if strings.Contains(sm[2], "@") {
				return m // Email already replaced it
			}
			return sm[1] + a.cfgUser(sm[2])
		})
	case first == "Cmnd_Alias" || strings.HasPrefix(first, "@include") || strings.HasPrefix(first, "#include"):
		return s
	case first == "User_Alias" || first == "Runas_Alias" || first == "Host_Alias":
		line := joinFields(fs)
		before, after, ok := strings.Cut(line, "=")
		if !ok {
			return line
		}
		if first == "Host_Alias" {
			return before + "=" + a.hostList(after)
		}
		return before + "=" + a.cfgUserList(after)
	}
	// A user spec: users hosts = (runas:group) commands.
	fs[0].w = a.cfgUserList(first)
	line := joinFields(fs)
	return runasRe.ReplaceAllStringFunc(line, func(m string) string {
		inner := m[1 : len(m)-1]
		users, groups, hasGroups := strings.Cut(inner, ":")
		out := a.cfgUserList(users)
		if hasGroups {
			out += ":" + a.cfgUserList(groups)
		}
		return "(" + out + ")"
	})
}

// hostList aliases a comma-separated sudoers host list.
func (a *Aliaser) hostList(s string) string {
	parts := strings.Split(s, ",")
	for i, p := range parts {
		t := strings.TrimSpace(p)
		if t == "" {
			continue
		}
		neg := ""
		if strings.HasPrefix(t, "!") {
			neg, t = "!", t[1:]
		}
		parts[i] = strings.Replace(p, strings.TrimSpace(p), neg+a.hostPart(t), 1)
	}
	return strings.Join(parts, ",")
}

// doasFields aliases "permit|deny [options] identity [as target] [cmd ...]".
func (a *Aliaser) doasFields(fs []field) string {
	i := 1
	for i < len(fs) {
		w := fs[i].w
		switch {
		case w == "nopass" || w == "nolog" || w == "persist" || w == "keepenv" || w == "insult":
			i++
			continue
		case w == "setenv" || strings.HasPrefix(w, "{"):
			for i < len(fs) && !strings.Contains(fs[i].w, "}") {
				i++
			}
			i++
			continue
		}
		break
	}
	if i < len(fs) && fs[i].w != "" {
		fs[i].w = a.cfgUser(fs[i].w)
		i++
	}
	if i+1 < len(fs) && fs[i].w == "as" {
		fs[i+1].w = a.cfgUser(fs[i+1].w)
	}
	return joinFields(fs)
}

func (a *Aliaser) sshdFields(s string) string {
	fs := splitFields(s)
	if len(fs) == 0 || fs[0].w == "" {
		return s
	}
	switch strings.ToLower(fs[0].w) {
	case "allowusers", "denyusers", "allowgroups", "denygroups":
		for i := 1; i < len(fs); i++ {
			if fs[i].w == "" {
				continue
			}
			if u, h, ok := strings.Cut(fs[i].w, "@"); ok {
				fs[i].w = a.cfgUser(u) + "@" + a.hostPart(h)
			} else {
				fs[i].w = a.cfgUser(fs[i].w)
			}
		}
	case "match":
		for i := 1; i+1 < len(fs); i++ {
			if k := strings.ToLower(fs[i].w); k == "user" || k == "group" {
				fs[i+1].w = a.cfgUserList(fs[i+1].w)
				i++
			}
		}
	}
	return joinFields(fs)
}

var envLineRe = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*\s*=`)

func (a *Aliaser) cronFields(system bool, s string) string {
	if envLineRe.MatchString(s) {
		key, val, _ := strings.Cut(s, "=")
		if strings.EqualFold(strings.TrimSpace(key), "MAILTO") {
			v := strings.TrimSpace(val)
			q := strings.Trim(v, `"'`)
			if q != "" && !strings.Contains(q, "@") {
				return key + "=" + strings.Replace(val, q, a.cfgUser(q), 1)
			}
		}
		return s
	}
	fs := splitFields(s)
	if system {
		u := 5
		if len(fs) > 0 && strings.HasPrefix(fs[0].w, "@") {
			u = 1
		}
		if u < len(fs) && fs[u].w != "" {
			fs[u].w = a.cfgUser(fs[u].w)
		}
	}
	a.commandFields(fs)
	return joinFields(fs)
}

var userAtHostRe = regexp.MustCompile(`^([A-Za-z0-9._-]+)@([A-Za-z0-9._-]+)(:.*)?$`)

// commandFields aliases the users named in a shell command: after sudo -u,
// runuser -u, su and chown, and both parts of user@host targets.
func (a *Aliaser) commandFields(fs []field) {
	for i := range fs {
		w := fs[i].w
		if m := userAtHostRe.FindStringSubmatch(w); m != nil {
			fs[i].w = a.cfgUser(m[1]) + "@" + a.hostPart(m[2]) + m[3]
			continue
		}
		base := w[strings.LastIndexByte(w, '/')+1:]
		switch base {
		case "sudo", "runuser":
			for j := i + 1; j+1 < len(fs) && strings.HasPrefix(fs[j].w, "-"); j++ {
				if fs[j].w == "-u" {
					fs[j+1].w = a.cfgUser(fs[j+1].w)
					break
				}
			}
		case "su":
			for j := i + 1; j < len(fs); j++ {
				if fs[j].w == "-c" {
					break
				}
				if strings.HasPrefix(fs[j].w, "-") {
					continue
				}
				fs[j].w = a.cfgUser(fs[j].w)
				break
			}
		case "chown":
			for j := i + 1; j < len(fs); j++ {
				if strings.HasPrefix(fs[j].w, "-") {
					continue
				}
				u, g, ok := strings.Cut(fs[j].w, ":")
				if ok {
					fs[j].w = a.cfgUser(u) + ":" + g
				} else {
					fs[j].w = a.cfgUser(u)
				}
				break
			}
		}
	}
}

func (a *Aliaser) unitFields(s string) string {
	key, val, ok := strings.Cut(s, "=")
	if !ok {
		return s
	}
	switch k := strings.TrimSpace(key); {
	case k == "User" || k == "Group":
		v := strings.TrimSpace(val)
		if v == "" {
			return s
		}
		return key + "=" + strings.Replace(val, v, a.cfgUser(v), 1)
	case k == "SupplementaryGroups":
		fs := splitFields(val)
		for i := range fs {
			fs[i].w = a.cfgUser(fs[i].w)
		}
		return key + "=" + joinFields(fs)
	case strings.HasPrefix(k, "Exec"):
		fs := splitFields(val)
		a.commandFields(fs)
		return key + "=" + joinFields(fs)
	}
	return s
}

// EvidenceConfig is Evidence for a config-backed event: path goes through
// Path, owner through User, and every other string through ConfigText.
func (a *Aliaser) EvidenceConfig(ev map[string]any) map[string]any {
	if ev == nil {
		return nil
	}
	out := make(map[string]any, len(ev))
	keys := make([]string, 0, len(ev))
	for k := range ev {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	for _, k := range keys {
		switch v := ev[k].(type) {
		case string:
			switch k {
			case "path":
				out[k] = a.Path(v)
			case "owner":
				out[k] = a.User(v)
			default:
				out[k] = a.ConfigText("", v)
			}
		case map[string]any:
			out[k] = a.EvidenceConfig(v)
		case []any:
			xs := make([]any, len(v))
			for i, x := range v {
				if s, ok := x.(string); ok {
					xs[i] = a.ConfigText("", s)
				} else if m, ok := x.(map[string]any); ok {
					xs[i] = a.EvidenceConfig(m)
				} else {
					xs[i] = x
				}
			}
			out[k] = xs
		case []string:
			xs := make([]string, len(v))
			for i, x := range v {
				xs[i] = a.ConfigText("", x)
			}
			out[k] = xs
		default:
			out[k] = v
		}
	}
	return out
}

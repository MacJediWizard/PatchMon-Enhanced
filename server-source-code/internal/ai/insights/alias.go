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
	reverse  map[string]string // ip/user/container label -> original
	nHost    int
	nIP      int
	nUser    int
	nBox     int
}

type nameLabel struct {
	lower string
	label string
}

// NewAliaser labels every host up front, so a host named in free text is
// replaced even when the data never refers to it by id.
func NewAliaser(hosts []HostName) *Aliaser {
	a := &Aliaser{
		hostByID: map[string]string{}, display: map[string]string{},
		ips: map[string]string{}, users: map[string]string{}, boxes: map[string]string{}, reverse: map[string]string{},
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
	a.nHost++
	l := fmt.Sprintf("host_%02d", a.nHost)
	a.hostByID[id] = l
	a.display[l] = id
	return l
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
	a.nIP++
	l := fmt.Sprintf("ip_%02d", a.nIP)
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
	a.nUser++
	l := fmt.Sprintf("user_%02d", a.nUser)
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
	a.nBox++
	l := fmt.Sprintf("container_%02d", a.nBox)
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
	labelRe = regexp.MustCompile(`\b(host|ip|user|container)_\d{2,}\b`)
)

// Text replaces home folders, host names and IP addresses in free text.
func (a *Aliaser) Text(s string) string {
	if s == "" {
		return s
	}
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

// Restore puts real names back into model output. Unknown labels are left
// as they are.
func (a *Aliaser) Restore(s string) string {
	if s == "" {
		return s
	}
	return labelRe.ReplaceAllStringFunc(s, func(m string) string {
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

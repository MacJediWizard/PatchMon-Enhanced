// Package askcat is the fixed catalogue of read-only security queries a
// person can run from the Ask box. The AI may only pick one of these by id
// and fill its typed parameters; this package validates the pick and words
// it. It imports only the standard library so internal/ai/insights can use
// it without reaching the store or the database.
package askcat

import (
	"encoding/json"
	"errors"
	"math"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
)

// Version changes whenever any query, parameter, enum value, column or note
// changes. Cache keys include it.
const Version = "4"

// Row limits and the per-run time limit.
const (
	MaxRows      = 200
	DefaultLimit = 100
	QueryTimeout = 5 * time.Second
	// MaxParams is the most parameters one pick may carry.
	MaxParams = 8
	// MaxQuestionRunes is the longest question accepted after NormalizeQuestion.
	MaxQuestionRunes = 300
)

// ParamKind is the type of a parameter.
type ParamKind string

// Parameter kinds.
const (
	KindEnum    ParamKind = "enum"
	KindInt     ParamKind = "int"
	KindBool    ParamKind = "bool"
	KindHost    ParamKind = "host"    // host id; the AI sends a host_NN label
	KindGroup   ParamKind = "group"   // host group id; the AI sends a group_NN label
	KindPort    ParamKind = "port"    // 1..65535
	KindAddress ParamKind = "address" // IP or CIDR; the AI sends ip_NN or ip_NN/len
	KindPackage ParamKind = "package"
	KindProgram ParamKind = "program"
	KindPath    ParamKind = "path"
)

// Param is one parameter of a query.
type Param struct {
	Name     string    `json:"name"`
	Label    string    `json:"label"`
	Kind     ParamKind `json:"kind"`
	Required bool      `json:"required"`
	Values   []string  `json:"values,omitempty"`
	Min      int       `json:"min,omitempty"`
	Max      int       `json:"max,omitempty"`
	Default  any       `json:"default,omitempty"`
}

// Column is one result column. Kind is text, host, time, int, bool,
// severity, tier, list or link.
type Column struct {
	Key   string `json:"key"`
	Label string `json:"label"`
	Kind  string `json:"kind"`
}

// Coverage says which report freshness a query depends on.
type Coverage string

// Coverage kinds.
const (
	CoverSecurity Coverage = "security"
	CoverPackages Coverage = "packages"
)

// Checks a query can depend on. They match the store's collector names
// (askcat does not import store; a store test keeps them in step).
const (
	CheckAuth        = "auth"
	CheckListeners   = "listeners"
	CheckConfigs     = "configs"
	CheckConnections = "connections"
	CheckSSHKeys     = "ssh_keys"
	CheckUnits       = "systemd_units"
	CheckModules     = "kernel_modules"
	CheckSetuid      = "setuid"
	CheckMacDenials  = "mac_denials"
	CheckPrivesc     = "privesc"
)

// Query is one catalogue entry.
type Query struct {
	ID       string
	Title    string
	Group    string
	Words    string // template, see Words
	Note     string // limits of this query, shown under results
	Coverage Coverage
	// Check is the security check the query reads (a collector name, see
	// the Check constants). Only hosts whose newest report has it working
	// count as checked. Empty means any recent security report.
	Check   string
	Params  []Param
	Columns []Column
}

// Params are canonical parameter values: string, int or bool. host and
// group hold ids.
type Params map[string]any

// Error is a parameter that failed validation. Reason is fixed wording and
// never repeats the input.
type Error struct {
	Param  string
	Reason string
}

func (e *Error) Error() string {
	if e.Param == "" {
		return "invalid parameter: " + e.Reason
	}
	return "invalid parameter " + e.Param + ": " + e.Reason
}

// ErrUnknownQuery is returned for an id not in the catalogue.
var ErrUnknownQuery = errors.New("unknown query")

var (
	packageRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.+_-]{0,99}\*?$`)
	programRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+-]{0,63}$`)
	pathRe    = regexp.MustCompile(`^/[A-Za-z0-9._@+/-]{0,254}\*?$`)
	idRe      = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,63}$`)
)

// Common parameters every query takes.
func hostParam(required bool) Param {
	return Param{Name: "host", Label: "Host", Kind: KindHost, Required: required}
}

var (
	groupParam = Param{Name: "group", Label: "Host group", Kind: KindGroup}
	limitParam = Param{Name: "limit", Label: "Most rows", Kind: KindInt, Min: 1, Max: MaxRows, Default: DefaultLimit}
)

var (
	catalogue []Query
	byID      map[string]int
)

func init() {
	catalogue = buildCatalogue()
	byID = make(map[string]int, len(catalogue))
	for i, q := range catalogue {
		byID[q.ID] = i
	}
}

// All returns the catalogue in its fixed order.
func All() []Query { return slices.Clone(catalogue) }

// Lookup returns the query with the given id.
func Lookup(id string) (Query, bool) {
	i, ok := byID[id]
	if !ok {
		return Query{}, false
	}
	return catalogue[i], true
}

// FindParam returns the named parameter of q.
func FindParam(q Query, name string) (Param, bool) {
	for _, p := range q.Params {
		if p.Name == name {
			return p, true
		}
	}
	return Param{}, false
}

// Validate checks raw values for query id and returns canonical params with
// defaults applied.
func Validate(id string, raw map[string]any) (Params, error) {
	return validate(id, raw, false)
}

// ValidatePick is Validate for the AI's pick, which may leave out a required
// host: the Host tab pins the host after the pick, and the handler runs
// Validate again on the final params.
func ValidatePick(id string, raw map[string]any) (Params, error) {
	return validate(id, raw, true)
}

func validate(id string, raw map[string]any, hostMayBeMissing bool) (Params, error) {
	q, ok := Lookup(id)
	if !ok {
		return nil, ErrUnknownQuery
	}
	if len(raw) > MaxParams {
		return nil, &Error{Reason: "too many parameters"}
	}
	out := Params{}
	for name, v := range raw {
		p, ok := FindParam(q, name)
		if !ok {
			return nil, &Error{Reason: "unknown parameter"}
		}
		cv, err := checkValue(p, v)
		if err != nil {
			return nil, err
		}
		out[name] = cv
	}
	if _, h := out["host"]; h {
		if _, g := out["group"]; g {
			return nil, &Error{Param: "group", Reason: "pick a host or a group, not both"}
		}
	}
	for _, p := range q.Params {
		if _, ok := out[p.Name]; ok {
			continue
		}
		if p.Required && (!hostMayBeMissing || p.Kind != KindHost) {
			return nil, &Error{Param: p.Name, Reason: "is required"}
		}
		if p.Default != nil {
			out[p.Name] = p.Default
		}
	}
	return out, nil
}

func intValue(v any) (int, bool) {
	switch n := v.(type) {
	case int:
		return n, true
	case int64:
		if n < math.MinInt32 || n > math.MaxInt32 {
			return 0, false
		}
		return int(n), true
	case float64:
		if n != math.Trunc(n) || n < math.MinInt32 || n > math.MaxInt32 {
			return 0, false
		}
		return int(n), true
	case json.Number:
		i, err := strconv.ParseInt(string(n), 10, 32)
		if err != nil {
			return 0, false
		}
		return int(i), true
	}
	return 0, false
}

// badText reports characters no text parameter may hold.
func badText(s string) bool {
	for _, r := range s {
		if unicode.IsControl(r) || unicode.IsSpace(r) || strings.ContainsRune("%'\";\\`", r) {
			return true
		}
	}
	return false
}

func checkValue(p Param, v any) (any, error) {
	switch p.Kind {
	case KindInt, KindPort:
		n, ok := intValue(v)
		lo, hi := p.Min, p.Max
		if p.Kind == KindPort {
			lo, hi = 1, 65535
		}
		if !ok || n < lo || n > hi {
			return nil, &Error{Param: p.Name, Reason: "must be a whole number from " + strconv.Itoa(lo) + " to " + strconv.Itoa(hi)}
		}
		return n, nil
	case KindBool:
		b, ok := v.(bool)
		if !ok {
			return nil, &Error{Param: p.Name, Reason: "must be true or false"}
		}
		return b, nil
	}
	s, ok := v.(string)
	if !ok {
		return nil, &Error{Param: p.Name, Reason: "must be text"}
	}
	switch p.Kind {
	case KindEnum:
		if !slices.Contains(p.Values, s) {
			return nil, &Error{Param: p.Name, Reason: "must be one of the listed values"}
		}
		return s, nil
	case KindHost, KindGroup:
		if !idRe.MatchString(s) {
			return nil, &Error{Param: p.Name, Reason: "is not a valid id"}
		}
		return s, nil
	case KindAddress:
		c, ok := canonicalAddress(s)
		if !ok {
			return nil, &Error{Param: p.Name, Reason: "must be an IP address or a network such as 10.0.0.0/24"}
		}
		return c, nil
	case KindPackage:
		if badText(s) || !packageRe.MatchString(s) {
			return nil, &Error{Param: p.Name, Reason: "must be a package name, optionally ending in *"}
		}
		return s, nil
	case KindProgram:
		if badText(s) || !programRe.MatchString(s) {
			return nil, &Error{Param: p.Name, Reason: "must be a program name"}
		}
		return s, nil
	case KindPath:
		if badText(s) || !pathRe.MatchString(s) || strings.Contains(s, "..") || strings.Contains(s, "//") {
			return nil, &Error{Param: p.Name, Reason: "must be a full path, optionally ending in *"}
		}
		return s, nil
	}
	return nil, &Error{Param: p.Name, Reason: "is not supported"}
}

// canonicalAddress parses an IP or a CIDR with a prefix of /8../32 for
// IPv4 or /32../128 for IPv6.
func canonicalAddress(s string) (string, bool) {
	if strings.Contains(s, "/") {
		pfx, err := netip.ParsePrefix(s)
		if err != nil {
			return "", false
		}
		b := pfx.Bits()
		if pfx.Addr().Is4() && (b < 8 || b > 32) || pfx.Addr().Is6() && (b < 32 || b > 128) {
			return "", false
		}
		return pfx.Masked().String(), true
	}
	a, err := netip.ParseAddr(s)
	if err != nil || a.Zone() != "" {
		return "", false
	}
	return a.Unmap().String(), true
}

// Prefix turns a canonical address param into a prefix (a single address
// becomes /32 or /128).
func Prefix(s string) (netip.Prefix, bool) {
	if strings.Contains(s, "/") {
		p, err := netip.ParsePrefix(s)
		return p.Masked(), err == nil
	}
	a, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Prefix{}, false
	}
	a = a.Unmap()
	return netip.PrefixFrom(a, a.BitLen()), true
}

// LikePattern turns a value that may end in * into a LIKE pattern with \
// escaping. exact is false when the value had a trailing *.
func LikePattern(s string) (pattern string, exact bool) {
	prefix, star := strings.CutSuffix(s, "*")
	r := strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`)
	if star {
		return r.Replace(prefix) + "%", false
	}
	return r.Replace(s), true
}

// modelParam is a parameter as the AI sees it.
type modelParam struct {
	Name     string    `json:"name"`
	Kind     ParamKind `json:"kind"`
	Required bool      `json:"required"`
	Values   []string  `json:"values,omitempty"`
	Min      int       `json:"min,omitempty"`
	Max      int       `json:"max,omitempty"`
}

type modelQuery struct {
	ID     string       `json:"id"`
	Title  string       `json:"title"`
	Group  string       `json:"group"`
	Params []modelParam `json:"params"`
}

// Describe is the catalogue as sent to the AI: ids, titles, groups and
// parameter shapes. No words, notes or columns.
func Describe() []byte {
	out := make([]modelQuery, 0, len(catalogue))
	for _, q := range catalogue {
		mq := modelQuery{ID: q.ID, Title: q.Title, Group: q.Group, Params: []modelParam{}}
		for _, p := range q.Params {
			mq.Params = append(mq.Params, modelParam{Name: p.Name, Kind: p.Kind, Required: p.Required, Values: p.Values, Min: p.Min, Max: p.Max})
		}
		out = append(out, mq)
	}
	b, _ := json.Marshal(out)
	return b
}

// UIQuery is a catalogue entry as the catalogue route returns it.
type UIQuery struct {
	ID       string   `json:"id"`
	Title    string   `json:"title"`
	Group    string   `json:"group"`
	Note     string   `json:"note"`
	Coverage Coverage `json:"coverage"`
	Check    string   `json:"check,omitempty"`
	Params   []Param  `json:"params"`
	Columns  []Column `json:"columns"`
}

// UIQueries is the catalogue for the catalogue route.
func UIQueries() []UIQuery {
	out := make([]UIQuery, 0, len(catalogue))
	for _, q := range catalogue {
		out = append(out, UIQuery{ID: q.ID, Title: q.Title, Group: q.Group, Note: q.Note, Coverage: q.Coverage, Check: q.Check, Params: q.Params, Columns: q.Columns})
	}
	return out
}

// DescribeUI is UIQueries as JSON.
func DescribeUI() []byte {
	b, _ := json.Marshal(UIQueries())
	return b
}

// phrases turn an optional parameter into words; "" leaves it out.
var phrases = map[string]func(v string) string{
	"scope": func(v string) string {
		switch v {
		case "network":
			return " on a non-loopback address"
		case "loopback":
			return " on loopback only"
		}
		return ""
	},
	"listening": func(v string) string {
		switch v {
		case "network":
			return ", where it listens on a non-loopback address"
		case "none":
			return ", where it does not listen on any port"
		}
		return ""
	},
	"severity":      anyPhrase(" of severity "),
	"event_type":    anyPhrase(" of type "),
	"path_kind":     anyPhrase(" to files of kind "),
	"source":        anyPhrase(" that were "),
	"incident_kind": anyPhrase(" of kind "),
	"state": func(v string) string {
		switch v {
		case "open":
			return " that are still open"
		case "resolved":
			return " that are resolved"
		}
		return ""
	},
	"status": func(v string) string {
		switch v {
		case "open":
			return " that are still open"
		case "resolved":
			return " that are resolved"
		}
		return ""
	},
	"security_only": func(v string) string {
		if v == "true" {
			return ", security updates only"
		}
		return ""
	},
	"tainted_only": func(v string) string {
		if v == "true" {
			return " that taint the kernel"
		}
		return ""
	},
	"path": func(v string) string {
		if v == "" {
			return ""
		}
		return " matching " + v
	},
}

func anyPhrase(prefix string) func(string) string {
	return func(v string) string {
		if v == "" || v == "any" {
			return ""
		}
		return prefix + v
	}
}

var (
	placeholderRe = regexp.MustCompile(`\{(\+?)([a-z_]+)\}`)
	pluralRe      = regexp.MustCompile(`\b1 (day|hour|host|update)s\b`)
)

func valueText(v any) string {
	switch x := v.(type) {
	case nil:
		return ""
	case string:
		return x
	case int:
		return strconv.Itoa(x)
	case bool:
		return strconv.FormatBool(x)
	}
	return ""
}

// Words fills q.Words from p. {name} is the value; {+name} is the
// parameter's phrase, empty when it is "any" or unset. The scope is always
// spelled out: "limited to host X", "limited to group X" or "on all hosts
// you can see". names maps ("host"|"group", id) to a display name; an empty
// result shows the id.
func Words(q Query, p Params, names func(kind, id string) string) string {
	s := placeholderRe.ReplaceAllStringFunc(q.Words, func(m string) string {
		sub := placeholderRe.FindStringSubmatch(m)
		v := valueText(p[sub[2]])
		if sub[1] == "+" {
			if f, ok := phrases[sub[2]]; ok {
				return f(v)
			}
			return ""
		}
		return v
	})
	s = pluralRe.ReplaceAllString(s, "1 $1")
	name := func(kind, id string) string {
		if names != nil {
			if n := names(kind, id); n != "" {
				return n
			}
		}
		return id
	}
	switch {
	case valueText(p["host"]) != "":
		return s + ", limited to host " + name("host", valueText(p["host"]))
	case valueText(p["group"]) != "":
		return s + ", limited to group " + name("group", valueText(p["group"]))
	}
	return s + ", on all hosts you can see"
}

// NormalizeQuestion collapses whitespace, drops control characters, trims
// and drops trailing ?, . and !. It keeps case: paths, programs and
// packages are case-sensitive.
func NormalizeQuestion(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch {
		case unicode.IsSpace(r):
			b.WriteRune(' ')
		case unicode.IsControl(r):
		default:
			b.WriteRune(r)
		}
	}
	s = strings.Join(strings.Fields(b.String()), " ")
	return strings.TrimSpace(strings.TrimRight(s, "?.! "))
}

package askcat

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os/exec"
	"regexp"
	"strings"
	"testing"
)

func TestAskcatImportsStdlibOnly(t *testing.T) {
	out, err := exec.Command("go", "list", "-deps", ".").Output()
	if err != nil {
		t.Fatalf("go list: %v", err)
	}
	self := "github.com/PatchMon/PatchMon/server-source-code/internal/security/askcat"
	for _, dep := range strings.Fields(string(out)) {
		if dep == self {
			continue
		}
		first, _, _ := strings.Cut(dep, "/")
		if strings.Contains(first, ".") {
			t.Errorf("askcat depends on non-stdlib package %s", dep)
		}
	}
}

func hash(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

// Recorded catalogue hashes. A change to any query, param, enum, column or
// note changes these: bump Version, then record the new hashes.
const (
	pinnedVersion  = "2"
	pinnedDescribe = "fd39cbffcf9342fe56ea444d4167fa0491ac677f9efa7de9b193e4673eb16afa"
	pinnedUI       = "b00589537c285523fae5a600a17555eb12d287034f893b6883b7d0fa8ffac7c0"
)

func TestCatalogueVersionPinned(t *testing.T) {
	d, u := hash(Describe()), hash(DescribeUI())
	if Version != pinnedVersion || d != pinnedDescribe || u != pinnedUI {
		t.Fatalf("catalogue changed: bump Version and record the hashes\nversion %s describe %s ui %s", Version, d, u)
	}
}

func TestCatalogueIDsUniqueAndWellFormed(t *testing.T) {
	re := regexp.MustCompile(`^[a-z][a-z0-9_]{2,47}$`)
	seen := map[string]bool{}
	all := All()
	if len(all) != 24 {
		t.Fatalf("%d queries, want 24", len(all))
	}
	for _, q := range all {
		if !re.MatchString(q.ID) || seen[q.ID] {
			t.Errorf("bad or duplicate id %q", q.ID)
		}
		seen[q.ID] = true
		if q.Title == "" || q.Group == "" || q.Words == "" || len(q.Columns) == 0 {
			t.Errorf("%s: missing title, group, words or columns", q.ID)
		}
		if q.Coverage != CoverSecurity && q.Coverage != CoverPackages {
			t.Errorf("%s: coverage %q", q.ID, q.Coverage)
		}
		if len(q.Params) > MaxParams {
			t.Errorf("%s: %d params", q.ID, len(q.Params))
		}
		names := map[string]bool{}
		for _, p := range q.Params {
			if names[p.Name] {
				t.Errorf("%s: duplicate param %s", q.ID, p.Name)
			}
			names[p.Name] = true
			if p.Label == "" {
				t.Errorf("%s.%s: no label", q.ID, p.Name)
			}
		}
	}
}

func TestEveryQueryTakesHostAndGroup(t *testing.T) {
	for _, q := range All() {
		h, okH := FindParam(q, "host")
		g, okG := FindParam(q, "group")
		l, okL := FindParam(q, "limit")
		if !okH || !okG || !okL || h.Kind != KindHost || g.Kind != KindGroup || l.Max != MaxRows {
			t.Errorf("%s: host/group/limit missing", q.ID)
		}
		want := q.ID == "ssh_keys_on_host" || q.ID == "setuid_programs_on_host"
		if h.Required != want {
			t.Errorf("%s: host required %v", q.ID, h.Required)
		}
	}
}

func TestValidateRejectsUnknownQuery(t *testing.T) {
	if _, err := Validate("drop_hosts", nil); !errors.Is(err, ErrUnknownQuery) {
		t.Fatalf("err %v", err)
	}
}

func TestValidateRejectsUnknownParam(t *testing.T) {
	_, err := Validate("listeners_on_port", map[string]any{"port": 22, "sql": "x"})
	var e *Error
	if !errors.As(err, &e) {
		t.Fatalf("err %v", err)
	}
	if strings.Contains(e.Error(), "sql") {
		t.Fatalf("error echoes input: %v", e)
	}
}

func TestValidateRejectsOutOfRange(t *testing.T) {
	cases := []struct {
		id  string
		raw map[string]any
	}{
		{"listeners_on_port", map[string]any{"port": 0}},
		{"listeners_on_port", map[string]any{"port": 65536}},
		{"events_since", map[string]any{"days": 91}},
		{"events_open", map[string]any{"limit": 201}},
		{"listeners_on_port", map[string]any{"port": 22.5}},
		{"listeners_on_port", map[string]any{"port": "22"}},
	}
	for _, c := range cases {
		if _, err := Validate(c.id, c.raw); err == nil {
			t.Errorf("%s %v accepted", c.id, c.raw)
		}
	}
}

func TestValidateRejectsInjectionLike(t *testing.T) {
	cases := []struct{ id, name, v string }{
		{"pending_package", "package", "nginx'; DROP TABLE hosts;--"},
		{"pending_package", "package", "a%"},
		{"config_changes_to_path", "path", "../etc/shadow"},
		{"config_changes_to_path", "path", "/etc/../shadow"},
		{"config_changes_to_path", "path", "/etc//x"},
		{"listeners_by_program", "program", "$(id)"},
		{"listeners_by_program", "program", "a b"},
		{"listeners_by_program", "program", "a\x00"},
		{"pending_package", "package", strings.Repeat("a", 101)},
		{"peers_to_address", "address", "10.0.0.0/4"},
		{"peers_to_address", "address", "ip_01"},
		{"listeners_on_port", "host", "host 1"},
	}
	for _, c := range cases {
		raw := map[string]any{c.name: c.v}
		switch c.id {
		case "listeners_on_port":
			raw["port"] = 22
		}
		if _, err := Validate(c.id, raw); err == nil {
			t.Errorf("%s %s=%q accepted", c.id, c.name, c.v)
		}
	}
}

func TestValidateAcceptsMixedCasePackages(t *testing.T) {
	for _, p := range []string{"NetworkManager", "ImageMagick", "perl-DBI", "libssl*", "g++"} {
		if _, err := Validate("pending_package", map[string]any{"package": p}); err != nil {
			t.Errorf("%s: %v", p, err)
		}
	}
}

func TestValidateRejectsHostAndGroupTogether(t *testing.T) {
	if _, err := Validate("events_open", map[string]any{"host": "h1", "group": "g1"}); err == nil {
		t.Fatal("host and group together accepted")
	}
}

func TestValidateAppliesDefaults(t *testing.T) {
	p, err := Validate("listeners_on_port", map[string]any{"port": 22})
	if err != nil {
		t.Fatal(err)
	}
	if p["scope"] != "any" || p["limit"] != DefaultLimit || p["port"] != 22 {
		t.Fatalf("params %v", p)
	}
	if _, ok := p["host"]; ok {
		t.Fatal("host defaulted")
	}
	p, _ = Validate("events_since", nil)
	if p["days"] != 7 || p["state"] != "any" || p["severity"] != "any" {
		t.Fatalf("params %v", p)
	}
	p, _ = Validate("peers_to_address", map[string]any{"address": "10.1.2.0/24"})
	if p["address"] != "10.1.2.0/24" {
		t.Fatalf("address %v", p["address"])
	}
	p, _ = Validate("peers_to_address", map[string]any{"address": "10.1.2.9/24"})
	if p["address"] != "10.1.2.0/24" {
		t.Fatalf("address not masked: %v", p["address"])
	}
}

func TestValidateRequiresRequired(t *testing.T) {
	for _, id := range []string{"listeners_on_port", "ssh_keys_on_host", "setuid_programs_on_host", "hosts_by_posture"} {
		if _, err := Validate(id, nil); err == nil {
			t.Errorf("%s: missing required param accepted", id)
		}
	}
}

func names(kind, id string) string {
	return map[string]string{"host:h1": "web1", "group:g1": "web", "host:h2": "nginx"}[kind+":"+id]
}

func TestWordsDeterministic(t *testing.T) {
	q, _ := Lookup("listeners_on_port")
	p, _ := Validate("listeners_on_port", map[string]any{"port": 22, "scope": "network", "host": "h1"})
	a := Words(q, p, names)
	for range 20 {
		if b := Words(q, p, names); b != a {
			t.Fatalf("%q != %q", a, b)
		}
	}
	if a != "Hosts with port 22 open on a non-loopback address, limited to host web1" {
		t.Fatalf("words %q", a)
	}
	q, _ = Lookup("events_since")
	p, _ = Validate("events_since", map[string]any{"days": 1})
	if w := Words(q, p, names); w != "Alerts seen in the last 1 day, on all hosts you can see" {
		t.Fatalf("words %q", w)
	}
	for _, q := range All() {
		raw := map[string]any{}
		for _, prm := range q.Params {
			if prm.Required {
				raw[prm.Name] = sample(prm)
			}
		}
		p, err := Validate(q.ID, raw)
		if err != nil {
			t.Fatalf("%s: %v", q.ID, err)
		}
		w := Words(q, p, names)
		if strings.ContainsAny(w, "{}") || strings.Contains(w, "  ") {
			t.Errorf("%s: words %q", q.ID, w)
		}
	}
}

func sample(p Param) any {
	switch p.Kind {
	case KindEnum:
		return p.Values[0]
	case KindPort:
		return 22
	case KindHost:
		return "h1"
	case KindAddress:
		return "10.0.0.5"
	case KindPackage, KindProgram:
		return "nginx"
	case KindPath:
		return "/etc/ssh/sshd_config"
	}
	return nil
}

func TestWordsSayNonLoopbackNotNetwork(t *testing.T) {
	for _, q := range All() {
		raw := map[string]any{}
		for _, prm := range q.Params {
			if prm.Required {
				raw[prm.Name] = sample(prm)
			}
			if prm.Name == "scope" || prm.Name == "listening" {
				raw[prm.Name] = "network"
			}
		}
		p, err := Validate(q.ID, raw)
		if err != nil {
			t.Fatalf("%s: %v", q.ID, err)
		}
		w := strings.ToLower(Words(q, p, names))
		if strings.Contains(w, "from the network") || strings.Contains(w, "internet") {
			t.Errorf("%s: %q", q.ID, w)
		}
		if _, ok := FindParam(q, "scope"); ok && !strings.Contains(w, "non-loopback address") {
			t.Errorf("%s: %q", q.ID, w)
		}
	}
}

func TestWordsAlwaysNameHostScope(t *testing.T) {
	q, _ := Lookup("listeners_by_program")
	p, _ := Validate(q.ID, map[string]any{"program": "nginx", "host": "h2"})
	if w := Words(q, p, names); !strings.HasSuffix(w, ", limited to host nginx") {
		t.Fatalf("%q", w)
	}
	p, _ = Validate(q.ID, map[string]any{"program": "nginx", "group": "g1"})
	if w := Words(q, p, names); !strings.HasSuffix(w, ", limited to group web") {
		t.Fatalf("%q", w)
	}
	p, _ = Validate(q.ID, map[string]any{"program": "nginx"})
	if w := Words(q, p, names); !strings.HasSuffix(w, ", on all hosts you can see") {
		t.Fatalf("%q", w)
	}
	// An unknown name shows the id.
	p, _ = Validate(q.ID, map[string]any{"program": "nginx", "host": "zz"})
	if w := Words(q, p, names); !strings.HasSuffix(w, ", limited to host zz") {
		t.Fatalf("%q", w)
	}
}

func TestNormalizeQuestionKeepsCase(t *testing.T) {
	got := NormalizeQuestion("  Which hosts\tchanged   /etc/X11\x07 config??!  ")
	if got != "Which hosts changed /etc/X11 config" {
		t.Fatalf("%q", got)
	}
}

func TestLikePattern(t *testing.T) {
	if p, exact := LikePattern("lib_ssl*"); p != `lib\_ssl%` || exact {
		t.Fatalf("%q %v", p, exact)
	}
	if p, exact := LikePattern("lib_ssl"); p != `lib\_ssl` || !exact {
		t.Fatalf("%q %v", p, exact)
	}
}

func TestValidatePickAllowsMissingHost(t *testing.T) {
	if _, err := Validate("ssh_keys_on_host", map[string]any{}); err == nil {
		t.Fatal("Validate accepted a missing required host")
	}
	p, err := ValidatePick("ssh_keys_on_host", map[string]any{})
	if err != nil || p["limit"] != DefaultLimit {
		t.Fatalf("%v %v", p, err)
	}
	if _, err := ValidatePick("listeners_on_port", map[string]any{}); err == nil {
		t.Fatal("ValidatePick accepted a missing required port")
	}
}

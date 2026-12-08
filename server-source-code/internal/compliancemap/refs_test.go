package compliancemap

import (
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

const (
	ruleMaxAge     = "xccdf_org.ssgproject.content_rule_accounts_maximum_age_login_defs"
	ruleEmptyPw    = "xccdf_org.ssgproject.content_rule_sshd_disable_empty_passwords"
	miniFixture    = "testdata/refs-mini-ds.xml"
	miniFixtureDst = "ssg-mini-ds.xml"
)

func parseFixture(t *testing.T) map[string]*RuleRefs {
	t.Helper()
	f, err := os.Open(miniFixture)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	rules := map[string]*RuleRefs{}
	if err := parseDatastream(f, rules); err != nil {
		t.Fatalf("parseDatastream: %v", err)
	}
	return rules
}

func TestParseDatastream(t *testing.T) {
	rules := parseFixture(t)
	if len(rules) != 2 {
		t.Fatalf("got %d rules, want 2: %v", len(rules), rules)
	}
	r := rules[ruleMaxAge]
	if r == nil {
		t.Fatal("max-age rule missing")
	}
	if r.Title != "Set Password Maximum Age" {
		t.Errorf("title = %q", r.Title)
	}
	want := map[Source][]string{
		SourceNIST800171:  {"3.5.6", "3.5.7"}, // 03.05.07 is translated to Rev 2
		SourceNIST80053:   {"CM-6", "IA-5", "IA-5(1)"},
		SourceCISControls: {"5"},
		SourcePCIDSS321:   {"Req-8.2.4"},
		SourcePCIDSS4:     {"8.3.9"},
	}
	if len(r.Controls) != len(want) {
		t.Errorf("sources = %v, want %v", r.Controls, want)
	}
	for src, ids := range want {
		if !slices.Equal(r.Controls[src], ids) {
			t.Errorf("%s = %v, want %v", src, r.Controls[src], ids)
		}
	}

	s := rules[ruleEmptyPw]
	if s == nil {
		t.Fatal("empty-password rule missing")
	}
	// AU-8(1) moved to SC-45(1); AC-2(10) was incorporated and is dropped;
	// "ac-17 (2)" is malformed and rejected.
	if got := s.Controls[SourceNIST80053]; !slices.Equal(got, []string{"AC-17", "CM-6", "CM-7", "SC-45(1)"}) {
		t.Errorf("800-53 = %v", got)
	}
	if got := s.Controls[SourceNIST800171]; !slices.Equal(got, []string{"3.1.12"}) {
		t.Errorf("800-171 = %v", got)
	}
}

func TestParseDatastreamRejectsDepthBomb(t *testing.T) {
	doc := `<?xml version="1.0"?>` + strings.Repeat("<a>", 10000) + strings.Repeat("</a>", 10000)
	if err := parseDatastream(strings.NewReader(doc), map[string]*RuleRefs{}); err == nil {
		t.Fatal("depth bomb parsed without error")
	}
	// Nesting hidden inside a reference must be bounded too.
	inner := `<x:Benchmark xmlns:x="http://checklists.nist.gov/xccdf/1.2"><x:Rule id="r"><x:reference href="800-53">` +
		strings.Repeat("<b>", 10000) + strings.Repeat("</b>", 10000) + `</x:reference></x:Rule></x:Benchmark>`
	if err := parseDatastream(strings.NewReader(inner), map[string]*RuleRefs{}); err == nil {
		t.Fatal("depth bomb inside a reference parsed without error")
	}
}

func TestParseDatastreamUnprefixedNamespace(t *testing.T) {
	// Result files and some datastreams declare XCCDF as the default namespace.
	doc := `<Benchmark xmlns="http://checklists.nist.gov/xccdf/1.2"><Rule id="r1"><title>T</title>` +
		`<reference href="http://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-53r4.pdf">AC-2(1), SI-2</reference></Rule></Benchmark>`
	rules := map[string]*RuleRefs{}
	if err := parseDatastream(strings.NewReader(doc), rules); err != nil {
		t.Fatal(err)
	}
	if r := rules["r1"]; r == nil || r.Title != "T" || !slices.Equal(r.Controls[SourceNIST80053], []string{"AC-2(1)", "SI-2"}) {
		t.Fatalf("r1 = %+v", r)
	}
}

func copyFixture(t *testing.T, dir, name string) {
	t.Helper()
	b, err := os.ReadFile(miniFixture)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, name), b, 0o644); err != nil {
		t.Fatal(err)
	}
}

func waitBuilt(t *testing.T, ix *Index) IndexSnapshot {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if s := ix.Snapshot(); s.Status != IndexBuilding {
			return s
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("index still building after 10s")
	return IndexSnapshot{}
}

func quietLog() *slog.Logger { return slog.New(slog.DiscardHandler) }

func TestIndexEmptyDirIsUnavailable(t *testing.T) {
	ix := NewIndex(t.TempDir())
	if s := ix.Snapshot(); s.Status != IndexBuilding {
		t.Fatalf("before Start: %s", s.Status)
	}
	ix.Start(quietLog())
	s := waitBuilt(t, ix)
	if s.Status != IndexUnavailable || s.RulesIndexed != 0 {
		t.Fatalf("snapshot = %+v", s)
	}
	if got := ix.RulesForControl(SourceNIST80053, "CM-6"); got != nil {
		t.Errorf("unavailable index returned %v", got)
	}
}

func TestIndexMissingDirIsUnavailable(t *testing.T) {
	ix := NewIndex("")
	ix.Start(quietLog())
	if s := waitBuilt(t, ix); s.Status != IndexUnavailable {
		t.Fatalf("status = %s", s.Status)
	}
}

func TestIndexSkipsCorruptFile(t *testing.T) {
	dir := t.TempDir()
	// Sorted first, so a failure that aborted the build would show.
	if err := os.WriteFile(filepath.Join(dir, "ssg-aaa-ds.xml"), []byte("<a><b"), 0o644); err != nil {
		t.Fatal(err)
	}
	copyFixture(t, dir, miniFixtureDst)
	ix := NewIndex(dir)
	ix.Start(quietLog())
	ix.Start(quietLog()) // a second Start is a no-op
	s := waitBuilt(t, ix)
	if s.Status != IndexReady || s.RulesIndexed != 2 || s.Files != 2 || s.BuiltAt == nil {
		t.Fatalf("snapshot = %+v", s)
	}
	if s.SSGVersion != "0.1.79" {
		t.Errorf("ssg version = %q", s.SSGVersion)
	}
	if got := ix.RulesForControl(SourceNIST80053, "CM-6"); !slices.Equal(got, []string{ruleMaxAge, ruleEmptyPw}) {
		t.Errorf("CM-6 rules = %v", got)
	}
	if got := ix.RulesForControl(SourceNIST800171, "3.5.6"); !slices.Equal(got, []string{ruleMaxAge}) {
		t.Errorf("3.5.6 rules = %v", got)
	}
	if r, ok := ix.Rule("accounts_maximum_age_login_defs"); !ok || r.Title != "Set Password Maximum Age" {
		t.Errorf("short rule lookup = %+v, %v", r, ok)
	}
	if _, ok := ix.Rule("xccdf_org.ssgproject.content_rule_nope"); ok {
		t.Error("unknown rule found")
	}
}

func TestIndexAllCorruptIsError(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "ssg-bad-ds.xml"), []byte("<a><b"), 0o644); err != nil {
		t.Fatal(err)
	}
	ix := NewIndex(dir)
	ix.Start(quietLog())
	if s := waitBuilt(t, ix); s.Status != IndexError || s.RulesIndexed != 0 {
		t.Fatalf("snapshot = %+v", s)
	}
}

func TestBuildFromFilesUnionsAcrossFiles(t *testing.T) {
	dir := t.TempDir()
	copyFixture(t, dir, "ssg-one-ds.xml")
	extra := `<Benchmark xmlns="http://checklists.nist.gov/xccdf/1.2"><Rule id="` + ruleMaxAge + `">` +
		`<reference href="http://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-53r4.pdf">SI-2</reference></Rule></Benchmark>`
	if err := os.WriteFile(filepath.Join(dir, "ssg-two-ds.xml"), []byte(extra), 0o644); err != nil {
		t.Fatal(err)
	}
	rules, err := buildFromFiles(dir, []string{"ssg-one-ds.xml", "ssg-two-ds.xml"}, quietLog())
	if err != nil {
		t.Fatal(err)
	}
	r := rules[ruleMaxAge]
	if !slices.Equal(r.Controls[SourceNIST80053], []string{"CM-6", "IA-5", "IA-5(1)", "SI-2"}) || r.Title != "Set Password Maximum Age" {
		t.Fatalf("merged = %+v", r)
	}
}

func TestParseFileWithoutRulesFails(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ssg-empty-ds.xml")
	if err := os.WriteFile(path, []byte(`<a><b></b></a>`), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := parseFile(path, map[string]*RuleRefs{}); err == nil {
		t.Fatal("a file with no rules parsed as a datastream")
	}
}

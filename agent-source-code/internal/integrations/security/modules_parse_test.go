package security

import (
	"reflect"
	"strings"
	"testing"
)

func TestParseProcModules(t *testing.T) {
	out := "nvidia 56823808 120 nvidia_modeset, Live 0xffffffffc1234000 (POE)\n" +
		"xt_conntrack 16384 1 - Live 0xffffffffc0aa0000\n" +
		"diamorphine 16384 0 - Live 0x0000000000000000 (OE)\n" +
		"overlay 151552 0 - Live 0xffffffffc0bb0000\n"
	got, truncated := parseProcModules(out)
	want := []Module{{Name: "diamorphine", Taint: "OE"}, {Name: "nvidia", Taint: "POE"}, {Name: "overlay"}, {Name: "xt_conntrack"}}
	if truncated || !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v, %v", got, truncated)
	}
	for _, m := range got {
		if strings.Contains(m.Name+m.Taint, "0x") {
			t.Fatalf("an address leaked: %+v", m)
		}
	}
}

func TestParseKldstat(t *testing.T) {
	out := "Id Refs Address                Size Name\n" +
		" 1   75 0xffffffff80200000  1f3e2d0 kernel\n" +
		" 2    1 0xffffffff82140000    3378 if_wg.ko\n" +
		" 3    1 0xffffffff82144000   5a0c8 zfs.ko\n"
	got, truncated := parseKldstat(out)
	want := []Module{{Name: "if_wg"}, {Name: "kernel"}, {Name: "zfs"}}
	if truncated || !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v, %v", got, truncated)
	}
	if got, _ := parseKldstat(""); got == nil || len(got) != 0 {
		t.Fatalf("empty output = %#v, want an empty list", got)
	}
}

func TestValidModuleNameRejects(t *testing.T) {
	for _, bad := range []string{"", strings.Repeat("a", 65), "a/b", "a b", "../x", "ünï", "a;b", "x\x00"} {
		if validModuleName(bad) {
			t.Errorf("validModuleName(%q) = true", bad)
		}
	}
	for _, ok := range []string{"nf_tables", "snd-hda", "zfs.ko", strings.Repeat("a", 64)} {
		if !validModuleName(ok) {
			t.Errorf("validModuleName(%q) = false", ok)
		}
	}
}

func TestParseProcModulesOddNamesAndTaints(t *testing.T) {
	got, truncated := parseProcModules("good 1 0 - Loading 0x0 (OE+)\nbad/name 1 0 - Live 0x0 (O)\n")
	want := []Module{{Name: "good", Taint: "OE"}, {Name: moduleName("bad/name"), Taint: "O"}}
	if truncated || !reflect.DeepEqual(got, want) || !strings.HasPrefix(want[1].Name, "invalid-") || !validModuleName(want[1].Name) {
		t.Fatalf("got %+v, %v (an odd name must be kept under a stand-in, a +/- dropped)", got, truncated)
	}
	got, truncated = parseProcModules("lower 1 0 - Live 0x0 (oE)\n")
	if !truncated || len(got) != 1 || got[0].Taint != "E" {
		t.Fatalf("got %+v, %v (an odd taint keeps its letters and marks the list incomplete)", got, truncated)
	}
	if got, _ := parseKldstat(" 2 1 0xffff 3378 evil;mod.ko\n"); len(got) != 1 || got[0].Name != moduleName("evil;mod") {
		t.Fatalf("kldstat odd name = %+v", got)
	}
}

package security

import (
	"os"
	"regexp"
	"strings"
	"testing"
	"time"
)

func tiers(items []PatchItem) map[string]PatchItem {
	out := map[string]PatchItem{}
	for _, it := range items {
		out[it.Package] = it
	}
	return out
}

func TestRankPatchesTiers(t *testing.T) {
	pkgs := []PendingPackage{
		{Name: "vim", Security: true},
		{Name: "postgresql", Security: true},
		{Name: "nginx", Security: true},
		{Name: "redis"},
		{Name: "curl"},
	}
	ls := []Listener{
		{Proto: "tcp", Addr: "0.0.0.0", Port: 443, Proc: "nginx", Pkg: "nginx"},
		{Proto: "tcp", Addr: "::", Port: 6379, Proc: "redis-server", Pkg: "redis"},
		{Proto: "tcp", Addr: "127.0.0.1", Port: 5432, Proc: "postgres", Pkg: "postgresql"},
	}
	items := RankPatches(pkgs, ls, true)
	want := []struct {
		pkg  string
		tier Exposure
	}{
		{"nginx", TierExposedSecurity}, {"redis", TierExposed}, {"postgresql", TierLocalOnly},
		{"vim", TierNoListenerLinked}, {"curl", TierNoListenerLinked},
	}
	for i, w := range want {
		if items[i].Package != w.pkg || items[i].Tier != w.tier || items[i].Rank != i+1 {
			t.Fatalf("item %d = %+v, want %s %s", i, items[i], w.pkg, w.tier)
		}
	}
	if got := items[0].Ports; len(got) != 1 || got[0] != "tcp network:443 (nginx)" {
		t.Fatalf("ports %v", got)
	}
	if got := items[2].Ports; len(got) != 1 || got[0] != "tcp loopback:5432 (postgres)" {
		t.Fatalf("loopback ports %v", got)
	}
}

func TestRankPatchesLoopbackOnly(t *testing.T) {
	items := tiers(RankPatches([]PendingPackage{{Name: "postgresql", Security: true}}, []Listener{
		{Proto: "tcp", Addr: "127.0.0.1", Port: 5432, Proc: "postgres", Pkg: "postgresql"},
		{Proto: "tcp", Addr: "::1", Port: 5432, Proc: "postgres", Pkg: "postgresql"},
	}, true))
	if items["postgresql"].Tier != TierLocalOnly {
		t.Fatalf("tier %s", items["postgresql"].Tier)
	}
	// One reachable socket is enough to make it exposed.
	items = tiers(RankPatches([]PendingPackage{{Name: "postgresql", Security: true}}, []Listener{
		{Proto: "tcp", Addr: "127.0.0.1", Port: 5432, Proc: "postgres", Pkg: "postgresql"},
		{Proto: "tcp", Addr: "10.0.0.5", Port: 5432, Proc: "postgres", Pkg: "postgresql"},
	}, true))
	if items["postgresql"].Tier != TierExposedSecurity {
		t.Fatalf("tier %s", items["postgresql"].Tier)
	}
}

func TestRankPatchesDockerProxyReachable(t *testing.T) {
	items := tiers(RankPatches([]PendingPackage{{Name: "docker.io"}}, []Listener{
		{Proto: "tcp", Addr: "0.0.0.0", Port: 8080, Proc: "docker-proxy", Pkg: "docker.io"},
	}, true))
	if it := items["docker.io"]; it.Tier != TierExposed || it.Ports[0] != "tcp network:8080 (docker-proxy)" {
		t.Fatalf("%+v", it)
	}
}

func TestRankPatchesUnknownExposure(t *testing.T) {
	items := tiers(RankPatches([]PendingPackage{{Name: "nginx", Security: true}, {Name: "vim"}}, []Listener{
		{Proto: "tcp", Addr: "0.0.0.0", Port: 443, Proc: "nginx", Pkg: "nginx"},
	}, false))
	for _, n := range []string{"nginx", "vim"} {
		if items[n].Tier != TierUnknown || len(items[n].Ports) != 0 {
			t.Fatalf("%s %+v", n, items[n])
		}
	}
	// An address that did not parse is ranked exposed but labelled unknown-scope.
	items = tiers(RankPatches([]PendingPackage{{Name: "app"}}, []Listener{
		{Proto: "tcp", Addr: "", Port: 9000, Proc: "app", Pkg: "app"},
	}, true))
	if it := items["app"]; it.Tier != TierExposed || it.Ports[0] != "tcp unknown-scope:9000 (app)" {
		t.Fatalf("%+v", it)
	}
}

func TestRankPatchesTieBreak(t *testing.T) {
	old := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	newer := old.Add(48 * time.Hour)
	items := RankPatches([]PendingPackage{
		{Name: "b", PendingSince: &newer},
		{Name: "c"},
		{Name: "a", PendingSince: &newer},
		{Name: "d", PendingSince: &old},
		{Name: "z", Security: true},
	}, nil, true)
	got := []string{}
	for _, it := range items {
		got = append(got, it.Package)
	}
	if strings.Join(got, ",") != "z,d,a,b,c" {
		t.Fatalf("order %v", got)
	}
}

func TestRankPatchesLibraryInheritsTier(t *testing.T) {
	items := tiers(RankPatches([]PendingPackage{{Name: "openssl", Security: true}}, []Listener{
		{Proto: "tcp", Addr: "0.0.0.0", Port: 443, Proc: "nginx", Pkg: "nginx", LibPkgs: []string{"libpcre2-8-0", "openssl"}},
	}, true))
	if it := items["openssl"]; it.Tier != TierExposedSecurity || it.Via != "library" || it.Ports[0] != "tcp network:443 (nginx)" {
		t.Fatalf("%+v", it)
	}
}

func TestRankPatchesKernelTier(t *testing.T) {
	for _, known := range []bool{true, false} {
		items := tiers(RankPatches([]PendingPackage{
			{Name: "linux-image-6.8.0-50-generic", Security: true},
			{Name: "libssl3", Security: true},
			{Name: "linux-image-6.8.0-51-generic"}, // not a security update
		}, nil, known))
		if it := items["linux-image-6.8.0-50-generic"]; it.Tier != TierKernelOrLibrary || it.Via != "kernel" {
			t.Fatalf("known=%v kernel %+v", known, it)
		}
		if it := items["libssl3"]; it.Tier != TierKernelOrLibrary || it.Via != "" {
			t.Fatalf("known=%v lib %+v", known, it)
		}
		if it := items["linux-image-6.8.0-51-generic"]; it.Tier == TierKernelOrLibrary {
			t.Fatalf("known=%v non-security kernel %+v", known, it)
		}
	}
}

func TestRankPatchesSnapPkgExact(t *testing.T) {
	items := tiers(RankPatches([]PendingPackage{{Name: "snap:foo"}, {Name: "foo"}}, []Listener{
		{Proto: "tcp", Addr: "0.0.0.0", Port: 7000, Proc: "foo", Pkg: "snap:foo"},
	}, true))
	if items["snap:foo"].Tier != TierExposed || items["foo"].Tier != TierNoListenerLinked {
		t.Fatalf("%+v", items)
	}
}

func TestListenerReachable(t *testing.T) {
	for addr, want := range map[string]bool{
		"":          false,
		"127.0.0.1": false,
		"::1":       false,
		"0.0.0.0":   true,
		"::":        true,
		"10.1.2.3":  true,
		"fe80::1":   true,
		"bad text":  false,
	} {
		if got := ListenerReachable(addr); got != want {
			t.Errorf("ListenerReachable(%q) = %v, want %v", addr, got, want)
		}
	}
}

func TestLoopbackSharedWithScore(t *testing.T) {
	// BaselineKey keys ephemeral TCP by program only when Loopback says the
	// address is local; patch priority uses the same Loopback.
	for _, addr := range []string{"127.0.0.1", "::1", "0.0.0.0", "10.0.0.1", ""} {
		l := Listener{Proto: "tcp", Port: EphemeralPortMin + 5, Proc: "app", Addr: addr}
		byProgram := l.BaselineKey() == EphemeralKey("tcp", "app")
		if byProgram != Loopback(addr) {
			t.Errorf("%q: BaselineKey by program %v, Loopback %v", addr, byProgram, Loopback(addr))
		}
		if Loopback(addr) && ListenerReachable(addr) {
			t.Errorf("%q: loopback but reachable", addr)
		}
	}
}

// likeMatch evaluates a SQL LIKE pattern that uses only a trailing %.
func likeMatch(name, pattern string) bool {
	if p, ok := strings.CutSuffix(pattern, "%"); ok {
		return strings.HasPrefix(name, p)
	}
	return name == pattern
}

// sqlNamePredicate parses the LIKE and IN terms between two markers of
// ListFleetKernelPending and returns a Go matcher for them.
func sqlNamePredicate(t *testing.T, sql, block string) func(string) bool {
	t.Helper()
	m := regexp.MustCompile(`(?s)-- ` + block + `:begin(.*?)-- ` + block + `:end`).FindStringSubmatch(sql)
	if m == nil {
		t.Fatalf("block %s not found", block)
	}
	var likes, ins []string
	for _, l := range regexp.MustCompile(`LIKE '([^']+)'`).FindAllStringSubmatch(m[1], -1) {
		likes = append(likes, l[1])
	}
	for _, in := range regexp.MustCompile(`IN \(([^)]*)\)`).FindAllStringSubmatch(m[1], -1) {
		for _, v := range regexp.MustCompile(`'([^']+)'`).FindAllStringSubmatch(in[1], -1) {
			ins = append(ins, v[1])
		}
	}
	if len(likes) == 0 || len(ins) == 0 {
		t.Fatalf("block %s parsed empty: %v %v", block, likes, ins)
	}
	return func(name string) bool {
		for _, p := range likes {
			if likeMatch(name, p) {
				return true
			}
		}
		for _, v := range ins {
			if v == name {
				return true
			}
		}
		return false
	}
}

func TestIsKernelPackageSQLMatches(t *testing.T) {
	b, err := os.ReadFile("../sqlc/queries/host_security.sql")
	if err != nil {
		t.Fatal(err)
	}
	sql := string(b)
	kernel := sqlNamePredicate(t, sql, "kernel-names")
	core := sqlNamePredicate(t, sql, "core-library-names")
	for _, name := range []string{
		"linux-image-6.8.0-50-generic", "linux-image-generic", "linux-modules-6.8.0-50-generic",
		"linux-modules-extra-6.8.0-50-generic", "kernel", "kernel-core", "kernel-modules",
		"kernel-modules-extra", "linux", "linux-firmware", "linux-headers-6.8.0", "linux-libc-dev",
		"kernelshark", "openssl", "libssl3", "libssl1.1", "glibc", "libc6", "libc6-dev", "zlib",
		"zlib1g", "libcurl4", "libcurl3-gnutls", "libgnutls30", "libnss3", "systemd-libs", "systemd",
		"nginx", "openssh-server", "libc-bin",
	} {
		if got, want := kernel(name), IsKernelPackage(name); got != want {
			t.Errorf("kernel %q: SQL %v, Go %v", name, got, want)
		}
		if got, want := core(name), IsCoreLibrary(name); got != want {
			t.Errorf("core library %q: SQL %v, Go %v", name, got, want)
		}
	}
}

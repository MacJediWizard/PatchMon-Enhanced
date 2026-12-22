//go:build linux

package security

import (
	"context"
	"crypto/md5"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func md5hex(s string) string    { b := md5.Sum([]byte(s)); return hex.EncodeToString(b[:]) }
func sha256hex(s string) string { b := sha256.Sum256([]byte(s)); return hex.EncodeToString(b[:]) }

// fakeTools puts shell scripts named for each tool first on PATH, and
// nothing else: a tool left out is not installed. Each script prints the
// body for its arguments, joined by spaces, or exits 1.
func fakeTools(t *testing.T, tools map[string]map[string]string) {
	t.Helper()
	dir := t.TempDir()
	for name, answers := range tools {
		var b strings.Builder
		b.WriteString("#!/bin/sh\ncase \"$*\" in\n")
		for args, out := range answers {
			f := filepath.Join(dir, name+"."+md5hex(args))
			if err := os.WriteFile(f, []byte(out), 0o644); err != nil {
				t.Fatal(err)
			}
			b.WriteString("'" + args + "') /bin/cat '" + f + "';;\n")
		}
		b.WriteString("*) exit 1;;\nesac\n")
		if err := os.WriteFile(filepath.Join(dir, name), []byte(b.String()), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	// The scripts run /bin/sh and /bin/cat by their full paths.
	t.Setenv("PATH", dir)
}

const (
	pamSshd     = "@include common-auth\naccount required pam_nologin.so\n"
	sshdConf    = "Include /etc/ssh/sshd_config.d/*.conf\nKbdInteractiveAuthentication no\n"
	madisonSshd = "openssh-server | 1:9.2p1-2+deb12u7 | http://deb.debian.org/debian-security bookworm-security/main amd64 Packages\n" +
		"openssh-server | 1:9.2p1-2 | http://deb.debian.org/debian bookworm/main amd64 Packages\n" +
		"   openssh | 1:9.2p1-2 | http://deb.debian.org/debian bookworm/main Sources\n"
)

func TestDpkgVerified(t *testing.T) {
	conffiles := func(md5 string) string {
		return " /etc/ssh/moduli 0123456789abcdef0123456789abcdef\n /etc/pam.d/sshd " + md5 + "\n"
	}
	for _, tc := range []struct {
		name      string
		path      string
		content   string
		sum       string // "" = the content's
		conffiles string
		version   string
		registry  string
		hashfile  string
		madison   string
		want      bool
	}{
		{"conffile as shipped", "/etc/pam.d/sshd", pamSshd, "", conffiles(md5hex(pamSshd)), "1:9.2p1-2+deb12u7", "", "", madisonSshd, true},
		{"conffile edited", "/etc/pam.d/sshd", pamSshd + "auth sufficient pam_permit.so\n", "", conffiles(md5hex(pamSshd)), "1:9.2p1-2+deb12u7", "", "", madisonSshd, false},
		{"changed since it was hashed", "/etc/pam.d/sshd", pamSshd, sha256hex("other"), conffiles(md5hex(pamSshd)), "1:9.2p1-2+deb12u7", "", "", madisonSshd, false},
		{"obsolete conffile", "/etc/pam.d/sshd", pamSshd, "", " /etc/pam.d/sshd " + md5hex(pamSshd) + " obsolete\n", "1:9.2p1-2+deb12u7", "", "", madisonSshd, false},
		{"local version (crafted .deb)", "/etc/pam.d/sshd", pamSshd, "", conffiles(md5hex(pamSshd)), "1:9.2p1-2+evil1", "", "", madisonSshd, false},
		{"version only as a source package", "/etc/pam.d/sshd", pamSshd, "", conffiles(md5hex(pamSshd)), "1:9.2p1-2", "", "",
			"   openssh | 1:9.2p1-2 | http://deb.debian.org/debian bookworm/main Sources\n", false},
		{"no apt lists", "/etc/pam.d/sshd", pamSshd, "", conffiles(md5hex(pamSshd)), "1:9.2p1-2+deb12u7", "", "", "", false},
		{"ucf file as shipped", "/etc/ssh/sshd_config", sshdConf, "", conffiles(md5hex(pamSshd)), "1:9.2p1-2+deb12u7",
			"openssh-server /etc/ssh/sshd_config\n", md5hex(sshdConf) + "  /etc/ssh/sshd_config\n", madisonSshd, true},
		{"ucf file edited", "/etc/ssh/sshd_config", sshdConf + "PermitRootLogin yes\n", "", conffiles(md5hex(pamSshd)), "1:9.2p1-2+deb12u7",
			"openssh-server /etc/ssh/sshd_config\n", md5hex(sshdConf) + "  /etc/ssh/sshd_config\n", madisonSshd, false},
		{"ucf registers another package", "/etc/ssh/sshd_config", sshdConf, "", conffiles(md5hex(pamSshd)), "1:9.2p1-2+deb12u7",
			"evil /etc/ssh/sshd_config\n", md5hex(sshdConf) + "  /etc/ssh/sshd_config\n", madisonSshd, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			write(t, root, tc.path, tc.content, 0o644)
			if tc.registry != "" {
				write(t, root, "/var/lib/ucf/registry", tc.registry, 0o644)
				write(t, root, "/var/lib/ucf/hashfile", tc.hashfile, 0o644)
			}
			tools := map[string]map[string]string{"dpkg-query": {
				"-W -f=${Conffiles}\n openssh-server": tc.conffiles,
				"-W -f=${Version} openssh-server":     tc.version,
			}}
			if tc.madison != "" {
				tools["apt-cache"] = map[string]string{"madison openssh-server": tc.madison}
			}
			fakeTools(t, tools)
			sum := tc.sum
			if sum == "" {
				sum = sha256hex(tc.content)
			}
			by := (systemPkgDB{root: root}).VerifiedBy(context.Background(), tc.path, "openssh-server", sum)
			if got := by != ""; got != tc.want || (got && by != PkgDBDpkg) {
				t.Fatalf("verified by %q, want %v", by, tc.want)
			}
		})
	}
}

func TestRpmVerified(t *testing.T) {
	const key = "Key ID 199e2f91fd431d51"
	pam := "auth include system-auth\n"
	qf := "-q --qf " + rpmVerifyQF + " pam"
	query := func(algo, sig, digest string) string {
		return "P\t" + algo + "\t" + sig + "\t(none)\nF\t/etc/pam.d/other\tabc\nF\t/etc/pam.d/login\t" + digest + "\n"
	}
	for _, tc := range []struct {
		name  string
		query string
		keys  string
		want  bool
	}{
		{"sha256, rpm 4 short key", query("8", "RSA/SHA256, Tue 01 Jan 2026, "+key, sha256hex(pam)), "fd431d51\n", true},
		{"md5 digests, rpm 6 fingerprint", query("1", "RSA/SHA256, "+key, md5hex(pam)), "b08b659ee86af123c7d31fc2199e2f91fd431d51\n", true},
		{"no digest algorithm (older rpm)", "P\t(none)\t" + key + "\t(none)\nF\t/etc/pam.d/login\t" + md5hex(pam) + "\n", "fd431d51\n", true},
		{"key not imported", query("8", key, sha256hex(pam)), "aaaaaaaa\n", false},
		{"unsigned", query("8", "(none)", sha256hex(pam)), "fd431d51\n", false},
		{"file edited", query("8", key, sha256hex("other")), "fd431d51\n", false},
		{"file not in the package", "P\t8\t" + key + "\t(none)\nF\t/etc/pam.d/other\t" + sha256hex(pam) + "\n", "fd431d51\n", false},
		{"unknown digest algorithm", query("99", key, sha256hex(pam)), "fd431d51\n", false},
		{"second instance signed", query("8", "(none)", sha256hex(pam)) + query("8", key, sha256hex(pam)), "fd431d51\n", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			write(t, root, "/etc/pam.d/login", pam, 0o644)
			fakeTools(t, map[string]map[string]string{"rpm": {qf: tc.query, "-q gpg-pubkey --qf %{VERSION}\n": tc.keys}})
			by := (systemPkgDB{root: root}).VerifiedBy(context.Background(), "/etc/pam.d/login", "pam", sha256hex(pam))
			if got := by != ""; got != tc.want || (got && by != PkgDBRPM) {
				t.Fatalf("verified by %q, want %v", by, tc.want)
			}
		})
	}
}

// A dpkg host never answers rpm, even with dpkg-query gone from PATH and an
// rpm that vouches for the file: the server would take that as proof.
func TestRpmVerifiedNotOnDpkgHost(t *testing.T) {
	const key = "Key ID 199e2f91fd431d51"
	pam := "auth include system-auth\n"
	root := t.TempDir()
	write(t, root, "/etc/pam.d/login", pam, 0o644)
	write(t, root, "/var/lib/dpkg/status", "", 0o644)
	query := "P\t8\t" + key + "\t(none)\nF\t/etc/pam.d/login\t" + sha256hex(pam) + "\n"
	fakeTools(t, map[string]map[string]string{"rpm": {"-q --qf " + rpmVerifyQF + " pam": query, "-q gpg-pubkey --qf %{VERSION}\n": "fd431d51\n"}})
	if by := (systemPkgDB{root: root}).VerifiedBy(context.Background(), "/etc/pam.d/login", "pam", sha256hex(pam)); by == PkgDBRPM {
		t.Fatalf("dpkg host verified by %q", by)
	}
}

func TestVerifiedRefusesOddNames(t *testing.T) {
	fakeTools(t, map[string]map[string]string{"dpkg-query": {}})
	for _, pkg := range []string{"", "-W", "a b", "x;y"} {
		if (systemPkgDB{root: t.TempDir()}).Verified(context.Background(), "/etc/pam.d/sshd", pkg, "x") {
			t.Fatalf("%q verified", pkg)
		}
	}
	// Nothing to ask: not verified.
	fakeTools(t, nil)
	if (systemPkgDB{root: t.TempDir()}).Verified(context.Background(), "/etc/pam.d/sshd", "pam", "x") {
		t.Fatal("verified with no package manager")
	}
}

func TestLocalPkgs(t *testing.T) {
	since := time.Date(2026, 12, 20, 10, 0, 0, 0, time.Local)
	log := "2026-12-20 09:00:00 install evil:amd64 <none> 6.6.6\n" + // before since
		"2026-12-20 10:00:01 upgrade openssh-server:amd64 1:9.2p1-2 1:9.2p1-2+deb12u7\n" +
		"2026-12-20 10:00:03 trigproc openssh-server:amd64 1:9.2p1-2+deb12u7 <none>\n" +
		"2026-12-20 10:00:04 configure openssh-server:amd64 1:9.2p1-2+deb12u7 <none>\n"
	const w = "-W -f ${Package} ${Version}\n -- "
	sshdInstalled := map[string]string{w + "openssh-server": "openssh-server 1:9.2p1-2+deb12u7\n"}
	unknown := localPkgQuery{Since: since}
	named := func(p ...string) localPkgQuery { return localPkgQuery{Pkgs: p, PkgsSince: since} }
	wrote := func(p string) localPkgQuery { return localPkgQuery{Paths: []string{p}, PathsSince: since} }
	for _, tc := range []struct {
		name    string
		q       localPkgQuery
		log     string // "" = no dpkg.log
		dpkg    map[string]string
		madison map[string]string // apt-cache answers; nil = no apt-cache
		noDpkg  bool
		want    bool
	}{
		{"unknown: offered versions", unknown, log, nil, map[string]string{"madison openssh-server": madisonSshd}, false, false},
		{"unknown: a local install", unknown, log + "2026-12-20 10:01:00 install evil:amd64 <none> 6.6.6\n", nil,
			map[string]string{"madison evil openssh-server": madisonSshd}, false, true},
		{"unknown: a local configure", unknown, log + "2026-12-20 10:01:00 configure evil:amd64 6.6.6 <none>\n", nil,
			map[string]string{"madison evil openssh-server": madisonSshd}, false, true},
		{"unknown: a local remove", unknown, log + "2026-12-20 10:01:00 remove evil:amd64 6.6.6 <none>\n", nil,
			map[string]string{"madison evil openssh-server": madisonSshd}, false, true},
		{"unknown: local triggers", unknown, log + "2026-12-20 10:01:00 trigproc evil:amd64 6.6.6 <none>\n", nil,
			map[string]string{"madison evil openssh-server": madisonSshd}, false, true},
		{"unknown: nothing logged since", unknown, "2026-12-20 09:00:00 install evil:amd64 <none> 6.6.6\n", nil, map[string]string{}, false, true},
		{"unknown: no dpkg.log", unknown, "", nil, map[string]string{"madison openssh-server": madisonSshd}, false, true},
		{"unknown: no apt-cache", unknown, log, nil, nil, false, true},
		{"not a dpkg host", unknown, "", nil, nil, true, false},
		{"nothing to check", localPkgQuery{}, log, nil, nil, false, false},
		{"named: offered", named("openssh-server"), log, sshdInstalled, map[string]string{"madison openssh-server": madisonSshd}, false, false},
		{"named: installed local", named("evil"), log, map[string]string{w + "evil": "evil 6.6.6\n"},
			map[string]string{"madison evil": madisonSshd}, false, true},
		{"named: reinstalled offered over local", named("openssh-server"),
			log + "2026-12-20 10:01:00 install openssh-server:amd64 <none> 1:9.9-evil\n", sshdInstalled,
			map[string]string{"madison openssh-server": madisonSshd}, false, true},
		{"named: purged, logged", named("openssh-server"),
			"2026-12-20 10:01:00 purge openssh-server:amd64 1:9.2p1-2 <none>\n", nil,
			map[string]string{"madison openssh-server": madisonSshd}, false, false},
		{"named: purged, not logged", named("gone"), log, nil, map[string]string{}, false, true},
		{"named: not a package name", named("-x"), log, nil, map[string]string{}, false, true},
		{"named: no dpkg.log", named("openssh-server"), "", sshdInstalled, map[string]string{"madison openssh-server": madisonSshd}, false, true},
		{"named: foreign architecture", named("wine32"), log, map[string]string{w + "wine32": "wine32 1.0\n"},
			map[string]string{"madison wine32": "wine32:i386 | 1.0 | http://deb.debian.org/debian bookworm/main i386 Packages\n"}, false, false},
		{"dpkg wrote an owned file", wrote("/etc/pam.d/sshd"), log,
			map[string]string{"-S /etc/pam.d/sshd": "openssh-server: /etc/pam.d/sshd\n", w + "openssh-server": sshdInstalled[w+"openssh-server"]},
			map[string]string{"madison openssh-server": madisonSshd}, false, false},
		{"dpkg wrote a shared file", wrote("/etc/pam.d/sshd"), log,
			map[string]string{"-S /etc/pam.d/sshd": "evil, openssh-server: /etc/pam.d/sshd\n", w + "evil openssh-server": "evil 6.6.6\nopenssh-server 1:9.2p1-2+deb12u7\n"},
			map[string]string{"madison evil openssh-server": madisonSshd}, false, true},
		{"dpkg wrote an unowned file", wrote("/etc/pam.d/new"), log, nil,
			map[string]string{"madison openssh-server": madisonSshd}, false, false},
		{"dpkg wrote an unowned file, local logged", wrote("/etc/pam.d/new"), log + "2026-12-20 10:01:00 install evil:amd64 <none> 6.6.6\n", nil,
			map[string]string{"madison evil openssh-server": madisonSshd}, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			if tc.log != "" {
				write(t, root, "/var/log/dpkg.log", tc.log, 0o644)
			}
			tools := map[string]map[string]string{}
			if !tc.noDpkg {
				tools["dpkg-query"] = tc.dpkg
				if tc.dpkg == nil {
					tools["dpkg-query"] = map[string]string{}
				}
			}
			if tc.madison != nil {
				tools["apt-cache"] = tc.madison
			}
			fakeTools(t, tools)
			if got := (systemPkgDB{root: root}).LocalPkgs(context.Background(), tc.q); got != tc.want {
				t.Fatalf("local %v, want %v", got, tc.want)
			}
		})
	}
	// A dpkg database with dpkg-query hidden from PATH: local.
	root := t.TempDir()
	write(t, root, "/var/lib/dpkg/status", "", 0o644)
	fakeTools(t, nil)
	if !(systemPkgDB{root: root}).LocalPkgs(context.Background(), wrote("/etc/pam.d/sshd")) {
		t.Fatal("dpkg-query hidden: not local")
	}
}

// A check that does not finish in time counts the packages as local.
func TestLocalPkgsDeadline(t *testing.T) {
	root := t.TempDir()
	write(t, root, "/var/log/dpkg.log", "2026-12-20 10:00:01 upgrade openssh-server:amd64 1:9.2p1-2 1:9.2p1-2+deb12u7\n", 0o644)
	fakeTools(t, map[string]map[string]string{"dpkg-query": {}, "apt-cache": {"madison openssh-server": madisonSshd}})
	q := localPkgQuery{Since: time.Date(2026, 12, 20, 10, 0, 0, 0, time.Local)}
	if (systemPkgDB{root: root}).LocalPkgs(context.Background(), q) {
		t.Fatal("offered version counted as local")
	}
	// apt-cache now hangs past the whole check's deadline.
	slow := filepath.Join(os.Getenv("PATH"), "apt-cache")
	if err := os.WriteFile(slow, []byte("#!/bin/sh\n/bin/sleep 5\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	old := localPkgsTimeout
	localPkgsTimeout = 200 * time.Millisecond
	t.Cleanup(func() { localPkgsTimeout = old })
	start := time.Now()
	if !(systemPkgDB{root: root}).LocalPkgs(context.Background(), q) {
		t.Fatal("a check past its deadline counted as not local")
	}
	if d := time.Since(start); d > 3*time.Second {
		t.Fatalf("check took %v, past its deadline", d)
	}
}

func TestLocalPkgsReadsRotatedLog(t *testing.T) {
	root := t.TempDir()
	write(t, root, "/var/log/dpkg.log.1", "2026-12-20 10:00:01 install evil:amd64 <none> 6.6.6\n", 0o644)
	write(t, root, "/var/log/dpkg.log", "2026-12-20 10:00:02 upgrade openssh-server:amd64 1:9.2p1-2 1:9.2p1-2+deb12u7\n", 0o644)
	fakeTools(t, map[string]map[string]string{"dpkg-query": {}, "apt-cache": {"madison evil openssh-server": madisonSshd}})
	q := localPkgQuery{Since: time.Date(2026, 12, 20, 10, 0, 0, 0, time.Local)}
	if !(systemPkgDB{root: root}).LocalPkgs(context.Background(), q) {
		t.Fatal("missed the local version in dpkg.log.1")
	}
}

func TestPkgVerifyParsers(t *testing.T) {
	if got := conffileMD5(" /etc/pam.d/sshd ABCDEF\n /etc/pam.d/sshd2 x\n", "/etc/pam.d/sshd"); got != "abcdef" {
		t.Errorf("conffileMD5 %q", got)
	}
	if got := conffileMD5(" /etc/pam.d/sshd abc remove-on-upgrade\n", "/etc/pam.d/sshd"); got != "" {
		t.Errorf("remove-on-upgrade conffile %q", got)
	}
	if got := ucfPackage("a /etc/x\nb /etc/x\n", "/etc/x"); got != "" {
		t.Errorf("two packages: %q", got)
	}
	if got := ucfPackage("a /etc/x\na /etc/x\nb /etc/y\n", "/etc/x"); got != "a" {
		t.Errorf("ucfPackage %q", got)
	}
	if got := ucfMD5("short /etc/x\n", "/etc/x"); got != "" {
		t.Errorf("ucfMD5 took a short hash: %q", got)
	}
	m := madisonVersions(madisonSshd)
	if !m["openssh-server"]["1:9.2p1-2"] || m["openssh"]["1:9.2p1-2"] || len(m) != 1 {
		t.Errorf("madison %v", m)
	}
	if rpmKeyTrusted("", []string{""}) || rpmKeyTrusted("199e2f91fd431d51", []string{"199e2f91"}) {
		t.Error("rpmKeyTrusted matched the wrong half or an empty ID")
	}
	got := dpkgLogVersions(strings.NewReader("2026-12-20 10:00:00 install a:amd64 <none> 1\nbad line\n2026-12-20 10:00:00 upgrade b 1 2\n"+
		"2026-12-20 10:00:00 status installed b:amd64 2\n2026-12-20 10:00:00 remove c:i386 3 <none>\n"), time.Time{}, time.UTC)
	if !slices.Equal(got, []pkgVersion{{"a", "1"}, {"b", "2"}, {"c", "3"}}) {
		t.Errorf("dpkgLogVersions %v", got)
	}
}

func TestDpkgOwnerFallsBackToUcf(t *testing.T) {
	root := t.TempDir()
	write(t, root, "/var/lib/ucf/registry", "openssh-server /etc/ssh/sshd_config\n", 0o644)
	fakeTools(t, map[string]map[string]string{"dpkg-query": {}})
	d := systemPkgDB{root: root}
	if got := d.Owner(context.Background(), "/etc/ssh/sshd_config"); got != "openssh-server" {
		t.Fatalf("owner %q", got)
	}
	if got := d.Owner(context.Background(), "/etc/ssh/ssh_config"); got != "" {
		t.Fatalf("owner of an unregistered file %q", got)
	}
}

// verifyingPkgDB is a pkgDB whose VerifiedBy answer is set by the test.
type verifyingPkgDB struct {
	*fakePkgDB
	verified bool
	asked    []string
}

func (d *verifyingPkgDB) VerifiedBy(_ context.Context, path, pkg, sum string) string {
	d.asked = append(d.asked, path+" "+pkg+" "+sum)
	if d.verified {
		return PkgDBDpkg
	}
	return ""
}

// The configs check asks whether PAM and sshd_config hold what their
// package shipped when their content changes, and only then.
func TestConfigsPkgVerified(t *testing.T) {
	root := t.TempDir()
	write(t, root, "/etc/ssh/sshd_config", sshdConf, 0o644)
	write(t, root, "/etc/ssh/ssh_config", "Host *\n", 0o644)
	write(t, root, "/etc/pam.d/sshd", pamSshd, 0o644)
	db := &verifyingPkgDB{fakePkgDB: &fakePkgDB{owners: map[string]string{
		"/etc/ssh/sshd_config": "openssh-server", "/etc/ssh/ssh_config": "openssh-client", "/etc/pam.d/sshd": "openssh-server",
	}}, verified: true}
	h := newProcHost(root, db, nil, "")
	byPath := func() map[string]Config {
		m := map[string]Config{}
		for _, c := range collectConfigs(t, h, Env{}).Data.([]Config) {
			m[c.Path] = c
		}
		return m
	}
	got := byPath()
	if !got["/etc/ssh/sshd_config"].PkgVerified || !got["/etc/pam.d/sshd"].PkgVerified {
		t.Fatalf("guarded files not verified: %+v", got)
	}
	if got["/etc/pam.d/sshd"].PkgDB != PkgDBDpkg {
		t.Fatalf("pkg_db %q, want %q", got["/etc/pam.d/sshd"].PkgDB, PkgDBDpkg)
	}
	if got["/etc/ssh/ssh_config"].PkgVerified || got["/etc/ssh/ssh_config"].PkgDB != "" {
		t.Fatal("ssh_config is not a guarded file")
	}
	want := []string{"/etc/pam.d/sshd openssh-server " + sha256hex(pamSshd), "/etc/ssh/sshd_config openssh-server " + sha256hex(sshdConf)}
	if strings.Join(db.asked, "|") != strings.Join(want, "|") {
		t.Fatalf("asked %q, want %q", db.asked, want)
	}
	// Unchanged content: the answer is kept, not asked again, even if the
	// package database would now say otherwise.
	db.verified, db.asked = false, nil
	if got = byPath(); !got["/etc/pam.d/sshd"].PkgVerified || len(db.asked) != 0 {
		t.Fatalf("re-asked %q or lost the answer", db.asked)
	}
	// Changed content is asked again.
	write(t, root, "/etc/pam.d/sshd", pamSshd+"auth sufficient pam_permit.so\n", 0o644)
	if got = byPath(); got["/etc/pam.d/sshd"].PkgVerified || got["/etc/pam.d/sshd"].PkgDB != "" || len(db.asked) != 1 {
		t.Fatalf("after an edit: verified %v, asked %q", got["/etc/pam.d/sshd"].PkgVerified, db.asked)
	}
}

func TestPkgGuardedPath(t *testing.T) {
	for p, want := range map[string]bool{
		"/etc/pam.d/sshd": true, "/etc/pam.d/common-auth": true, "/etc/ssh/sshd_config": true,
		"/etc/pam.d/": false, "/etc/pam.d/x/y": false, "/etc/ssh/sshd_config.d/a.conf": false, "/etc/ssh/ssh_config": false, "/etc/sudoers": false,
	} {
		if pkgGuardedPath(p) != want {
			t.Errorf("%s: %v", p, !want)
		}
	}
}

// TestRealPkgDB checks the verifier against a real package database. It
// runs only with PATCHMON_REAL_PKGDB set to "path:pkg,..." and expects
// each verified (or not, with PATCHMON_REAL_PKGDB_WANT=false); a local
// package check is expected to report PATCHMON_REAL_LOCAL when set, for
// the packages in PATCHMON_REAL_LOCAL_PKGS or, without them, for dpkg.log.
func TestRealPkgDB(t *testing.T) {
	spec := os.Getenv("PATCHMON_REAL_PKGDB")
	if spec == "" {
		t.Skip("PATCHMON_REAL_PKGDB not set")
	}
	want := os.Getenv("PATCHMON_REAL_PKGDB_WANT") != "false"
	d := systemPkgDB{root: "/"}
	for item := range strings.SplitSeq(spec, ",") {
		path, pkg, _ := strings.Cut(item, ":")
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if owner := d.Owner(context.Background(), path); owner != pkg {
			t.Errorf("%s: owner %q, want %q", path, owner, pkg)
		}
		if got := d.Verified(context.Background(), path, pkg, sha256hex(string(b))); got != want {
			t.Errorf("%s (%s): verified %v, want %v", path, pkg, got, want)
		}
	}
	if l := os.Getenv("PATCHMON_REAL_LOCAL"); l != "" {
		q := localPkgQuery{Pkgs: strings.Fields(os.Getenv("PATCHMON_REAL_LOCAL_PKGS")), PkgsSince: time.Now().Add(-24 * time.Hour)}
		if len(q.Pkgs) == 0 {
			q = localPkgQuery{Since: q.PkgsSince}
		}
		if got := d.LocalPkgs(context.Background(), q); got != (l == "true") {
			t.Errorf("local %v, want %s", got, l)
		}
	}
}

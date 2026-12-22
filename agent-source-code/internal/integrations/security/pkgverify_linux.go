//go:build linux

package security

import (
	"bufio"
	"context"
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"errors"
	"hash"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"
)

// Package checks for PAM and sshd_config (pkgVerifier) and for the dpkg
// writes the audit check reports (localPkgs).
//
// A file is verified when it holds what its package shipped and the package
// came from a trusted source:
//
//   - Debian, a conffile (pam.d/sshd, pam.d/login): its md5 is the one
//     dpkg recorded for the installed package, and an apt source offers
//     the installed version.
//   - Debian, a ucf file (sshd_config): its md5 is the one ucf recorded
//     for the maintainer's version, the same apt source check for the
//     package ucf names in its registry.
//   - RPM: its digest is the one in the installed package's header, and
//     that header is signed by a key the host imported.
//
// Root can still get past these: rewriting dpkg's or ucf's records, a
// package rebuilt with the version an
// apt source offers, an apt source marked [trusted=yes] or a local folder
// added as one, an imported key of its own, or an rpm installed with
// --nosignature that carries a signature copied from another package (the
// agent reads which key signed the header, it does not check the
// signature). Files that only a script writes (pam.d/common-*, made by
// pam-auth-update) and other package managers are never verified.

// pkgNameRe is a package name the checks pass to dpkg-query, apt-cache or
// rpm. Anything else (a leading "-" would be an option) is not looked up.
var pkgNameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9+._~-]*$`)

// maxVerifyLen caps the file read to verify; configs are smaller.
const maxVerifyLen = maxConfigLen

// localPkgChecker is a pkgDB that can tell whether the dpkg writes in q
// came from a package version no apt source offers.
type localPkgChecker interface {
	LocalPkgs(ctx context.Context, q localPkgQuery) bool
}

// localPkgQuery is what one read's dpkg writes need checked.
type localPkgQuery struct {
	// Pkgs are the packages whose maintainer scripts wrote watched files;
	// PkgsSince is when the earliest of those scripts' dpkg runs started.
	Pkgs      []string
	PkgsSince time.Time
	// Paths are the watched files dpkg itself wrote, "" for a write with
	// no watched path; their owners are checked. PathsSince is when the
	// earliest of those writes' packages can have been unpacked.
	Paths      []string
	PathsSince time.Time
	// Since, when set, is when the earliest dpkg run with a write by an
	// script whose path names no package started: every package
	// dpkg.log shows since then is checked.
	Since time.Time
}

// fileDigests hashes the file at p with each algorithm (by rpm number) and
// returns hex digests, or false when it cannot be read or is too big.
func fileDigests(p string, algos ...int) (map[int]string, bool) {
	f, fi, err := openRegular(p)
	if err != nil {
		return nil, false
	}
	defer func() { _ = f.Close() }()
	if fi.Size() > maxVerifyLen {
		return nil, false
	}
	hs := map[int]hash.Hash{}
	var ws []io.Writer
	for _, a := range algos {
		h := newDigest(a)
		if h == nil {
			return nil, false
		}
		hs[a] = h
		ws = append(ws, h)
	}
	if _, err := io.Copy(io.MultiWriter(ws...), io.LimitReader(f, maxVerifyLen+1)); err != nil {
		return nil, false
	}
	out := make(map[int]string, len(hs))
	for a, h := range hs {
		out[a] = hex.EncodeToString(h.Sum(nil))
	}
	return out, true
}

// rpm digest algorithm numbers (FILEDIGESTALGO); dpkg and ucf use md5.
const (
	digestMD5    = 1
	digestSHA1   = 2
	digestSHA256 = 8
	digestSHA384 = 9
	digestSHA512 = 10
	digestSHA224 = 11
)

func newDigest(algo int) hash.Hash {
	switch algo {
	case digestMD5:
		return md5.New()
	case digestSHA1:
		return sha1.New()
	case digestSHA256:
		return sha256.New()
	case digestSHA384:
		return sha512.New384()
	case digestSHA512:
		return sha512.New()
	case digestSHA224:
		return sha256.New224()
	}
	return nil
}

// Verified reports whether VerifiedBy found the content checks out.
func (d systemPkgDB) Verified(ctx context.Context, path, pkg, sum string) bool {
	return d.VerifiedBy(ctx, path, pkg, sum) != ""
}

// VerifiedBy implements pkgVerifier with dpkg (and ucf) or rpm. It returns
// the database that vouched for the content ("dpkg" or "rpm"), or "".
// The server takes an rpm answer as proof without the audit log, so a host
// with a dpkg database never gives one: hiding dpkg-query and installing
// rpm with a key of one's own does not get a dpkg host there.
func (d systemPkgDB) VerifiedBy(ctx context.Context, path, pkg, sum string) string {
	if !pkgNameRe.MatchString(pkg) || sum == "" {
		return ""
	}
	_, dpkgErr := exec.LookPath("dpkg-query")
	if _, err := os.Stat(filepath.Join(d.root, "/var/lib/dpkg/status")); dpkgErr == nil || err == nil {
		if d.dpkgVerified(ctx, path, pkg, sum) {
			return PkgDBDpkg
		}
		return ""
	}
	if _, err := exec.LookPath("rpm"); err == nil {
		if d.rpmVerified(ctx, path, pkg, sum) {
			return PkgDBRPM
		}
	}
	return ""
}

func (d systemPkgDB) dpkgVerified(ctx context.Context, path, pkg, sum string) bool {
	got, ok := fileDigests(filepath.Join(d.root, path), digestSHA256, digestMD5)
	if !ok || got[digestSHA256] != sum {
		return false
	}
	want := ""
	if out, ok := d.run(ctx, "dpkg-query", "-W", "-f=${Conffiles}\n", pkg); ok {
		want = conffileMD5(out, path)
	}
	if want == "" && ucfPackage(readSmall(filepath.Join(d.root, "/var/lib/ucf/registry")), path) == pkg {
		want = ucfMD5(readSmall(filepath.Join(d.root, "/var/lib/ucf/hashfile")), path)
	}
	if want == "" || want != got[digestMD5] {
		return false
	}
	ver, ok := d.run(ctx, "dpkg-query", "-W", "-f=${Version}", pkg)
	ver = strings.TrimSpace(ver)
	if !ok || ver == "" {
		return false
	}
	out, ok := d.run(ctx, "apt-cache", "madison", pkg)
	return ok && madisonVersions(out)[pkg][ver]
}

// conffileMD5 finds path in dpkg-query's ${Conffiles} (" /path md5" per
// line, maybe followed by "obsolete" or "remove-on-upgrade") and returns
// its md5, "" when it is not a current conffile.
func conffileMD5(out, path string) string {
	for line := range strings.SplitSeq(out, "\n") {
		f := strings.Fields(line)
		if len(f) >= 2 && f[0] == path {
			if len(f) > 2 {
				return "" // obsolete or remove-on-upgrade: not what the package ships now
			}
			return strings.ToLower(f[1])
		}
	}
	return ""
}

// ucfPackage returns the package /var/lib/ucf/registry names for path
// ("pkg path" per line), "" when none or more than one.
func ucfPackage(registry, path string) string {
	pkg := ""
	for line := range strings.SplitSeq(registry, "\n") {
		f := strings.Fields(line)
		if len(f) == 2 && f[1] == path {
			if pkg != "" && pkg != f[0] {
				return ""
			}
			pkg = f[0]
		}
	}
	return pkg
}

// ucfMD5 returns the md5 /var/lib/ucf/hashfile records for path ("md5
// path" per line).
func ucfMD5(hashfile, path string) string {
	for line := range strings.SplitSeq(hashfile, "\n") {
		f := strings.Fields(line)
		if len(f) == 2 && f[1] == path && len(f[0]) == 32 {
			return strings.ToLower(f[0])
		}
	}
	return ""
}

// madisonVersions reads `apt-cache madison p...` ("pkg | version | source
// ... Packages" per line) into the versions apt sources offer per package.
// Source package lines are left out.
func madisonVersions(out string) map[string]map[string]bool {
	m := map[string]map[string]bool{}
	for line := range strings.SplitSeq(out, "\n") {
		parts := strings.Split(line, "|")
		if len(parts) != 3 || !strings.HasSuffix(strings.TrimSpace(parts[2]), " Packages") {
			continue
		}
		// Foreign-architecture lines name the package as pkg:arch.
		pkg, _, _ := strings.Cut(strings.TrimSpace(parts[0]), ":")
		ver := strings.TrimSpace(parts[1])
		if pkg == "" || ver == "" {
			continue
		}
		if m[pkg] == nil {
			m[pkg] = map[string]bool{}
		}
		m[pkg][ver] = true
	}
	return m
}

// readSmall reads a small state file, "" when it cannot.
func readSmall(p string) string {
	f, fi, err := openRegular(p)
	if err != nil {
		return ""
	}
	defer func() { _ = f.Close() }()
	if fi.Size() > 4<<20 {
		return ""
	}
	b, err := io.ReadAll(f)
	if err != nil {
		return ""
	}
	return string(b)
}

// rpmVerifyQF prints, per installed instance of a package, its digest
// algorithm and header signatures, then each file and its digest.
const rpmVerifyQF = "P\t%{FILEDIGESTALGO}\t%{RSAHEADER:pgpsig}\t%{DSAHEADER:pgpsig}\n[F\t%{FILENAMES}\t%{FILEDIGESTS}\n]"

func (d systemPkgDB) rpmVerified(ctx context.Context, path, pkg, sum string) bool {
	out, ok := d.run(ctx, "rpm", "-q", "--qf", rpmVerifyQF, pkg)
	if !ok {
		return false
	}
	keysOut, ok := d.run(ctx, "rpm", "-q", "gpg-pubkey", "--qf", "%{VERSION}\n")
	if !ok {
		return false
	}
	keys := strings.Fields(strings.ToLower(keysOut))
	for _, in := range parseRpmVerify(out) {
		want, ok := in.files[path]
		if !ok || want == "" || !rpmKeyTrusted(in.keyID, keys) {
			continue
		}
		got, ok := fileDigests(filepath.Join(d.root, path), digestSHA256, in.algo)
		if ok && got[digestSHA256] == sum && got[in.algo] == want {
			return true
		}
	}
	return false
}

// rpmInstance is one installed instance of a package (multilib packages
// have two).
type rpmInstance struct {
	algo  int
	keyID string            // long key ID that signed the header, "" when unsigned
	files map[string]string // path -> hex digest
}

var rpmKeyIDRe = regexp.MustCompile(`Key ID ([0-9a-fA-F]{16})\b`)

func parseRpmVerify(out string) []rpmInstance {
	var all []rpmInstance
	for line := range strings.SplitSeq(out, "\n") {
		f := strings.Split(line, "\t")
		switch {
		case len(f) == 4 && f[0] == "P":
			in := rpmInstance{algo: digestMD5, files: map[string]string{}} // rpm's default before FILEDIGESTALGO
			if n, ok := atoiStrict(f[1]); ok {
				in.algo = n
			}
			for _, sig := range f[2:] {
				if m := rpmKeyIDRe.FindStringSubmatch(sig); m != nil {
					in.keyID = strings.ToLower(m[1])
					break
				}
			}
			all = append(all, in)
		case len(f) == 3 && f[0] == "F" && len(all) > 0:
			all[len(all)-1].files[f[1]] = strings.ToLower(f[2])
		}
	}
	return all
}

// rpmKeyTrusted reports whether an imported gpg-pubkey VERSION matches the
// long key ID: rpm 6 names keys by fingerprint (ending in the long ID),
// older rpm by the short ID (the long ID's last 8 hex digits).
func rpmKeyTrusted(keyID string, keys []string) bool {
	if len(keyID) != 16 {
		return false
	}
	return slices.ContainsFunc(keys, func(k string) bool {
		return (len(k) >= 16 && strings.HasSuffix(k, keyID)) || (len(k) == 8 && strings.HasSuffix(keyID, k))
	})
}

func atoiStrict(s string) (int, bool) {
	n := 0
	if s == "" || len(s) > 6 {
		return 0, false
	}
	for _, c := range s {
		if c < '0' || c > '9' {
			return 0, false
		}
		n = n*10 + int(c-'0')
	}
	return n, true
}

// LocalPkgs implements localPkgChecker. A named package is local unless
// its installed version and every version dpkg.log shows for it since the
// first write are ones an apt source offers; one with neither (purged, its
// log line rotated away) is local. A file dpkg wrote counts for the
// packages that own it; one with no owner, and a script with no package
// name, leave dpkg.log to account for them: every version it shows since
// then must be offered, and an empty log is local. It fails closed: true
// when dpkg.log, dpkg-query or apt-cache cannot be read, or the whole check
// takes longer than localPkgsTimeout. A host is a dpkg host, as for
// VerifiedBy, if it has dpkg-query or a dpkg database: hiding dpkg-query
// does not make one answer false.
func (d systemPkgDB) LocalPkgs(ctx context.Context, q localPkgQuery) bool {
	_, dpkgErr := exec.LookPath("dpkg-query")
	if _, err := os.Stat(filepath.Join(d.root, "/var/lib/dpkg/status")); dpkgErr != nil {
		return err == nil // no dpkg-query: false only with no dpkg database either
	}
	ctx, cancel := context.WithTimeout(ctx, localPkgsTimeout)
	defer cancel()
	local := d.localPkgs(ctx, q)
	return local || ctx.Err() != nil
}

// localPkgsTimeout bounds one LocalPkgs check, which runs a dpkg-query per
// written file: past it the packages count as local. A var for tests.
var localPkgsTimeout = 30 * time.Second

// localPkgs is LocalPkgs without the deadline.
func (d systemPkgDB) localPkgs(ctx context.Context, q localPkgQuery) bool {
	pkgs, since := slices.Clone(q.Pkgs), q.Since
	for _, p := range q.Paths {
		var owners []string
		if p != "" {
			owners = d.ownersAll(ctx, p)
		}
		if len(owners) == 0 {
			since = earliest(since, q.PathsSince)
		}
		pkgs = append(pkgs, owners...)
	}
	slices.Sort(pkgs)
	pkgs = slices.Compact(pkgs)
	from := earliest(earliest(since, q.PathsSince), q.PkgsSince)
	if from.IsZero() {
		return false // nothing to check
	}
	logged, ok := d.dpkgLog(from)
	if !ok {
		return true
	}
	var check []pkgVersion
	if !since.IsZero() {
		if len(logged) == 0 {
			return true // the log shows nothing that could have written
		}
		check = append(check, logged...)
	}
	if len(pkgs) > 0 {
		if slices.ContainsFunc(pkgs, func(p string) bool { return !pkgNameRe.MatchString(p) }) {
			return true
		}
		installed, ok := d.installedVersions(ctx, pkgs)
		if !ok {
			return true
		}
		for _, p := range pkgs {
			n := len(check)
			for _, v := range installed[p] {
				check = append(check, pkgVersion{p, v})
			}
			for _, iv := range logged {
				if iv.pkg == p {
					check = append(check, iv)
				}
			}
			if len(check) == n {
				return true // purged, and its log line rotated away
			}
		}
	}
	names := make([]string, 0, len(check))
	for _, iv := range check {
		if !pkgNameRe.MatchString(iv.pkg) {
			return true
		}
		names = append(names, iv.pkg)
	}
	slices.Sort(names)
	names = slices.Compact(names)
	out, ok := d.run(ctx, "apt-cache", append([]string{"madison"}, names...)...)
	if !ok {
		return true
	}
	offered := madisonVersions(out)
	for _, iv := range check {
		if !offered[iv.pkg][iv.ver] {
			return true
		}
	}
	return false
}

// earliest is the earlier of two times, a zero time being unset.
func earliest(a, b time.Time) time.Time {
	if a.IsZero() || (!b.IsZero() && b.Before(a)) {
		return b
	}
	return a
}

// dpkgLog reads dpkg.log and its rotated copy for the versions dpkg acted
// on since a time (zero: none). False when neither can be read.
func (d systemPkgDB) dpkgLog(since time.Time) ([]pkgVersion, bool) {
	var out []pkgVersion
	read := false
	for _, name := range []string{"/var/log/dpkg.log.1", "/var/log/dpkg.log"} {
		f, err := os.Open(filepath.Join(d.root, name))
		if err != nil {
			continue
		}
		read = true
		if !since.IsZero() {
			out = append(out, dpkgLogVersions(f, since, time.Local)...)
		}
		_ = f.Close()
	}
	return out, read
}

// installedVersions asks dpkg for the installed versions of pkgs, one per
// architecture. A package dpkg does not know (purged) has none. False when
// dpkg-query cannot be run.
func (d systemPkgDB) installedVersions(ctx context.Context, pkgs []string) (map[string][]string, bool) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	// Unknown packages make dpkg-query exit 1 after listing the rest.
	out, err := exec.CommandContext(ctx, "dpkg-query", append([]string{"-W", "-f", "${Package} ${Version}\n", "--"}, pkgs...)...).Output()
	if err != nil {
		var ee *exec.ExitError
		if ctx.Err() != nil || !errors.As(err, &ee) || ee.ExitCode() != 1 {
			return nil, false
		}
	}
	m := map[string][]string{}
	for line := range strings.SplitSeq(string(out), "\n") {
		if pkg, ver, ok := strings.Cut(strings.TrimSpace(line), " "); ok && ver != "" {
			m[pkg] = append(m[pkg], ver)
		}
	}
	return m, true
}

// ownersAll returns every package that owns path: dpkg lists a shared file
// for each of its packages ("a, b: /path"). ucf's registry stands in for
// files dpkg lists no owner for.
func (d systemPkgDB) ownersAll(ctx context.Context, path string) []string {
	out, _ := d.run(ctx, "dpkg-query", "-S", path)
	for line := range strings.SplitSeq(out, "\n") {
		pkgs, p, ok := strings.Cut(line, ": ")
		if !ok || strings.HasPrefix(line, "diversion by") || p != path {
			continue
		}
		var names []string
		for n := range strings.SplitSeq(pkgs, ",") {
			n, _, _ = strings.Cut(strings.TrimSpace(n), ":")
			if n != "" {
				names = append(names, n)
			}
		}
		return names
	}
	if pkg := d.ucfOwner(path); pkg != "" {
		return []string{pkg}
	}
	return nil
}

// pkgVersion is a package and a version of it.
type pkgVersion struct{ pkg, ver string }

// dpkgLogVersions reads dpkg.log lines at or after since and returns the
// package versions dpkg unpacked, configured, removed, purged or ran
// triggers of, architecture left off: "2026-12-20 10:00:00 install
// pkg:arch <none> new", "upgrade pkg:arch old new", and "configure
// pkg:arch ver <none>" (also remove, purge, trigproc). Each ran that
// version's scripts. The old version of an upgrade is not returned: its
// prerm ran, but apt sources drop old versions, and the new version's
// scripts are checked. Log times are local times.
func dpkgLogVersions(r io.Reader, since time.Time, loc *time.Location) []pkgVersion {
	var out []pkgVersion
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64<<10), 1<<20)
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) != 6 {
			continue
		}
		ver := ""
		switch f[2] {
		case "install", "upgrade":
			ver = f[5]
		case "configure", "remove", "purge", "trigproc":
			ver = f[4]
		default:
			continue
		}
		at, err := time.ParseInLocation("2006-01-02 15:04:05", f[0]+" "+f[1], loc)
		if err != nil || at.Before(since) || ver == "<none>" {
			continue
		}
		pkg, _, _ := strings.Cut(f[3], ":")
		out = append(out, pkgVersion{pkg: pkg, ver: ver})
	}
	return out
}

// ucfOwner returns the package ucf registers path for, for files dpkg does
// not list (sshd_config).
func (d systemPkgDB) ucfOwner(path string) string {
	return ucfPackage(readSmall(filepath.Join(d.root, "/var/lib/ucf/registry")), path)
}

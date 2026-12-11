package security

import (
	"path"
	"slices"
	"strings"
)

// Extra config paths. The server sends admin-chosen files to watch
// (security_config's extra_paths). It validates them, and the agent checks
// them again here and on disk (extraRealPathOK), so a bad server setting
// cannot make the agent read outside the allowed folders.
const (
	maxExtraPaths    = 50      // paths taken from the server, in order
	maxExtraPathLen  = 1024    // bytes per path
	maxExtraMatches  = 200     // files matched by all extra paths together, per report
	maxExtraFileSize = 4 << 20 // larger files are skipped
)

// extraPathRoots are the folders extra paths may point into.
var extraPathRoots = []string{"/etc/", "/opt/", "/srv/", "/usr/local/etc/", "/var/www/"}

// extraPathDenyRoots are never read, whatever a symlink inside an allowed
// folder points at.
var extraPathDenyRoots = []string{"/proc/", "/sys/", "/dev/", "/run/"}

// validExtraPaths returns the server's extra paths that pass validExtraPath,
// without duplicates, at most maxExtraPaths of them.
func validExtraPaths(in []string) []string {
	var out []string
	for _, p := range in {
		if len(out) == maxExtraPaths {
			break
		}
		if validExtraPath(p) && !slices.Contains(out, p) {
			out = append(out, p)
		}
	}
	return out
}

// validExtraPath reports whether p is an acceptable extra path: absolute and
// clean, no "..", no control characters, under one of extraPathRoots, and
// with glob characters in at most one path element (the root folder itself
// may not be a glob). The pattern must be valid for path.Match.
func validExtraPath(p string) bool {
	if p == "" || len(p) > maxExtraPathLen || !strings.HasPrefix(p, "/") || path.Clean(p) != p {
		return false
	}
	for _, r := range p {
		if r < 0x20 || r == 0x7f || r == '\\' {
			return false
		}
	}
	elems := strings.Split(p[1:], "/")
	globs := 0
	for _, e := range elems {
		if e == ".." || e == "." || e == "" {
			return false
		}
		if strings.ContainsAny(e, "*?[") {
			if e == "**" || strings.Contains(e, "**") {
				return false
			}
			globs++
		}
	}
	if globs > 1 {
		return false
	}
	if _, err := path.Match(p, ""); err != nil {
		return false
	}
	return underRoot(p, extraPathRoots)
}

// underRoot reports whether p is strictly inside one of roots (each ending
// in "/"). The match is literal, so a glob cannot stand for a root folder.
func underRoot(p string, roots []string) bool {
	for _, r := range roots {
		if rest, ok := strings.CutPrefix(p, r); ok && rest != "" {
			return true
		}
	}
	return false
}

// extraRealPathOK reports whether resolved, the fully resolved path of a matched
// extra file, is still inside an allowed folder and outside the kernel's
// virtual file systems.
func extraRealPathOK(resolved string) bool {
	for _, d := range extraPathDenyRoots {
		if strings.HasPrefix(resolved+"/", d) {
			return false
		}
	}
	return underRoot(resolved, extraPathRoots)
}

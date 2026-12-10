package security

// Parsers for kernel module lists. They have no build tag so their tests
// run on every OS.

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"slices"
	"strings"
)

// maxModules is the most kernel modules reported.
const maxModules = 2000

// validModuleName is true for 1 to 64 characters of [A-Za-z0-9_.-].
func validModuleName(s string) bool {
	if s == "" || len(s) > 64 {
		return false
	}
	for _, c := range s {
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9', c == '_', c == '.', c == '-':
		default:
			return false
		}
	}
	return true
}

// validTaint is true for 0 to 8 capital letters.
func validTaint(s string) bool {
	if len(s) > 8 {
		return false
	}
	for _, c := range s {
		if c < 'A' || c > 'Z' {
			return false
		}
	}
	return true
}

// moduleName returns name, or for a name that is not 1 to 64 characters of
// [A-Za-z0-9_.-] a stable stand-in, so an oddly named module (a rootkit
// can pick any name) is still reported rather than dropped.
func moduleName(name string) string {
	if validModuleName(name) {
		return name
	}
	sum := sha256.Sum256([]byte(name))
	return "invalid-" + hex.EncodeToString(sum[:])[:16]
}

// parseProcModules reads /proc/modules: "name size refs deps state addr
// [(taint)]". Only the name and the taint letters are kept; the address is
// never kept. The kernel adds + or - to the taint while a module loads or
// unloads; those are dropped. A taint that is still not capital letters
// keeps only its capital letters and marks the list incomplete, since its
// taint bits cannot all be placed. truncated is true then, or past
// maxModules.
func parseProcModules(out string) (mods []Module, truncated bool) {
	odd := false
	for line := range strings.SplitSeq(out, "\n") {
		f := strings.Fields(line)
		if len(f) == 0 {
			continue
		}
		m := Module{Name: moduleName(f[0])}
		if last := f[len(f)-1]; len(f) > 1 && strings.HasPrefix(last, "(") && strings.HasSuffix(last, ")") {
			m.Taint = strings.Trim(last[1:len(last)-1], "+-")
		}
		if !validTaint(m.Taint) {
			odd = true
			m.Taint = strings.Map(func(r rune) rune {
				if r >= 'A' && r <= 'Z' {
					return r
				}
				return -1
			}, m.Taint)
			if len(m.Taint) > 8 {
				m.Taint = m.Taint[:8]
			}
		}
		mods = append(mods, m)
	}
	mods, truncated = finishModules(mods)
	return mods, truncated || odd
}

// parseKldstat reads `kldstat` output: a header, then "id refs address size
// name.ko". kldstat gives no taint data.
func parseKldstat(out string) (mods []Module, truncated bool) {
	for line := range strings.SplitSeq(out, "\n") {
		f := strings.Fields(line)
		if len(f) < 5 || f[0] == "Id" {
			continue
		}
		mods = append(mods, Module{Name: moduleName(strings.TrimSuffix(f[len(f)-1], ".ko"))})
	}
	return finishModules(mods)
}

// finishModules sorts by name, drops duplicates and caps the list.
func finishModules(mods []Module) ([]Module, bool) {
	slices.SortStableFunc(mods, func(a, b Module) int { return cmp.Compare(a.Name, b.Name) })
	mods = slices.CompactFunc(mods, func(a, b Module) bool { return a.Name == b.Name })
	if mods == nil {
		mods = []Module{}
	}
	if len(mods) > maxModules {
		return mods[:maxModules], true
	}
	return mods, false
}

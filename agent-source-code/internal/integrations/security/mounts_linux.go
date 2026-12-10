//go:build linux

package security

import (
	"strconv"
	"strings"
)

// mountList reads /proc/self/mountinfo. A missing file gives no mounts:
// nothing is skipped as nosuid and the sweep has nothing to walk.
func (h *procHost) mountList() []mountEntry {
	b, err := readProcLimited(h.path("/proc/self/mountinfo"), 4<<20)
	if err != nil {
		return nil
	}
	return parseMountinfo(string(b))
}

// parseMountinfo reads mountinfo lines: "id parent maj:min root point opts
// [optional...] - fstype source superopts". nosuid is a per-mount option.
func parseMountinfo(out string) []mountEntry {
	var ms []mountEntry
	for line := range strings.SplitSeq(out, "\n") {
		f := strings.Fields(line)
		sep := -1
		for i, x := range f {
			if x == "-" && i >= 6 {
				sep = i
				break
			}
		}
		if sep < 0 || sep+1 >= len(f) {
			continue
		}
		m := mountEntry{point: unescapeMount(f[4]), fstype: f[sep+1]}
		for o := range strings.SplitSeq(f[5], ",") {
			if o == "nosuid" {
				m.nosuid = true
			}
		}
		ms = append(ms, m)
	}
	return ms
}

// unescapeMount undoes mountinfo's octal escapes (\040 for a space).
func unescapeMount(s string) string {
	if !strings.Contains(s, `\`) {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+4 <= len(s) {
			if v, err := strconv.ParseUint(s[i+1:i+4], 8, 8); err == nil {
				b.WriteByte(byte(v))
				i += 3
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

package security

import "testing"

func TestSyscallOp(t *testing.T) {
	for _, tc := range []struct{ arch, nr, name, want string }{
		{auditArchX8664, "90", "", OpAttr},          // chmod
		{auditArchX8664, "268", "", OpAttr},         // fchmodat
		{auditArchX8664, "260", "", OpAttr},         // fchownat
		{auditArchX8664, "188", "", OpAttr},         // setxattr
		{auditArchX8664, "452", "", OpAttr},         // fchmodat2
		{auditArchX8664, "257", "", OpWrite},        // openat
		{auditArchX8664, "82", "", OpWrite},         // rename
		{auditArchX8664, "87", "", OpWrite},         // unlink
		{"C000003E", "91", "", OpAttr},              // upper-case arch
		{auditArchAarch64, "53", "", OpAttr},        // fchmodat
		{auditArchAarch64, "54", "", OpAttr},        // fchownat
		{auditArchAarch64, "5", "", OpAttr},         // setxattr
		{auditArchAarch64, "56", "", OpWrite},       // openat
		{auditArchAarch64, "90", "", OpWrite},       // capget on arm64, not chmod
		{auditArchX8664, "257", "fchmodat", OpAttr}, // the enriched name wins
		{auditArchX8664, "90", "openat", OpWrite},
		{"40000003", "15", "", OpWrite}, // unknown arch: write
		{"", "", "", OpWrite},
	} {
		if got := syscallOp(tc.arch, tc.nr, tc.name); got != tc.want {
			t.Errorf("syscallOp(%q, %q, %q) = %q, want %q", tc.arch, tc.nr, tc.name, got, tc.want)
		}
	}
}

func TestPrivescProgramAndAdd(t *testing.T) {
	var p PrivescStats
	for _, exe := range []string{"/usr/bin/sudo", "/usr/bin/sudoedit", "/bin/su", "/usr/bin/su", "/usr/bin/pkexec",
		"/usr/local/bin/doas", "/usr/bin/other", ""} {
		p.add(privescProgram(exe))
	}
	if want := (PrivescStats{Count: 8, Sudo: 2, Su: 2, Pkexec: 1, Doas: 1}); p != want {
		t.Errorf("%+v, want %+v", p, want)
	}
}

func TestOurKeysIncludesNewKeys(t *testing.T) {
	got := ourKeys("pm_su\x01pm_perm\x01other")
	if len(got) != 2 || got[0] != AuditKeySu || got[1] != AuditKeyPerm {
		t.Errorf("%v", got)
	}
}

package security

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// The rules page must show exactly the rules the agent has built in.
func TestAuditRulesMatchDocs(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("..", "..", "..", "..", "docs", "security-audit-rules.md"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.ReplaceAll(string(b), "\r\n", "\n"), "```\n"+AuditRules+"```\n") {
		t.Fatal("docs/security-audit-rules.md does not show AuditRules verbatim; update the page")
	}
}

func TestAuditRulesUseOnlyPatchMonKeys(t *testing.T) {
	keys := map[string]int{}
	var permDirs []string
	for _, line := range strings.Split(AuditRules, "\n") {
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		f := strings.Fields(line)
		switch {
		case len(f) == 6 && f[0] == "-w" && f[2] == "-p" && f[4] == "-k" && strings.HasPrefix(f[1], "/"):
			if f[5] == AuditKeyPerm {
				t.Fatalf("pm_perm must use dir= rules: %q", line)
			}
			keys[f[5]]++
		case len(f) == 12 && strings.Join(f[:3], " ") == "-a always,exit -F" && strings.HasPrefix(f[3], "dir=/") &&
			strings.Join(f[4:10], " ") == "-F perm=a -F auid>=1000 -F auid!=4294967295" && f[10] == "-k" && f[11] == AuditKeyPerm:
			// No -S list: syscall names differ by architecture (aarch64 has
			// no chmod), and one unknown name makes auditctl reject the file.
			permDirs = append(permDirs, strings.TrimPrefix(f[3], "dir="))
			keys[f[11]]++
		default:
			t.Fatalf("unexpected rule %q", line)
		}
	}
	want := []string{AuditKeyPrivesc, AuditKeySu, AuditKeyFile, AuditKeyPerm, AuditKeyTmpExec, AuditKeyPkg, AuditKeyPkgInfo}
	if len(keys) != len(want) {
		t.Fatalf("keys %v", keys)
	}
	for _, k := range want {
		if keys[k] == 0 {
			t.Fatalf("no %s rule: %v", k, keys)
		}
	}
	if !slices.Equal(permDirs, auditPermDirs) {
		t.Fatalf("pm_perm dirs %v, want auditPermDirs %v", permDirs, auditPermDirs)
	}
	if !slices.Equal(auditOurKeys, want) {
		t.Fatalf("auditOurKeys %v", auditOurKeys)
	}
}

func TestAuditRulesVersion(t *testing.T) {
	if got := auditRulesFileVersion(AuditRules); got != AuditRulesVersion {
		t.Fatalf("AuditRules header says version %d, AuditRulesVersion is %d: raise both together", got, AuditRulesVersion)
	}
	for text, want := range map[string]int{
		"": 1,
		"## PatchMon security watchdog: built-in audit rules.\n-w /usr/bin/su -p x -k pm_priv\n": 1,
		"## PatchMon audit rules version 7\n":                                                    7,
		"  ## PatchMon audit rules version 3  \n":                                                3,
		"## PatchMon audit rules version x\n":                                                    1,
		"## PatchMon audit rules version -2\n":                                                   1,
	} {
		if got := auditRulesFileVersion(text); got != want {
			t.Errorf("auditRulesFileVersion(%q) = %d, want %d", text, got, want)
		}
	}
}

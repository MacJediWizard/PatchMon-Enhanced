package security

import (
	"os"
	"path/filepath"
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
	for _, line := range strings.Split(AuditRules, "\n") {
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		f := strings.Fields(line)
		if len(f) != 6 || f[0] != "-w" || f[2] != "-p" || f[4] != "-k" || !strings.HasPrefix(f[1], "/") {
			t.Fatalf("unexpected rule %q", line)
		}
		keys[f[5]]++
	}
	if len(keys) != 3 || keys[AuditKeyPrivesc] == 0 || keys[AuditKeyFile] == 0 || keys[AuditKeyTmpExec] == 0 {
		t.Fatalf("keys %v", keys)
	}
}

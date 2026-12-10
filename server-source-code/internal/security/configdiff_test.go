package security

import (
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"
	"unicode/utf8"
)

type redactVector struct {
	Name string `json:"name"`
	Path string `json:"path"`
	In   string `json:"in"`
	Out  string `json:"out"`
}

func TestRedactVectors(t *testing.T) {
	b, err := os.ReadFile("testdata/redact_vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var vs []redactVector
	if err := json.Unmarshal(b, &vs); err != nil {
		t.Fatal(err)
	}
	if len(vs) < 40 {
		t.Fatalf("only %d vectors", len(vs))
	}
	for _, v := range vs {
		got, _ := RedactLine(v.Path, v.In)
		if got != v.Out {
			t.Errorf("%s: got %q want %q", v.Name, got, v.Out)
		}
		if again, changed := RedactLine(v.Path, v.Out); again != v.Out || changed {
			t.Errorf("%s: not idempotent: %q", v.Name, again)
		}
	}
}

func TestDiffAllowedMatchesAgent(t *testing.T) {
	// The same table as the agent's TestDiffAllowed* tests.
	allowed := []string{
		"/etc/ssh/sshd_config", "/etc/ssh/sshd_config.d/50-cloud.conf",
		"/etc/sudoers", "/etc/sudoers.d/admins",
		"/usr/local/etc/sudoers", "/usr/local/etc/sudoers.d/admins", "/usr/local/etc/doas.conf",
		"/etc/pam.d/sshd", "/etc/pam.d/sudo", "/etc/pam.d/common-auth", "/etc/pam.d/system-auth",
		"/etc/pam.d/su", "/etc/pam.d/system", "/etc/pam.d/login",
		"/etc/crontab", "/etc/cron.d/backup",
		"/var/spool/cron/crontabs/alice", "/var/spool/cron/root",
		"/var/cron/tabs/root", "/usr/local/etc/cron.d/x",
		"/etc/ld.so.preload",
	}
	for _, p := range allowed {
		if !DiffAllowed(p, false) {
			t.Errorf("%s: not allowed", p)
		}
	}
	for _, p := range []string{
		"/etc/pam.d/other", "/etc/ssh/ssh_config", "/etc/sudoers.d/x/y", "/etc/../etc/sudoers", "etc/sudoers", "",
		"/etc/shadow", "/etc/gshadow", "/etc/master.passwd", "/etc/spwd.db", "/etc/passwd", "/etc/group",
		"/etc/rc.conf", "/etc/login.conf", "/etc/sudoers.d/shadow.bak", "/etc/ssh/ssh_host_rsa_key",
		"/etc/cron.d/backup.key", "/etc/cron.d/x.pem", "/etc/hosts", "/etc/resolv.conf",
	} {
		if DiffAllowed(p, false) {
			t.Errorf("%s: allowed", p)
		}
	}
	for _, p := range []string{
		"/etc/systemd/system/app.service", "/etc/systemd/system/app.timer",
		"/etc/systemd/system/ssh.service.d/override.conf", "/etc/systemd/system/x.socket", "/etc/systemd/system/x.path",
	} {
		if !DiffAllowed(p, true) {
			t.Errorf("unit %s: not allowed", p)
		}
	}
	for _, p := range []string{
		"/usr/lib/systemd/system/ssh.service", "/lib/systemd/system/ssh.service",
		"/etc/systemd/user/app.service", "/etc/systemd/system/app.target", "/etc/systemd/system/a.d/b.d/c.conf",
		"/etc/systemd/system/shadow.service",
	} {
		if DiffAllowed(p, true) {
			t.Errorf("unit %s: allowed", p)
		}
	}
	if DiffAllowed("/etc/systemd/system/app.service", false) {
		t.Error("units are not config files")
	}
}

func okDiff(lines ...DiffLine) *ConfigDiff {
	return &ConfigDiff{Status: DiffOK, Lines: lines, Added: 1}
}

func TestValidateDiffRejects(t *testing.T) {
	many := make([]DiffLine, maxDiffLines+1)
	for i := range many {
		many[i] = DiffLine{Op: "+", N: i + 1, Text: "x"}
	}
	big := make([]DiffLine, 100)
	for i := range big {
		big[i] = DiffLine{Op: "+", N: i + 1, Text: strings.Repeat("é", 200)}
	}
	cases := map[string]*ConfigDiff{
		"nil":             nil,
		"bad status":      {Status: "weird"},
		"bad op":          okDiff(DiffLine{Op: "*", N: 1, Text: "x"}),
		"n zero":          okDiff(DiffLine{Op: "+", N: 0, Text: "x"}),
		"n huge":          okDiff(DiffLine{Op: "+", N: maxDiffLineNo + 1, Text: "x"}),
		"too many lines":  okDiff(many...),
		"control char":    okDiff(DiffLine{Op: "+", N: 1, Text: "a\x1bb"}),
		"newline":         okDiff(DiffLine{Op: "+", N: 1, Text: "a\nb"}),
		"bad utf8":        okDiff(DiffLine{Op: "+", N: 1, Text: "a\xffb"}),
		"long line":       okDiff(DiffLine{Op: "+", N: 1, Text: strings.Repeat("a", 241)}),
		"total text":      okDiff(big...),
		"bad sha":         {Status: DiffOK, FromSHA256: "abc"},
		"bad sha hex":     {Status: DiffOK, FromSHA256: strings.Repeat("z", 64)},
		"negative":        {Status: DiffOK, Added: -1},
		"huge count":      {Status: DiffOK, Removed: maxDiffCount + 1},
		"lines on non-ok": {Status: DiffTooLarge, Lines: []DiffLine{{Op: "+", N: 1, Text: "x"}}},
	}
	for name, d := range cases {
		if err := ValidateDiff(d); err == nil || !errors.Is(err, errBadDiff) {
			t.Errorf("%s: accepted (%v)", name, err)
		}
	}
	good := []*ConfigDiff{
		okDiff(DiffLine{Op: "+", N: 1, Text: "a\tb"}, DiffLine{Op: " ", N: 2, Text: ""}, DiffLine{Op: "-", N: 3, Text: "c"}),
		{Status: DiffHiddenOnly, FromSHA256: strings.Repeat("a", 64)},
		{Status: DiffWithheld},
	}
	for i, d := range good {
		if err := ValidateDiff(d); err != nil {
			t.Errorf("good %d: %v", i, err)
		}
	}
}

func TestPrepareDiffReRedactsAndRecaps(t *testing.T) {
	// A line just under 240 runes that grows when a password is replaced.
	grow := "DB_PASSWORD=ab " + strings.Repeat("w", maxDiffLineRunes-16)
	lines := []DiffLine{
		{Op: "+", N: 1, Text: grow},
		{Op: "+", N: 2, Text: "0 1 * * * root mysqldump -pHunter2 db"},
		{Op: " ", N: 3, Text: "PasswordAuthentication no"},
	}
	// Fill to just under the 16 KiB text cap, so the growth pushes it over.
	total := 0
	for _, l := range lines {
		total += len(l.Text)
	}
	for i := 4; total < maxDiffBytes-2; i++ {
		n := min(100, maxDiffBytes-2-total)
		lines = append(lines, DiffLine{Op: "+", N: i, Text: strings.Repeat("y", n)})
		total += n
	}
	d := okDiff(lines...)
	if err := ValidateDiff(d); err != nil {
		t.Fatal(err)
	}
	b, ok := PrepareDiff("/etc/cron.d/db", d)
	if !ok {
		t.Fatal("dropped")
	}
	if strings.Contains(string(b), "Hunter2") || strings.Contains(string(b), "DB_PASSWORD=ab") {
		t.Errorf("secret kept: %.200s", b)
	}
	if r := utf8.RuneCountInString(d.Lines[0].Text); r > maxDiffLineRunes || !strings.HasSuffix(d.Lines[0].Text, "…") {
		t.Errorf("first line %d runes: %q", r, d.Lines[0].Text)
	}
	if d.Lines[2].Text != "PasswordAuthentication no" {
		t.Errorf("directive changed: %q", d.Lines[2].Text)
	}
	if d.Redacted != 2 {
		t.Errorf("redacted %d", d.Redacted)
	}
	total = 0
	for _, l := range d.Lines {
		total += len(l.Text)
	}
	if total > maxDiffBytes || !d.Truncated {
		t.Errorf("total %d truncated %v", total, d.Truncated)
	}
}

func TestPrepareDiffJSONCap(t *testing.T) {
	text := strings.Repeat("\"\\\t", 26) // 78 bytes, 6+ bytes each once encoded
	var lines []DiffLine
	for i := range maxDiffLines {
		lines = append(lines, DiffLine{Op: "+", N: i + 1, Text: text})
	}
	d := okDiff(lines...)
	if err := ValidateDiff(d); err != nil {
		t.Fatal(err)
	}
	b, ok := PrepareDiff("/etc/crontab", d)
	if !ok || len(b) > maxStoredDiffJSON || !d.Truncated || len(d.Lines) == 0 {
		t.Fatalf("ok %v len %d truncated %v lines %d", ok, len(b), d.Truncated, len(d.Lines))
	}
	var back []DiffLine
	if err := json.Unmarshal(b, &back); err != nil || len(back) != len(d.Lines) {
		t.Errorf("round trip: %v %d", err, len(back))
	}
}

func TestPrepareDiffNoLines(t *testing.T) {
	d := &ConfigDiff{Status: DiffTooLarge}
	b, ok := PrepareDiff("/etc/crontab", d)
	if !ok || string(b) != "[]" {
		t.Errorf("%v %s", ok, b)
	}
}

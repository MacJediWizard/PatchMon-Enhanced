package security

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"
	"unicode/utf8"
)

func TestDiffAllowedAllowlist(t *testing.T) {
	for _, p := range []string{
		"/etc/ssh/sshd_config", "/etc/ssh/sshd_config.d/50-cloud.conf",
		"/etc/sudoers", "/etc/sudoers.d/admins",
		"/usr/local/etc/sudoers", "/usr/local/etc/sudoers.d/admins", "/usr/local/etc/doas.conf",
		"/etc/pam.d/sshd", "/etc/pam.d/sudo", "/etc/pam.d/common-auth", "/etc/pam.d/system-auth",
		"/etc/pam.d/su", "/etc/pam.d/system", "/etc/pam.d/login",
		"/etc/crontab", "/etc/cron.d/backup",
		"/var/spool/cron/crontabs/alice", "/var/spool/cron/root",
		"/var/cron/tabs/root", "/usr/local/etc/cron.d/x",
		"/etc/ld.so.preload",
		"/etc/ssh/ssh_config", "/etc/ssh/ssh_config.d/20-site.conf", "/etc/pam.d/other",
		"/etc/security/limits.conf", "/etc/profile",
		"/etc/postgresql/16/main/pg_hba.conf", "/var/lib/pgsql/data/pg_hba.conf", "/var/db/postgres/data16/pg_hba.conf",
	} {
		if !diffAllowed(p, false) {
			t.Errorf("%s: not allowed", p)
		}
	}
	// Watched but metadata only: these can hold credentials (fstab mount
	// options, environment) or are large service configs.
	for _, p := range []string{
		"/etc/sudoers.d/x/y", "/etc/../etc/sudoers", "etc/sudoers", "", "/etc/pam.d/x/y",
		"/etc/fstab", "/etc/environment", "/etc/docker/daemon.json", "/etc/nginx/nginx.conf",
		"/etc/mysql/my.cnf", "/etc/redis/redis.conf", "/etc/postgresql/16/main/postgresql.conf",
	} {
		if diffAllowed(p, false) {
			t.Errorf("%s: allowed", p)
		}
	}
}

func TestDiffAllowedDeniesPasswordFiles(t *testing.T) {
	for _, p := range []string{
		"/etc/shadow", "/etc/gshadow", "/etc/master.passwd", "/etc/spwd.db", "/etc/passwd", "/etc/group",
		"/etc/rc.conf", "/etc/login.conf", "/etc/sudoers.d/shadow.bak", "/etc/ssh/ssh_host_rsa_key",
		"/etc/cron.d/backup.key", "/etc/cron.d/x.pem", "/etc/hosts", "/etc/resolv.conf",
	} {
		if diffAllowed(p, false) || diffAllowed(p, true) {
			t.Errorf("%s: allowed", p)
		}
	}
}

func TestDiffAllowedUnitsOnlyEtcRegular(t *testing.T) {
	ok := []Unit{
		{Path: "/etc/systemd/system/app.service"},
		{Path: "/etc/systemd/system/app.timer"},
		{Path: "/etc/systemd/system/ssh.service.d/override.conf"},
		{Path: "/etc/systemd/system/x.socket"},
		{Path: "/etc/systemd/system/x.path"},
	}
	for _, u := range ok {
		if !unitDiffAllowed(u) {
			t.Errorf("%s: not allowed", u.Path)
		}
	}
	bad := []Unit{
		{Path: "/usr/lib/systemd/system/ssh.service"},
		{Path: "/lib/systemd/system/ssh.service"},
		{Path: "/etc/systemd/system/multi-user.target.wants/app.service", Link: "/etc/systemd/system/app.service"},
		{Path: "/etc/systemd/system/app.service", Link: "/opt/app/app.service"},
		{Path: "/etc/systemd/system/app.service", Scope: "user"},
		{Path: "/etc/systemd/user/app.service"},
		{Path: "/etc/systemd/system/app.target"},
		{Path: "/etc/systemd/system/a.d/b.d/c.conf"},
	}
	for _, u := range bad {
		if unitDiffAllowed(u) {
			t.Errorf("%+v: allowed", u)
		}
	}
	if diffAllowed("/etc/systemd/system/app.service", false) {
		t.Error("units are not config files")
	}
}

// redactOne runs the full line redaction on one line of path p.
func redactOne(p, s string) string {
	out, _ := redactLines(p, []string{s})
	return out[0]
}

func checkRedact(t *testing.T, p string, cases map[string]string) {
	t.Helper()
	for in, want := range cases {
		if got := redactOne(p, in); got != want {
			t.Errorf("%s\n  in   %q\n  got  %q\n  want %q", p, in, got, want)
		}
	}
}

func TestRedactCryptHash(t *testing.T) {
	checkRedact(t, "/etc/cron.d/x", map[string]string{
		"x $6$saltsalt$abcdefghij y":                 "x [REDACTED] y",
		"x $y$j9T$abc$defghijk":                      "x [REDACTED]",
		"x $2b$12$abcdefghijklmnopqrstuv":            "x [REDACTED]",
		"x $argon2id$v=19$m=65536,t=3$c2FsdA$aGFzaA": "x [REDACTED]",
	})
}

// pemLine builds a PEM armour line without spelling one out in the source.
func pemLine(kind, label string) string {
	return strings.Repeat("-", 5) + kind + " " + label + strings.Repeat("-", 5)
}

func TestRedactPEMBlock(t *testing.T) {
	in := []string{
		"before",
		pemLine("BEGIN", "OPENSSH PRIVATE KEY"),
		"b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQ",
		pemLine("END", "OPENSSH PRIVATE KEY"),
		"after",
		pemLine("BEGIN", "CERTIFICATE") + " abc " + pemLine("END", "CERTIFICATE"),
		"tail",
	}
	out, n := redactLines("/etc/cron.d/x", in)
	want := []string{"before", "[REDACTED key block]", "after", "[REDACTED key block]", "tail"}
	if strings.Join(out, "|") != strings.Join(want, "|") || n != 2 {
		t.Errorf("got %q (%d)", out, n)
	}
	// An unterminated block hides the rest of the file.
	out, _ = redactLines("/etc/cron.d/x", []string{pemLine("BEGIN", "EC PRIVATE KEY"), "secret", "more"})
	if len(out) != 1 {
		t.Errorf("unterminated: %q", out)
	}
}

func TestRedactAuthHeaderAndBearer(t *testing.T) {
	checkRedact(t, "/etc/cron.d/x", map[string]string{
		`curl -H "Authorization: Bearer abcdefghijkl" https://a.example/`: `curl -H "Authorization: [REDACTED]`,
		`Proxy-Authorization: Basic dXNlcjpwYXNz`:                         `Proxy-Authorization: [REDACTED]`,
		`echo bearer abcdefgh1234`:                                        `echo bearer [REDACTED]`,
		`echo token abcdefgh1234 x`:                                       `echo token [REDACTED] x`,
	})
}

func TestRedactCustomHeaders(t *testing.T) {
	checkRedact(t, "/etc/cron.d/x", map[string]string{
		`curl -H "X-Auth-Token: v" https://a.example/`: `curl -H "X-Auth-Token: [REDACTED] https://a.example/`,
		`X-Api-Key: v`:          `X-Api-Key: [REDACTED]`,
		`api-key: abc`:          `api-key: [REDACTED]`,
		`X-Request-Id: 1234567`: `X-Request-Id: 1234567`,
	})
}

func TestRedactURLUserinfoAndCurlUser(t *testing.T) {
	checkRedact(t, "/etc/cron.d/x", map[string]string{
		"curl https://bob:hunter2@backup.example/x": "curl https://bob:[REDACTED]@backup.example/x",
		"curl -u bob:hunter2 https://a.example/":    "curl -u bob:[REDACTED] https://a.example/",
		"curl --user bob:hunter2 https://a.example": "curl --user bob:[REDACTED] https://a.example",
		"rsync -a /srv bob@backup.example:/srv":     "rsync -a /srv bob@backup.example:/srv",
	})
}

func TestRedactURLSecrets(t *testing.T) {
	checkRedact(t, "/etc/cron.d/x", map[string]string{
		"curl https://hooks.slack.com/services/T000/B000/XXXX":       "curl https://hooks.slack.com/services/[REDACTED]/[REDACTED]/[REDACTED]",
		"curl https://discord.com/api/webhooks/123/abc":              "curl https://discord.com/api/webhooks/[REDACTED]/[REDACTED]",
		"curl https://api.telegram.org/bot123456:AAHabc/sendMessage": "curl https://api.telegram.org/[REDACTED]/sendMessage",
		"curl https://hc-ping.com/1234-abcd":                         "curl https://hc-ping.com/[REDACTED]",
		"curl https://outlook.office.com/webhook/a/b":                "curl https://outlook.office.com/webhook/[REDACTED]/[REDACTED]",
		"curl https://maps.example/api?key=abc":                      "curl https://maps.example/api?key=[REDACTED]",
		"curl https://x.example/a?sv=1&sig=xyz":                      "curl https://x.example/a?sv=1&sig=[REDACTED]",
		"curl https://x.example/a?token=abc":                         "curl https://x.example/a?token=[REDACTED]",
		"*/5 * * * * root /usr/bin/x":                                "*/5 * * * * root /usr/bin/x",
		"curl https://x.example/healthz?page=2":                      "curl https://x.example/healthz?page=2",
	})
}

func TestRedactCredentialFlags(t *testing.T) {
	checkRedact(t, "/etc/cron.d/x", map[string]string{
		"mysql -pSECRET db":                      "mysql -p[REDACTED] db",
		"mysqldump -u root -pSECRET db > /b.sql": "mysqldump -u root -p[REDACTED] db > /b.sql",
		"sshpass -p secret ssh host":             "sshpass -p [REDACTED] ssh host",
		"tool --password=x":                      "tool --password=[REDACTED]",
		"tool --password x":                      "tool --password [REDACTED]",
		"tool --pass x":                          "tool --pass [REDACTED]",
		"mysql -p db":                            "mysql -p db",
		"sshpass -e ssh host":                    "sshpass -e ssh host",
		"sshpass -f /etc/pw ssh host":            "sshpass -f /etc/pw ssh host",
	})
}

func TestRedactSecretNamedAssignments(t *testing.T) {
	checkRedact(t, "/etc/systemd/system/app.service", map[string]string{
		"Environment=DB_PASSWORD=x": "Environment=DB_PASSWORD=[REDACTED]",
	})
	checkRedact(t, "/etc/cron.d/x", map[string]string{
		"export API_KEY=x":       "export API_KEY=[REDACTED]",
		"tool --token=x":         "tool --token=[REDACTED]",
		`psk "x"`:                "psk [REDACTED]",
		"DB_PASSWORD=123456":     "DB_PASSWORD=[REDACTED]",
		`SECRET="two words"`:     `SECRET="[REDACTED]"`,
		"community public":       "community [REDACTED]",
		"PasswordAuth=yes":       "PasswordAuth=yes",
		"# password is in vault": "# password is in vault",
	})
}

func TestRedactSafeKeysKept(t *testing.T) {
	checkRedact(t, "/etc/sudoers", map[string]string{"Defaults passwd_tries=3": "Defaults passwd_tries=3"})
	checkRedact(t, "/etc/ssh/sshd_config", map[string]string{"Port 2222": "Port 2222"})
	checkRedact(t, "/etc/pam.d/common-auth", map[string]string{
		"password requisite pam_pwquality.so retry=3": "password requisite pam_pwquality.so retry=3",
	})
}

var keptDirectives = []struct{ path, line string }{
	{"/etc/ssh/sshd_config", "PasswordAuthentication no"},
	{"/etc/ssh/sshd_config", "PermitRootLogin prohibit-password"},
	{"/etc/ssh/sshd_config", "PermitEmptyPasswords yes"},
	{"/etc/pam.d/common-auth", "password requisite pam_pwquality.so retry=3"},
	{"/etc/pam.d/common-auth", "password [success=1 default=ignore] pam_unix.so obscure sha512"},
	{"/etc/pam.d/sudo", "password required pam_permit.so"},
	{"/etc/sudoers.d/alice", "alice ALL=(ALL:ALL) NOPASSWD: ALL"},
	{"/etc/sudoers", "Defaults !authenticate"},
	{"/etc/sudoers", `Defaults env_keep += "LD_PRELOAD"`},
	{"/etc/systemd/system/x.service", "/usr/lib/systemd/system-generators"},
}

func TestRedactKeepsSecurityDirectives(t *testing.T) {
	for _, c := range keptDirectives {
		if got := redactOne(c.path, c.line); got != c.line {
			t.Errorf("%s: %q -> %q", c.path, c.line, got)
		}
	}
}

func TestRedactPAMPasswordLines(t *testing.T) {
	checkRedact(t, "/etc/pam.d/sshd", map[string]string{
		"password required pam_unix.so sha512":                      "password required pam_unix.so sha512",
		"password sufficient pam_ldap.so":                           "password sufficient pam_ldap.so",
		"auth required pam_foo.so secret=x":                         "auth required pam_foo.so secret=[REDACTED]",
		"auth optional pam_exec.so expose_authtok /usr/local/bin/x": "auth optional pam_exec.so expose_authtok /usr/local/bin/x",
	})
	// Outside pam.d the directive form applies.
	checkRedact(t, "/etc/cron.d/x", map[string]string{"password hunter2": "password [REDACTED]"})
}

func TestRedactBlobs(t *testing.T) {
	checkRedact(t, "/etc/cron.d/x", map[string]string{
		"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl user@h": "ssh-ed25519 [REDACTED] user@h",
		"checksum da39a3ee5e6b4b0d3255bfef95601890afd80709":                                       "checksum [REDACTED]",
		"/usr/lib/systemd/system-generators":                                                      "/usr/lib/systemd/system-generators",
		"/opt/AbCdEfGh1234567890AbCdEfGh1234567890/run":                                           "/opt/AbCdEfGh1234567890AbCdEfGh1234567890/run",
		"x abcdefghijklmnopqrstuvwxyzabcdefgh":                                                    "x abcdefghijklmnopqrstuvwxyzabcdefgh",
	})
}

func TestRedactLongLineCutAfterRedaction(t *testing.T) {
	// The secret sits across the cut point: it must be redacted, not split.
	secret := "S3cr3tS3cr3tS3cr3tS3cr3tS3cr3tS3cr3t"
	in := "echo " + strings.Repeat("word ", 44) + "API_KEY=" + secret + " " + strings.Repeat("zz ", 30)
	out, n := redactLines("/etc/cron.d/x", []string{in})
	if strings.Contains(out[0], "S3cr3t") || n != 1 {
		t.Errorf("secret leaked or not counted: %q (%d)", out[0], n)
	}
	if utf8.RuneCountInString(out[0]) != maxDiffLineRunes || !strings.HasSuffix(out[0], "…") {
		t.Errorf("not cut: %d runes", utf8.RuneCountInString(out[0]))
	}
	short := strings.Repeat("é", maxDiffLineRunes)
	if got := redactOne("/etc/cron.d/x", short); got != short {
		t.Error("a line at the limit was cut")
	}
}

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
		if got := redactOne(v.Path, v.In); got != v.Out {
			t.Errorf("%s: got %q want %q", v.Name, got, v.Out)
		}
		// Redaction is idempotent: the server re-redacts agent output.
		if again := redactOne(v.Path, v.Out); again != v.Out {
			t.Errorf("%s: not idempotent: %q", v.Name, again)
		}
	}
}

func TestDiffLinesHunksAndNumbers(t *testing.T) {
	old := make([]string, 20)
	for i := range old {
		old[i] = fmt.Sprintf("line %d", i+1)
	}
	nw := append([]string{}, old...)
	nw[4] = "line 5 changed"
	nw = append(nw[:15], append([]string{"inserted"}, nw[15:]...)...)
	lines, added, removed, trunc := diffLines(old, nw)
	if added != 2 || removed != 1 || trunc {
		t.Fatalf("added %d removed %d trunc %v", added, removed, trunc)
	}
	var got []string
	for _, l := range lines {
		got = append(got, fmt.Sprintf("%s%d:%s", l.Op, l.N, l.Text))
	}
	want := []string{
		" 2:line 2", " 3:line 3", " 4:line 4", "-5:line 5", "+5:line 5 changed", " 6:line 6", " 7:line 7", " 8:line 8",
		" 13:line 13", " 14:line 14", " 15:line 15", "+16:inserted", " 17:line 16", " 18:line 17", " 19:line 18",
	}
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Errorf("got\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	if l, a, r, _ := diffLines(old, old); len(l) != 0 || a != 0 || r != 0 {
		t.Error("identical input produced a diff")
	}
}

func TestDiffLinesCapsTruncate(t *testing.T) {
	many := make([]string, 300)
	for i := range many {
		many[i] = fmt.Sprintf("l%d", i)
	}
	lines, added, _, trunc := diffLines(nil, many)
	if len(lines) != maxDiffLines || added != 300 || !trunc {
		t.Errorf("line cap: %d lines, added %d, trunc %v", len(lines), added, trunc)
	}

	big := make([]string, 100)
	for i := range big {
		big[i] = fmt.Sprintf("%03d", i) + strings.Repeat("x", 230)
	}
	lines, _, _, trunc = diffLines(nil, big)
	text := 0
	for _, l := range lines {
		text += len(l.Text)
	}
	if text > maxDiffBytes || !trunc {
		t.Errorf("text cap: %d bytes, trunc %v", text, trunc)
	}

	esc := make([]string, 150)
	for i := range esc {
		esc[i] = fmt.Sprintf("%03d", i) + strings.Repeat("<>&\"\\\t", 30)
	}
	lines, _, _, trunc = diffLines(nil, esc)
	enc, _ := json.Marshal(lines)
	if len(enc) > maxDiffJSONBytes || !trunc {
		t.Errorf("json cap: %d bytes, trunc %v", len(enc), trunc)
	}
}

func TestDiffLinesLargeMiddleFallsBack(t *testing.T) {
	a, b := make([]string, 600), make([]string, 600)
	for i := range a {
		a[i] = fmt.Sprintf("a%d", i)
		b[i] = fmt.Sprintf("b%d", i)
	}
	a = append([]string{"head"}, append(a, "tail")...)
	b = append([]string{"head"}, append(b, "tail")...)
	ops := editScript(a, b)
	if ops[0].op != ' ' || ops[len(ops)-1].op != ' ' {
		t.Error("common prefix/suffix not kept")
	}
	// All removals come before all additions.
	for i := 1; i <= 600; i++ {
		if ops[i].op != '-' || ops[600+i].op != '+' {
			t.Fatalf("op %d: %c", i, ops[i].op)
		}
	}
	_, added, removed, trunc := diffLines(a, b)
	if added != 600 || removed != 600 || !trunc {
		t.Errorf("added %d removed %d trunc %v", added, removed, trunc)
	}
}

func TestBuildDiffWithheldOnShadowStyleContent(t *testing.T) {
	prev := &baselineFile{SHA256: "old", Lines: []string{"a"}, Known: true}
	d, next := buildDiff("/etc/cron.d/x", []byte("a\nroot:$6$abc$def:1:0\n"), "new", prev, true)
	if d == nil || d.Status != DiffWithheld || len(d.Lines) != 0 {
		t.Fatalf("diff %+v", d)
	}
	if next.Known || len(next.Lines) != 0 || next.SHA256 != "new" {
		t.Errorf("baseline kept lines: %+v", next)
	}
}

func TestBuildDiffBinaryAndTooLarge(t *testing.T) {
	prev := &baselineFile{SHA256: "old", Lines: []string{"a"}, Known: true}
	for name, content := range map[string][]byte{"nul": []byte("a\x00b"), "utf8": {0xff, 0xfe}} {
		d, next := buildDiff("/etc/cron.d/x", content, "new", prev, true)
		if d == nil || d.Status != DiffBinary || next.Known {
			t.Errorf("%s: %+v %+v", name, d, next)
		}
	}
	d, next := buildDiff("/etc/cron.d/x", nil, "new", prev, true)
	if d == nil || d.Status != DiffTooLarge || len(d.Lines) != 0 || next.Known {
		t.Errorf("too large: %+v %+v", d, next)
	}
}

func TestBuildDiffNewFileFromEmpty(t *testing.T) {
	d, next := buildDiff("/etc/cron.d/new", []byte("* * * * * root /x\n"), "s1", nil, true)
	if d == nil || d.Status != DiffOK || d.FromSHA256 != "" || d.Added != 1 || d.Removed != 0 || len(d.Lines) != 1 || d.Lines[0].Op != "+" {
		t.Fatalf("diff %+v", d)
	}
	if !next.Known || next.SHA256 != "s1" {
		t.Errorf("baseline %+v", next)
	}
	// An empty new file still reports a (lineless) ok diff.
	d, _ = buildDiff("/etc/cron.d/empty", []byte{}, "s2", nil, true)
	if d == nil || d.Status != DiffOK || len(d.Lines) != 0 {
		t.Errorf("empty file: %+v", d)
	}
}

func TestBuildDiffHiddenOnly(t *testing.T) {
	_, base := buildDiff("/etc/cron.d/x", []byte("DB_PASSWORD=one\n"), "s1", nil, false)
	d, _ := buildDiff("/etc/cron.d/x", []byte("DB_PASSWORD=two\n"), "s2", &base, true)
	if d == nil || d.Status != DiffHiddenOnly || len(d.Lines) != 0 || d.FromSHA256 != "s1" {
		t.Errorf("diff %+v", d)
	}
}

func TestNoDiffWhenPreviousContentUnknown(t *testing.T) {
	content := []byte(strings.Repeat("x\n", 10))
	// A withheld, too_large or line-cap overflow entry is sha-only.
	for _, prevContent := range [][]byte{[]byte("root:$6$a$b\n"), nil} {
		_, prev := buildDiff("/etc/cron.d/x", prevContent, "s0", nil, false)
		if prev.Known {
			t.Fatalf("sha-only entry kept lines: %+v", prev)
		}
		d, next := buildDiff("/etc/cron.d/x", content, "s1", &prev, true)
		if d != nil {
			t.Errorf("diff %+v", d)
		}
		if !next.Known {
			t.Error("new content not kept")
		}
	}
	overflow := baselineFile{SHA256: "s0"}
	if d, _ := buildDiff("/etc/cron.d/x", content, "s1", &overflow, true); d != nil {
		t.Errorf("overflow: diff %+v", d)
	}
}

func TestBaselineStoresShaForAllAllowlisted(t *testing.T) {
	var jobs []diffJob
	for i := range 150 {
		p := fmt.Sprintf("/etc/cron.d/f%03d", i)
		jobs = append(jobs, diffJob{path: p, content: []byte("a\n"), sha: "s"})
	}
	diffs, next := runDiffs(jobs, nil, &diffBaseline{})
	if len(diffs) != 0 {
		t.Errorf("seeding sent %d diffs", len(diffs))
	}
	withLines := 0
	for _, e := range next.Files {
		if e.Known {
			withLines++
		}
	}
	if len(next.Files) != 150 || withLines != maxBaselineLineFiles || next.Version != 1 {
		t.Errorf("files %d, with lines %d, version %d", len(next.Files), withLines, next.Version)
	}
	if !next.Files["/etc/cron.d/f099"].Known || next.Files["/etc/cron.d/f100"].Known {
		t.Error("lines not kept for the first 100 paths in order")
	}
	diffs, again := runDiffs(jobs, nil, next)
	if len(diffs) != 0 || len(again.Files) != 150 {
		t.Errorf("second tick: %d diffs", len(diffs))
	}
	// A vanished path is dropped from the next baseline.
	_, after := runDiffs(jobs[1:], nil, again)
	if _, ok := after.Files["/etc/cron.d/f000"]; ok {
		t.Error("vanished path kept")
	}
}

func TestDiffPerReportCapTooMany(t *testing.T) {
	seeded := &diffBaseline{Version: 1, Files: map[string]baselineFile{}}
	var jobs []diffJob
	for i := range 30 {
		jobs = append(jobs, diffJob{path: fmt.Sprintf("/etc/cron.d/f%02d", i), content: []byte("x\n"), sha: "s"})
	}
	diffs, _ := runDiffs(jobs, nil, seeded)
	ok, many := 0, 0
	for _, d := range diffs {
		switch d.Status {
		case DiffOK:
			ok++
		case DiffTooMany:
			many++
			if len(d.Lines) != 0 {
				t.Error("too_many carries lines")
			}
		}
	}
	if ok != maxDiffsPerReport || many != 10 {
		t.Errorf("count cap: ok %d too_many %d", ok, many)
	}

	// The byte cap: big diffs fill 128 KiB before 20 are sent.
	body := strings.Repeat(strings.Repeat("<", 200)+"\n", 60)
	jobs = jobs[:0]
	for i := range 19 {
		jobs = append(jobs, diffJob{path: fmt.Sprintf("/etc/cron.d/b%02d", i), content: []byte(body), sha: "s"})
	}
	diffs, _ = runDiffs(jobs, nil, seeded)
	total, many := 0, 0
	for _, d := range diffs {
		enc, _ := json.Marshal(d)
		total += len(enc)
		if d.Status == DiffTooMany {
			many++
		}
	}
	if total > maxDiffReportBytes || many == 0 {
		t.Errorf("byte cap: %d bytes, %d too_many", total, many)
	}
}

// A watched file that could not be read for one tick keeps its baseline,
// so the next good read of unchanged content sends nothing.
func TestRunDiffsKeepsBaselineForUnreadPath(t *testing.T) {
	jobs := []diffJob{
		{path: "/etc/cron.d/a", content: []byte("a\n"), sha: "sa"},
		{path: "/etc/pam.d/sshd", content: []byte("auth required pam_unix.so\n"), sha: "sp"},
	}
	_, base := runDiffs(jobs, nil, &diffBaseline{})
	_, base = runDiffs(jobs, nil, base)
	_, afterFail := runDiffs(jobs[:1], []string{"/etc/pam.d/sshd"}, base)
	e, ok := afterFail.Files["/etc/pam.d/sshd"]
	if !ok || e.SHA256 != "sp" || !e.Known {
		t.Fatalf("unread path dropped from baseline: %+v", afterFail.Files)
	}
	diffs, _ := runDiffs(jobs, nil, afterFail)
	if d := diffs["/etc/pam.d/sshd"]; d != nil {
		t.Fatalf("unchanged file diffed from empty after a failed read: %+v", d)
	}
	// A path that is no longer watched is still dropped.
	_, gone := runDiffs(jobs[:1], nil, base)
	if _, ok := gone.Files["/etc/pam.d/sshd"]; ok {
		t.Error("unwatched path kept")
	}
}

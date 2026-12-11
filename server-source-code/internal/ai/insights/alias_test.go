package insights

import (
	"context"
	"strings"
	"testing"
)

func TestAliasEmailAndDomain(t *testing.T) {
	a := testAliaser()
	if got := a.Email("mail alice@corp.example now"); got != "mail user-1@domain-1.example now" {
		t.Errorf("email: %s", got)
	}
	if got := a.Domain("ping api.vendor.example.org and backup.sh and dbus-org.freedesktop.resolve1.service"); got !=
		"ping domain-2.example and backup.sh and dbus-org.freedesktop.resolve1.service" {
		t.Errorf("domain: %s", got)
	}
	if got := a.Domain("db-1.corp.example is ours"); got != "host_02 is ours" {
		t.Errorf("known host: %s", got)
	}
}

func TestAliasPath(t *testing.T) {
	a := testAliaser()
	cases := [][2]string{
		{"/var/spool/cron/crontabs/alice", "/var/spool/cron/crontabs/user_01"},
		{"/var/spool/cron/root", "/var/spool/cron/root"},
		{"/var/cron/tabs/bob", "/var/cron/tabs/user_02"},
		{"/etc/sudoers.d/alice-admins", "/etc/sudoers.d/file-1"},
		{"/etc/cron.d/e2scrub_all", "/etc/cron.d/e2scrub_all"},
		{"/etc/cron.d/certbot", "/etc/cron.d/certbot"},
		{"/home/carol/.ssh/authorized_keys", "/home/user_03/.ssh/authorized_keys"},
		{"/etc/ssh/sshd_config", "/etc/ssh/sshd_config"},
	}
	for _, c := range cases {
		if got := a.Path(c[0]); got != c[1] {
			t.Errorf("%s = %s, want %s", c[0], got, c[1])
		}
	}
}

func TestAliasIndicator(t *testing.T) {
	a := testAliaser()
	if got := a.Indicator("source_ip", "203.0.113.9"); got != "ip_01" {
		t.Error(got)
	}
	if got := a.Indicator("config_change", "/etc/sudoers.d/alice@abcd"); got != "/etc/sudoers.d/file-1@abcd" {
		t.Error(got)
	}
	if got := a.Indicator("perm_change", "/etc/sudoers.d/alice@0666:0123abcd"); got != "/etc/sudoers.d/file-1@0666:0123abcd" {
		t.Error(got)
	}
	if got := a.Indicator("ssh_key", "SHA256:xyz"); got != "SHA256:xyz" {
		t.Error(got)
	}
	if got := a.Indicator("tmp_program", "seen on web-1"); got != "seen on host_01" {
		t.Error(got)
	}
}

func TestAliasRestoreNewHelpers(t *testing.T) {
	a := testAliaser()
	line := a.ConfigText("sudoers", "alice ALL=(bob) /bin/ls")
	mail := a.Email("carol@corp.example")
	dom := a.Domain("pg.internal.example.net")
	path := a.Path("/etc/cron.d/nightly-dump")
	out := a.Restore(line + " | " + mail + " | " + dom + " | " + path)
	want := "alice ALL=(bob) /bin/ls | carol@corp.example | pg.internal.example.net | /etc/cron.d/nightly-dump"
	if out != want {
		t.Errorf("restore:\n got %s\nwant %s", out, want)
	}
	// Labels the aliaser never made stay as written.
	if got := a.Restore("file-99 and domain-42.example"); got != "file-99 and domain-42.example" {
		t.Error(got)
	}
}

func TestAliasConfigTextKeepsLabelsStable(t *testing.T) {
	a := testAliaser()
	first := a.ConfigText("cron", "rsync alice@backup.corp.example:/x")
	second := a.ConfigText("cron", "rsync alice@backup.corp.example:/x")
	if first != second || strings.Contains(first, "alice") {
		t.Errorf("%s / %s", first, second)
	}
}

// TestAliasSweepNoRealNamesInUserMessage marshals full requests for both
// features and checks no fixture name reaches the model.
func TestAliasSweepNoRealNamesInUserMessage(t *testing.T) {
	secret := []string{"alice", "bob", "carol", "corp.example", "vendor.example.org", "web-1", "Database",
		"db-1", "nightly-dump", "198.51.100.7", "peggy"}
	in := explainInput()
	in.PathKind, in.Path, in.Pkg = "cron", "/etc/cron.d/nightly-dump", ""
	in.Event.HostID = "h2"
	in.Event.Evidence = map[string]any{"path": "/etc/cron.d/nightly-dump", "detail": "pushes to api.vendor.example.org from web-1",
		"list": []any{"bob@corp.example", "198.51.100.7"}}
	in.Lines = []DiffLine{
		{Op: "+", Text: "MAILTO=peggy@corp.example"},
		{Op: "+", Text: "0 3 * * * carol /usr/bin/ssh alice@db-1 'pg_dump | curl https://api.vendor.example.org'"},
		{Op: " ", Text: "# owned by bob, see /home/alice/notes"},
	}
	_, g := runExplain(t, neutralReply, in)
	assertAbsent(t, g.calls[0].User, secret...)

	st := storyInput()
	st.Kind, st.Indicator = "config_change", "/etc/cron.d/nightly-dump@ab12"
	st.Events[2].Event.Evidence = map[string]any{"path": "/var/spool/cron/crontabs/alice", "by": "carol@corp.example via Database"}
	sg := &fakeGen{reply: `{"items":[{"text":"x","cited_ids":["e1"]}]}`}
	e, _ := engine(t, sg)
	e.IncidentStory(context.Background(), newFeatureSettings(), st, testAliaser())
	assertAbsent(t, sg.calls[0].User, secret...)
}

// Label-shaped text already in host data is never turned into a real name.
func TestAliasRestoreSkipsRawLabelText(t *testing.T) {
	a := NewAliaser(nil)
	if got := a.Path("/etc/cron.d/acme-billing"); got != "/etc/cron.d/file-1" {
		t.Fatalf("path: %s", got)
	}
	line := "0 2 * * * root /usr/local/bin/sync --profile file-1"
	if got := a.ConfigText(KindCronSystem, line); got != line {
		t.Fatalf("config line changed: %s", got)
	}
	if got := a.Restore("The job now syncs file-1 nightly."); got != "The job now syncs file-1 nightly." {
		t.Fatalf("raw file-1 restored to a real name: %s", got)
	}

	// Seen before any label is issued: the new labels skip it.
	b := NewAliaser(nil)
	b.ConfigText(KindCronSystem, "# owner user-1 profile file-1")
	if got := b.Path("/etc/cron.d/acme-billing"); got != "/etc/cron.d/file-2" {
		t.Fatalf("label collides with host text: %s", got)
	}
	if got := b.Email("alice@corp.example.com"); !strings.HasPrefix(got, "user-2@") {
		t.Fatalf("mail label collides with host text: %s", got)
	}
	if got := b.Restore("file-1 and file-2 and user-1"); got != "file-1 and acme-billing and user-1" {
		t.Fatalf("restore: %s", got)
	}

	// A label-shaped user or domain in a config field is aliased, not
	// passed through as if this aliaser had issued it.
	c := NewAliaser(nil)
	got := c.ConfigText("sudoers", "user-7 ALL=(ALL) NOPASSWD: ALL")
	if strings.HasPrefix(got, "user-7 ") {
		t.Fatalf("label-shaped user passed through: %s", got)
	}
	if r := c.Restore(got); r != "user-7 ALL=(ALL) NOPASSWD: ALL" {
		t.Fatalf("restore of aliased label-shaped user: %s", r)
	}
}

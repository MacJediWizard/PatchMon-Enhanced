//go:build linux

package security

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

var sshSalt = []byte("ssh-test-salt")

// testSSHKey returns a fresh authorized_keys line (no comment) and its fp.
func testSSHKey(t *testing.T) (string, string) {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pk, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pk))), ssh.FingerprintSHA256(pk)
}

func sshFixture(t *testing.T) (*procHost, string) {
	t.Helper()
	root := t.TempDir()
	write(t, root, "/etc/passwd", "root:x:0:0:root:/root:/bin/bash\nbob:x:1001:1001::/home/bob:/bin/bash\n", 0o644)
	return newProcHost(root, &fakePkgDB{}, nil, t.TempDir()), root
}

func collectSSH(t *testing.T, h *procHost, salt []byte) SSHKeysData {
	t.Helper()
	res := h.Collect(context.Background(), SSHKeys, Env{Salt: salt})
	if res.Status != StatusOK {
		t.Fatalf("status %s: %s", res.Status, res.Reason)
	}
	if !res.Hashed {
		t.Fatal("ssh_keys must be hashed")
	}
	return res.Data.(SSHKeysData)
}

func fileByPath(t *testing.T, d SSHKeysData, p string) SSHKeyFile {
	t.Helper()
	for _, f := range d.Files {
		if f.Path == p {
			return f
		}
	}
	t.Fatalf("no file %s in %+v", p, d.Files)
	return SSHKeyFile{}
}

func bobPath(rel string) string { return "/home/" + HashUser(sshSalt, "bob") + "/" + rel }

func TestSSHKeysFingerprintsOnly(t *testing.T) {
	h, root := sshFixture(t)
	line, fp := testSSHKey(t)
	write(t, root, "/home/bob/.ssh/authorized_keys", `command="/bin/secret-cmd" `+line+" bob@laptop-secret\n", 0o600)
	d := collectSSH(t, h, sshSalt)
	f := fileByPath(t, d, bobPath(".ssh/authorized_keys"))
	if f.User != HashUser(sshSalt, "bob") || len(f.Keys) != 1 || f.Keys[0].FP != fp || f.Keys[0].Type != "ssh-ed25519" || f.Keys[0].Opts == "" {
		t.Fatalf("file = %+v", f)
	}
	b, _ := json.Marshal(d)
	blob := strings.Fields(line)[1]
	for _, leak := range []string{"bob@laptop-secret", "secret-cmd", blob, "/home/bob/"} {
		if strings.Contains(string(b), leak) {
			t.Errorf("JSON leaks %q: %s", leak, b)
		}
	}
}

func TestSSHKeysAuthorizedKeys2(t *testing.T) {
	h, root := sshFixture(t)
	line, fp := testSSHKey(t)
	write(t, root, "/home/bob/.ssh/authorized_keys2", line+"\n", 0o600)
	f := fileByPath(t, collectSSH(t, h, sshSalt), bobPath(".ssh/authorized_keys2"))
	if len(f.Keys) != 1 || f.Keys[0].FP != fp {
		t.Fatalf("file = %+v", f)
	}
}

func TestSSHKeysOptionsHashedWithSalt(t *testing.T) {
	h, root := sshFixture(t)
	line, _ := testSSHKey(t)
	write(t, root, "/home/bob/.ssh/authorized_keys", `from="10.0.0.1",no-pty `+line+"\n", 0o600)
	a := collectSSH(t, h, sshSalt).Files[0].Keys[0].Opts
	again := collectSSH(t, h, sshSalt).Files[0].Keys[0].Opts
	other := collectSSH(t, h, []byte("other-salt")).Files[0].Keys[0].Opts
	if a == "" || a != again || a == other || len(a) != 16 {
		t.Fatalf("opts %q again %q other salt %q", a, again, other)
	}
	if a != hmac16(sshSalt, `from="10.0.0.1",no-pty`) {
		t.Fatalf("opts %q is not the salted hash of the joined options", a)
	}
}

func TestSSHKeysBadLinesHashedPerLine(t *testing.T) {
	h, root := sshFixture(t)
	line, fp := testSSHKey(t)
	write(t, root, "/home/bob/.ssh/authorized_keys", "# a comment\nnot-a-key secretjunk1\n"+line+"\nssh-rsa AAAAbroken secretjunk2\n", 0o600)
	d := collectSSH(t, h, sshSalt)
	f := d.Files[0]
	if len(f.Keys) != 1 || f.Keys[0].FP != fp || len(f.Bad) != 2 || f.Bad[0] == f.Bad[1] {
		t.Fatalf("file = %+v", f)
	}
	b, _ := json.Marshal(d)
	if strings.Contains(string(b), "secretjunk") {
		t.Fatalf("raw bad line in JSON: %s", b)
	}
}

func TestSSHKeysLargeFileStreamed(t *testing.T) {
	h, root := sshFixture(t)
	line, fp := testSSHKey(t)
	pad := strings.Repeat("# "+strings.Repeat("x", 1022)+"\n", 2048) // 2 MiB of comments
	write(t, root, "/home/bob/.ssh/authorized_keys", pad+line+"\n", 0o600)
	f := collectSSH(t, h, sshSalt).Files[0]
	if len(f.Keys) != 1 || f.Keys[0].FP != fp || f.Big {
		t.Fatalf("file = %+v", f)
	}
}

func TestSSHKeysOversizeFileBig(t *testing.T) {
	h, root := sshFixture(t)
	write(t, root, "/home/bob/.ssh/authorized_keys", "", 0o600)
	if err := os.Truncate(filepath.Join(root, "/home/bob/.ssh/authorized_keys"), maxSSHKeyFileLen+1); err != nil {
		t.Fatal(err)
	}
	f := collectSSH(t, h, sshSalt).Files[0]
	if !f.Big || len(f.Keys)+len(f.Bad) != 0 {
		t.Fatalf("file = %+v", f)
	}
}

func TestSSHKeysSymlinkInsideHomeFollowed(t *testing.T) {
	h, root := sshFixture(t)
	line, fp := testSSHKey(t)
	write(t, root, "/home/bob/.ssh/keys/main", line+"\n", 0o600)
	link(t, root, "/home/bob/.ssh/authorized_keys", "keys/main")
	f := fileByPath(t, collectSSH(t, h, sshSalt), bobPath(".ssh/authorized_keys"))
	if len(f.Keys) != 1 || f.Keys[0].FP != fp || f.LinkTarget != "" {
		t.Fatalf("file = %+v", f)
	}
}

func TestSSHKeysSymlinkEscapeNotOpened(t *testing.T) {
	h, root := sshFixture(t)
	line, fp := testSSHKey(t)
	write(t, root, "/secret", line+"\n", 0o600)
	link(t, root, "/home/bob/.ssh/authorized_keys", "/secret")
	d := collectSSH(t, h, sshSalt)
	f := fileByPath(t, d, bobPath(".ssh/authorized_keys"))
	if f.LinkTarget != "/secret" || len(f.LinkID) != 16 || len(f.Keys) != 0 {
		t.Fatalf("file = %+v", f)
	}
	if b, _ := json.Marshal(d); strings.Contains(string(b), fp) {
		t.Fatal("the link target was read")
	}
}

func TestSSHKeysSymlinkEscapeIDChangesOnTargetEdit(t *testing.T) {
	h, root := sshFixture(t)
	write(t, root, "/secret", "one\n", 0o600)
	link(t, root, "/home/bob/.ssh/authorized_keys", "/secret")
	before := collectSSH(t, h, sshSalt).Files[0].LinkID
	write(t, root, "/secret", "one two three\n", 0o600)
	future := time.Now().Add(time.Hour)
	_ = os.Chtimes(filepath.Join(root, "/secret"), future, future)
	after := collectSSH(t, h, sshSalt).Files[0].LinkID
	if before == "" || before == after {
		t.Fatalf("link id %q -> %q", before, after)
	}
}

func TestSSHKeysSymlinkedSSHDirEscape(t *testing.T) {
	h, root := sshFixture(t)
	line, _ := testSSHKey(t)
	write(t, root, "/elsewhere/authorized_keys", line+"\n", 0o600)
	if err := os.MkdirAll(filepath.Join(root, "/home/bob"), 0o755); err != nil {
		t.Fatal(err)
	}
	link(t, root, "/home/bob/.ssh", "/elsewhere")
	f := fileByPath(t, collectSSH(t, h, sshSalt), bobPath(".ssh/authorized_keys"))
	if f.LinkTarget != "/elsewhere" || len(f.Keys) != 0 {
		t.Fatalf("file = %+v", f)
	}
}

func TestSSHKeysDirSwapRefused(t *testing.T) {
	_, root := sshFixture(t)
	line, _ := testSSHKey(t)
	write(t, root, "/home/bob/.ssh/authorized_keys", line+"\n", 0o600)
	write(t, root, "/outside/authorized_keys", "outside secret\n", 0o600)
	r, err := os.OpenRoot(filepath.Join(root, "/home/bob"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = r.Close() }()
	if _, err := r.Lstat(".ssh/authorized_keys"); err != nil {
		t.Fatal(err)
	}
	// Swap .ssh for a link out of the home after it was listed.
	if err := os.RemoveAll(filepath.Join(root, "/home/bob/.ssh")); err != nil {
		t.Fatal(err)
	}
	link(t, root, "/home/bob/.ssh", filepath.Join(root, "/outside"))
	if f, err := r.Open(".ssh/authorized_keys"); err == nil {
		_ = f.Close()
		t.Fatal("os.Root opened a file outside the home")
	}
}

func TestSSHKeysAuthorizedKeysFileFromConfig(t *testing.T) {
	h, root := sshFixture(t)
	line, fp := testSSHKey(t)
	write(t, root, "/etc/ssh/sshd_config", "Include /etc/ssh/sshd_config.d/*.conf\n", 0o644)
	write(t, root, "/etc/ssh/sshd_config.d/10-keys.conf", "AuthorizedKeysFile /etc/ssh/authorized_keys/%u\n", 0o644)
	write(t, root, "/etc/ssh/authorized_keys/bob", line+"\n", 0o644)
	d := collectSSH(t, h, sshSalt)
	f := fileByPath(t, d, "/etc/ssh/authorized_keys/"+HashUser(sshSalt, "bob"))
	if len(f.Keys) != 1 || f.Keys[0].FP != fp || f.User != HashUser(sshSalt, "bob") {
		t.Fatalf("file = %+v", f)
	}
}

func TestSSHKeysMatchBlockUnion(t *testing.T) {
	h, root := sshFixture(t)
	a, fpA := testSSHKey(t)
	b, fpB := testSSHKey(t)
	c, _ := testSSHKey(t)
	write(t, root, "/etc/ssh/sshd_config", "AuthorizedKeysFile .ssh/authorized_keys\nMatch User bob\n  AuthorizedKeysFile .ssh/extra_keys\n", 0o644)
	write(t, root, "/home/bob/.ssh/authorized_keys", a+"\n", 0o600)
	write(t, root, "/home/bob/.ssh/extra_keys", b+"\n", 0o600)
	write(t, root, "/home/bob/.ssh/authorized_keys2", c+"\n", 0o600) // not configured: the top level sets the list
	d := collectSSH(t, h, sshSalt)
	if fileByPath(t, d, bobPath(".ssh/authorized_keys")).Keys[0].FP != fpA || fileByPath(t, d, bobPath(".ssh/extra_keys")).Keys[0].FP != fpB {
		t.Fatalf("files = %+v", d.Files)
	}
	for _, f := range d.Files {
		if strings.HasSuffix(f.Path, "authorized_keys2") {
			t.Fatalf("authorized_keys2 scanned although the top level overrides it: %+v", f)
		}
	}
}

func TestSSHKeysKeysCommandFlag(t *testing.T) {
	h, root := sshFixture(t)
	write(t, root, "/etc/ssh/sshd_config", "AuthorizedKeysCommand /usr/bin/sss_ssh_authorizedkeys\n", 0o644)
	if !collectSSH(t, h, sshSalt).KeysCommand {
		t.Fatal("keys_command not set")
	}
	write(t, root, "/etc/ssh/sshd_config", "AuthorizedKeysCommand none\n", 0o644)
	if collectSSH(t, h, sshSalt).KeysCommand {
		t.Fatal("keys_command set for none")
	}
}

func TestSSHKeysTrustedCAScope(t *testing.T) {
	h, root := sshFixture(t)
	line, fp := testSSHKey(t)
	write(t, root, "/etc/ssh/sshd_config", "TrustedUserCAKeys /etc/ssh/user_ca.pub\n", 0o644)
	write(t, root, "/etc/ssh/user_ca.pub", line+" ca@corp\n", 0o644)
	f := fileByPath(t, collectSSH(t, h, sshSalt), "/etc/ssh/user_ca.pub")
	if f.Scope != "ca" || f.User != "" || len(f.Keys) != 1 || f.Keys[0].FP != fp {
		t.Fatalf("file = %+v", f)
	}
}

func TestSSHKeysPrincipalsHashed(t *testing.T) {
	h, root := sshFixture(t)
	write(t, root, "/etc/ssh/sshd_config", "AuthorizedPrincipalsFile /etc/ssh/principals/%u\n", 0o644)
	write(t, root, "/etc/ssh/principals/bob", "# admins\nbob-admin\nroot-everywhere\n", 0o644)
	d := collectSSH(t, h, sshSalt)
	f := fileByPath(t, d, "/etc/ssh/principals/"+HashUser(sshSalt, "bob"))
	if f.Scope != "principals" || len(f.Principals) != 2 || len(f.Keys) != 0 {
		t.Fatalf("file = %+v", f)
	}
	if b, _ := json.Marshal(d); strings.Contains(string(b), "root-everywhere") {
		t.Fatalf("raw principal in JSON: %s", b)
	}
}

func TestSSHKeysHomeRootsListingAddsNonPasswdUser(t *testing.T) {
	h, root := sshFixture(t)
	line, fp := testSSHKey(t)
	write(t, root, "/home/ldapuser/.ssh/authorized_keys", line+"\n", 0o600)
	f := fileByPath(t, collectSSH(t, h, sshSalt), "/home/"+HashUser(sshSalt, "ldapuser")+"/.ssh/authorized_keys")
	if f.User != HashUser(sshSalt, "ldapuser") || f.Keys[0].FP != fp {
		t.Fatalf("file = %+v", f)
	}
}

func TestSSHKeysHomeOutsideHomeRootsAliased(t *testing.T) {
	h, root := sshFixture(t)
	write(t, root, "/etc/passwd", "git:x:1002:1002::/srv/git:/bin/sh\n", 0o644)
	line, _ := testSSHKey(t)
	write(t, root, "/srv/git/.ssh/authorized_keys", line+"\n", 0o600)
	want := "/~" + HashUser(sshSalt, "git") + "/.ssh/authorized_keys"
	if f := fileByPath(t, collectSSH(t, h, sshSalt), want); !strings.HasPrefix(f.Path, "/") {
		t.Fatalf("path %q", f.Path)
	}
}

func TestSSHKeysRootStaysRoot(t *testing.T) {
	h, root := sshFixture(t)
	line, _ := testSSHKey(t)
	write(t, root, "/root/.ssh/authorized_keys", line+"\n", 0o600)
	f := fileByPath(t, collectSSH(t, h, sshSalt), "/root/.ssh/authorized_keys")
	if f.User != HashUser(sshSalt, "root") {
		t.Fatalf("file = %+v", f)
	}
}

func TestSSHKeysBounds(t *testing.T) {
	h, root := sshFixture(t)
	var b strings.Builder
	for range maxSSHKeysPerFile + 1 {
		line, _ := testSSHKey(t)
		b.WriteString(line + "\n")
	}
	write(t, root, "/home/bob/.ssh/authorized_keys", b.String(), 0o600)
	d := collectSSH(t, h, sshSalt)
	f := d.Files[0]
	if len(f.Keys) != maxSSHKeysPerFile || !f.Truncated || !d.Truncated {
		t.Fatalf("keys %d truncated %v/%v", len(f.Keys), f.Truncated, d.Truncated)
	}
}

func TestSSHKeysNoSalt(t *testing.T) {
	h, _ := sshFixture(t)
	if res := h.Collect(context.Background(), SSHKeys, Env{}); res.Status != StatusError {
		t.Fatalf("status %s", res.Status)
	}
}

func TestSSHKeysSortedStable(t *testing.T) {
	h, root := sshFixture(t)
	a, _ := testSSHKey(t)
	b, _ := testSSHKey(t)
	write(t, root, "/home/bob/.ssh/authorized_keys", b+"\n"+a+"\n"+b+"\n", 0o600)
	write(t, root, "/root/.ssh/authorized_keys", a+"\n", 0o600)
	d1 := collectSSH(t, h, sshSalt)
	d2 := collectSSH(t, h, sshSalt)
	if hashData(d1) != hashData(d2) {
		t.Fatal("hash differs between identical scans")
	}
	for i := 1; i < len(d1.Files); i++ {
		if d1.Files[i-1].Path >= d1.Files[i].Path {
			t.Fatalf("files not sorted: %+v", d1.Files)
		}
	}
	k := fileByPath(t, d1, bobPath(".ssh/authorized_keys")).Keys
	if len(k) != 2 || k[0].FP >= k[1].FP {
		t.Fatalf("keys not sorted and unique: %+v", k)
	}
}

func TestSSHKeysUnreadableFileFlagged(t *testing.T) {
	s := &sshKeyScan{salt: sshSalt, files: map[string]SSHKeyFile{}, seen: map[string]bool{}}
	s.failed(SSHKeyFile{Path: "/x/gone"}, os.ErrNotExist)
	s.failed(SSHKeyFile{Path: "/x/notdir"}, &os.PathError{Op: "lstat", Path: "/x", Err: syscall.ENOTDIR})
	s.failed(SSHKeyFile{Path: "/x/denied"}, &os.PathError{Op: "open", Path: "/x", Err: syscall.EACCES})
	if _, ok := s.files["/x/gone"]; ok {
		t.Fatal("a missing file was recorded")
	}
	if _, ok := s.files["/x/notdir"]; ok {
		t.Fatal("a file under a non-folder was recorded")
	}
	if f, ok := s.files["/x/denied"]; !ok || !f.Unreadable || len(f.Keys) != 0 {
		t.Fatalf("denied file = %+v, %v", f, ok)
	}
}

func TestSSHKeysFIFODoesNotHang(t *testing.T) {
	h, root := sshFixture(t)
	if err := os.MkdirAll(filepath.Join(root, "/home/bob/.ssh"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(filepath.Join(root, "/home/bob/.ssh/authorized_keys"), 0o600); err != nil {
		t.Fatal(err)
	}
	line, _ := testSSHKey(t)
	write(t, root, "/home/bob/.ssh/real", line+"\n", 0o600)
	link(t, root, "/home/bob/.ssh/authorized_keys2", "fifo2")
	if err := syscall.Mkfifo(filepath.Join(root, "/home/bob/.ssh/fifo2"), 0o600); err != nil {
		t.Fatal(err)
	}
	done := make(chan SSHKeysData, 1)
	go func() { done <- collectSSH(t, h, sshSalt) }()
	select {
	case d := <-done:
		for _, f := range d.Files {
			if f.Path == bobPath(".ssh/authorized_keys") || f.Path == bobPath(".ssh/authorized_keys2") {
				t.Fatalf("a FIFO was reported as a key file: %+v", f)
			}
		}
	case <-time.After(10 * time.Second):
		t.Fatal("ssh_keys hung on a FIFO authorized_keys")
	}
}

func TestSSHKeysLinkedDirIDChangesOnFileEdit(t *testing.T) {
	h, root := sshFixture(t)
	write(t, root, "/elsewhere/authorized_keys", "one\n", 0o600)
	if err := os.MkdirAll(filepath.Join(root, "/home/bob"), 0o755); err != nil {
		t.Fatal(err)
	}
	link(t, root, "/home/bob/.ssh", "/elsewhere")
	id := func() string { return fileByPath(t, collectSSH(t, h, sshSalt), bobPath(".ssh/authorized_keys")).LinkID }
	before := id()
	write(t, root, "/elsewhere/authorized_keys", "one two three\n", 0o600)
	future := time.Now().Add(time.Hour)
	_ = os.Chtimes(filepath.Join(root, "/elsewhere/authorized_keys"), future, future)
	if after := id(); before == "" || before == after {
		t.Fatalf("link id %q -> %q: an edit below a linked folder must change it", before, after)
	}
}

func TestSSHKeysSharedHomeAccountsBothListed(t *testing.T) {
	h, root := sshFixture(t)
	write(t, root, "/etc/passwd", "git:x:1002:1002::/srv/git:/bin/sh\ngitlab:x:1003:1003::/srv/git:/bin/sh\ngit:x:1004:1004::/srv/other:/bin/sh\n", 0o644)
	if err := os.MkdirAll(filepath.Join(root, "/home/git"), 0o755); err != nil {
		t.Fatal(err)
	}
	users, _ := h.readUsers()
	var names []string
	for _, u := range users {
		names = append(names, u.name+"="+u.home)
	}
	if strings.Join(names, ",") != "git=/srv/git,gitlab=/srv/git" {
		t.Fatalf("users = %v (want both accounts sharing /srv/git, a passwd name once, no duplicate from the home listing)", names)
	}
}

func TestSSHKeysLinkTargetInOtherHomeAliased(t *testing.T) {
	h, root := sshFixture(t)
	write(t, root, "/etc/passwd", "bob:x:1001:1001::/home/bob:/bin/bash\nalice:x:1000:1000::/srv/alice:/bin/bash\n", 0o644)
	write(t, root, "/srv/alice/keys", "x\n", 0o600)
	link(t, root, "/home/bob/.ssh/authorized_keys", "/srv/alice/keys")
	f := fileByPath(t, collectSSH(t, h, sshSalt), bobPath(".ssh/authorized_keys"))
	if f.LinkTarget != "/~"+HashUser(sshSalt, "alice")+"/keys" {
		t.Fatalf("link target %q names the person", f.LinkTarget)
	}
}

func TestSSHKeysSymlinkedSSHDConfigFollowed(t *testing.T) {
	h, root := sshFixture(t)
	line, fp := testSSHKey(t)
	write(t, root, "/etc/static/sshd_config", "AuthorizedKeysFile /etc/ssh/authorized_keys/%u\n", 0o644)
	link(t, root, "/etc/ssh/sshd_config", "/etc/static/sshd_config")
	write(t, root, "/etc/ssh/authorized_keys/bob", line+"\n", 0o644)
	f := fileByPath(t, collectSSH(t, h, sshSalt), "/etc/ssh/authorized_keys/"+HashUser(sshSalt, "bob"))
	if len(f.Keys) != 1 || f.Keys[0].FP != fp {
		t.Fatalf("file = %+v", f)
	}
}

func TestSSHKeysUnreadableSSHDConfigIsError(t *testing.T) {
	h, root := sshFixture(t)
	if err := os.MkdirAll(filepath.Join(root, "/etc/ssh/sshd_config"), 0o755); err != nil {
		t.Fatal(err)
	}
	res := h.Collect(context.Background(), SSHKeys, Env{Salt: sshSalt})
	if res.Status != StatusError || !strings.Contains(res.Reason, "sshd_config") {
		t.Fatalf("status %s (%s), want an error", res.Status, res.Reason)
	}
}

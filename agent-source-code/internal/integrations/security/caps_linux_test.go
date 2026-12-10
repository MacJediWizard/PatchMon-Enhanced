//go:build linux

package security

import (
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

func TestSetuidFileCapsCandidate(t *testing.T) {
	root := t.TempDir()
	write(t, root, "/usr/bin/ping", "ping", 0o755)
	write(t, root, "/usr/bin/plain", "plain", 0o755)
	blob := capBlob(0x02000001, 1<<13, 0, 0, 0, nil)
	if err := unix.Setxattr(filepath.Join(root, "/usr/bin/ping"), "security.capability", blob, 0); err != nil {
		t.Skipf("cannot set file capabilities here: %v", err)
	}
	d := collectSetuid(t, newProcHost(root, &fakePkgDB{}, nil, ""))
	if len(d.Files) != 1 {
		t.Fatalf("files = %+v", d.Files)
	}
	f := d.Files[0]
	if f.Path != "/usr/bin/ping" || f.Caps != "cap_net_raw+ep" || !f.Priv || f.Mode != "0755" {
		t.Fatalf("file = %+v", f)
	}
}

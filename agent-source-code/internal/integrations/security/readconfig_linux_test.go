//go:build linux

package security

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// readConfig must take the hash and the metadata from one open file, and
// re-check an extra path after the open, so a file swapped between the match
// and the read is skipped rather than followed.
func TestReadConfigRefusesSwappedFiles(t *testing.T) {
	root := fixtureRoot(t)
	realRoot, err := filepath.EvalSymlinks(root)
	if err != nil {
		t.Fatal(err)
	}
	h := newProcHost(root, nil, nil, "")
	write(t, root, "/opt/app/ok.conf", "k=v\n", 0o640)
	write(t, root, "/root/.ssh/id_rsa", "PRIVATE\n", 0o600)
	write(t, root, "/etc/shadow-copy", "x\n", 0o600)

	// A regular file is read, with mode from the open file.
	sum, content, fi, err := h.readConfig("/opt/app/ok.conf", true, realRoot, true)
	if err != nil || len(sum) != 64 || string(content) != "k=v\n" || fi.Mode().Perm() != 0o640 {
		t.Fatalf("ok.conf: sum %q content %q err %v", sum, content, err)
	}

	// A FIFO must neither block nor be read.
	if err := syscall.Mkfifo(filepath.Join(root, "/opt/app/fifo.conf"), 0o644); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		_, _, _, err := h.readConfig("/opt/app/fifo.conf", true, realRoot, false)
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil {
			t.Error("fifo read as a config")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("readConfig blocked on a FIFO")
	}

	// A final-component symlink is not followed, even to an allowed file.
	link(t, root, "/opt/app/link.conf", filepath.Join(root, "/etc/shadow-copy"))
	if _, _, _, err := h.readConfig("/opt/app/link.conf", true, realRoot, false); err == nil {
		t.Error("final symlink followed")
	}

	// A folder replaced by a link out of the allowed folders after the match:
	// the open succeeds (O_NOFOLLOW guards only the last part), the re-check
	// on the open file refuses it.
	link(t, root, "/srv/site", filepath.Join(root, "/root/.ssh"))
	if _, _, _, err := h.readConfig("/srv/site/id_rsa", true, realRoot, false); !errors.Is(err, errNotAllowed) {
		t.Errorf("folder link out of the allowed roots: err %v", err)
	}
	// A built-in path is not subject to the extra-path re-check.
	if _, _, _, err := h.readConfig("/etc/shadow-copy", false, "", false); err != nil {
		t.Errorf("built-in path: %v", err)
	}

	// Over the extra size cap.
	big := make([]byte, maxExtraFileSize+1)
	if err := os.WriteFile(filepath.Join(root, "/opt/app/big.conf"), big, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := h.readConfig("/opt/app/big.conf", true, realRoot, false); !errors.Is(err, errTooBig) {
		t.Errorf("big extra file: err %v", err)
	}
}

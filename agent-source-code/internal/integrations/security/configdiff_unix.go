//go:build linux || freebsd

package security

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/sirupsen/logrus"
	"golang.org/x/sys/unix"
)

var errNotRegular = errors.New("not a regular file")

// readCapped opens p once without following a final symlink, checks the open
// file is regular, and returns its sha256 and content. A file over
// maxDiffFileLen is hashed in full but its content is not kept (nil). The
// hash and the content come from the same open file, so a symlink swapped
// in after lstat cannot redirect the read.
func readCapped(p string) (sha string, content []byte, err error) {
	fd, err := unix.Open(p, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if err != nil {
		return "", nil, err
	}
	f := os.NewFile(uintptr(fd), p)
	defer func() { _ = f.Close() }()
	var st unix.Stat_t
	if err := unix.Fstat(int(f.Fd()), &st); err != nil {
		return "", nil, err
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG {
		return "", nil, errNotRegular
	}
	h := sha256.New()
	b, err := io.ReadAll(io.LimitReader(f, maxDiffFileLen+1))
	if err != nil {
		return "", nil, err
	}
	h.Write(b)
	if len(b) > maxDiffFileLen {
		if _, err := io.Copy(h, io.LimitReader(f, maxConfigLen)); err != nil {
			return "", nil, err
		}
		return hex.EncodeToString(h.Sum(nil)), nil, nil
	}
	if b == nil {
		b = []byte{}
	}
	return hex.EncodeToString(h.Sum(nil)), b, nil
}

func logWarn(msg string) { logrus.Warn(msg) }

// diffTracker holds one check's baseline in memory.
type diffTracker struct {
	file    string
	base    *diffBaseline // nil until loaded
	offSeen bool          // capture was off at some point: reseed when it turns on
}

// off records a tick with capture off. The saved baseline is removed as
// well as the one in memory, so a restart during the off period cannot load
// content from before it: the next tick with capture on reseeds silently.
func (t *diffTracker) off(h *procHost) {
	t.offSeen, t.base = true, nil
	if h.stateDir == "" {
		return
	}
	if err := os.Remove(filepath.Join(h.stateDir, t.file)); err != nil && !errors.Is(err, fs.ErrNotExist) {
		logWarn("security: could not remove the config diff baseline: " + err.Error())
	}
}

// current loads the baseline on first use and returns it. A missing or
// corrupt state file gives Version 0 (not seeded).
func (t *diffTracker) current(h *procHost) *diffBaseline {
	if t.offSeen {
		t.base, t.offSeen = &diffBaseline{}, false
	}
	if t.base == nil {
		t.base = &diffBaseline{}
		h.loadState(t.file, t.base)
		if t.base.Version != 1 || t.base.Files == nil {
			if t.base.Version != 0 {
				logWarn("security: config diff baseline is unreadable; reseeding")
			}
			t.base = &diffBaseline{}
		}
	}
	return t.base
}

// commitFunc saves next as t's baseline; the in-memory baseline advances
// only when the save worked.
func (t *diffTracker) commitFunc(h *procHost, next *diffBaseline) func() error {
	return func() error {
		h.mu.Lock()
		defer h.mu.Unlock()
		if err := h.saveState(t.file, next); err != nil {
			return err
		}
		t.base = next
		return nil
	}
}

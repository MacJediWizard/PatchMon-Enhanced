//go:build linux

package security

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"
)

// logHeadLen is how much of a log file's start identifies it.
const logHeadLen = 256

// logPos is where a log file read resumes. Path is the file's path on the
// host; the fields after it tell whether the file there is still the one
// Offset belongs to.
type logPos struct {
	Path  string `json:"path,omitempty"`
	Inode uint64 `json:"inode,omitempty"`
	// Born is the file's creation time in unix nanoseconds, or 0 when the
	// filesystem does not record it. With Head it tells a recreated file
	// that reuses the old inode apart from the original.
	Born   int64 `json:"born,omitempty"`
	Offset int64 `json:"offset,omitempty"`
	// Head is the sha256 of the file's first HeadLen bytes.
	HeadLen int64  `json:"head_len,omitempty"`
	Head    string `json:"head,omitempty"`
}

// loadState decodes the saved state file name into v. A missing or corrupt
// file leaves v unchanged.
func (h *procHost) loadState(name string, v any) {
	if h.stateDir == "" {
		return
	}
	if b, err := os.ReadFile(filepath.Join(h.stateDir, name)); err == nil {
		_ = json.Unmarshal(b, v) // a corrupt file just restarts from the end
	}
}

// saveState writes v to the state file name, readable only by the agent.
func (h *procHost) saveState(name string, v any) error {
	if h.stateDir == "" {
		return nil
	}
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	dst := filepath.Join(h.stateDir, name)
	tmp := dst + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return fmt.Errorf("save %s: %w", name, err)
	}
	if err := os.Rename(tmp, dst); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("save %s: %w", name, err)
	}
	return nil
}

// logEnd is the position at the current end of path.
func (h *procHost) logEnd(path string) (logPos, error) {
	id, err := statFile(h.path(path))
	if err != nil {
		return logPos{}, err
	}
	return h.logPosAt(path, id, id.size), nil
}

// logPosAt is the position off in path, fingerprinted with the file's head.
func (h *procHost) logPosAt(path string, id fileID, off int64) logPos {
	p := logPos{Path: path, Inode: id.ino, Born: id.born, Offset: off, HeadLen: min(off, logHeadLen)}
	p.Head = headSum(h.path(path), p.HeadLen)
	return p
}

// readLog reads complete lines from pos, spending at most budget bytes, and
// returns where to resume. After a rotation it finishes the old file (now
// <path>.1) before starting the new one; after a truncation, or when the file
// was replaced, it starts from the top. fn gets each line without its
// newline, the line's start offset in its file, and whether it came from the
// old file.
func (h *procHost) readLog(pos logPos, budget int64, fn func(line string, off int64, old bool)) (logPos, error) {
	id, err := statFile(h.path(pos.Path))
	if err != nil {
		return logPos{}, err
	}
	start := pos.Offset
	if !id.same(pos) || !headMatches(h.path(pos.Path), pos) {
		start = 0
		rotated := h.path(pos.Path + ".1")
		if rid, err := statFile(rotated); err == nil && rid.same(pos) && headMatches(rotated, pos) {
			n, done, err := readLines(rotated, pos.Offset, &budget, true, func(l string, off int64) { fn(l, off, true) })
			if err != nil {
				return logPos{}, err
			}
			if !done {
				// Out of budget inside the old file: resume there next time.
				next := pos
				next.Offset += n
				return next, nil
			}
		}
	} else if id.size < start {
		start = 0
	}
	n, _, err := readLines(h.path(pos.Path), start, &budget, false, func(l string, off int64) { fn(l, off, false) })
	if err != nil {
		return logPos{}, err
	}
	return h.logPosAt(pos.Path, id, start+n), nil
}

// headMatches reports whether path still starts with the bytes pos saw.
func headMatches(path string, pos logPos) bool {
	return headSum(path, pos.HeadLen) == pos.Head
}

// headSum is the hex sha256 of path's first n bytes, or "" when the file is
// shorter or unreadable (and n > 0).
func headSum(path string, n int64) string {
	if n <= 0 {
		return ""
	}
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer func() { _ = f.Close() }()
	b := make([]byte, n)
	if _, err := io.ReadFull(f, b); err != nil {
		return ""
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// readLines calls fn for each complete line from off, spending budget bytes.
// A trailing line without a newline is read only when whole is set (the file
// is finished, as after a rotation). It returns the bytes consumed and
// whether the file was read to its end.
func readLines(path string, off int64, budget *int64, whole bool, fn func(line string, off int64)) (int64, bool, error) {
	f, err := os.Open(path)
	if err != nil {
		return 0, false, err
	}
	defer func() { _ = f.Close() }()
	if _, err := f.Seek(off, io.SeekStart); err != nil {
		return 0, false, err
	}
	r := bufio.NewReaderSize(f, 64<<10)
	var n int64
	for *budget > 0 {
		line, err := r.ReadString('\n')
		if err != nil && !errors.Is(err, io.EOF) {
			return n, false, err
		}
		if errors.Is(err, io.EOF) {
			if whole && line != "" {
				fn(line, off+n)
				n += int64(len(line))
				*budget -= int64(len(line))
			}
			return n, true, nil
		}
		fn(line[:len(line)-1], off+n)
		n += int64(len(line))
		*budget -= int64(len(line))
	}
	return n, false, nil
}

// fileID identifies a file across reads.
type fileID struct {
	ino  uint64
	born int64 // creation time in unix nanoseconds; 0 when not recorded
	size int64
}

// same reports whether id is the file pos was saved from. A missing birth
// time on either side is not a mismatch.
func (id fileID) same(pos logPos) bool {
	return id.ino == pos.Inode && (id.born == 0 || pos.Born == 0 || id.born == pos.Born)
}

// statFile reads a file's inode, birth time and size with statx.
func statFile(path string) (fileID, error) {
	var st unix.Statx_t
	if err := unix.Statx(unix.AT_FDCWD, path, 0, unix.STATX_INO|unix.STATX_SIZE|unix.STATX_BTIME, &st); err != nil {
		return fileID{}, &os.PathError{Op: "statx", Path: path, Err: err}
	}
	id := fileID{ino: st.Ino, size: int64(st.Size)}
	if st.Mask&unix.STATX_BTIME != 0 {
		id.born = st.Btime.Sec*1e9 + int64(st.Btime.Nsec)
	}
	return id, nil
}

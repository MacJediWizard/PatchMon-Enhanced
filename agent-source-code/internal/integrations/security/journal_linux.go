//go:build linux

package security

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"time"
)

// journalTimeout bounds one journalctl run.
const journalTimeout = 60 * time.Second

// sshdMatches selects sshd's entries (sshd-session on OpenSSH 9.8+).
// journalctl ORs matches on the same field.
var sshdMatches = []string{"SYSLOG_IDENTIFIER=sshd", "SYSLOG_IDENTIFIER=sshd-session"}

// systemJournal runs journalctl.
type systemJournal struct{}

func (systemJournal) Available() bool {
	if _, err := exec.LookPath("journalctl"); err != nil {
		return false
	}
	for _, d := range []string{"/run/systemd/journal", "/var/log/journal"} {
		if fi, err := os.Stat(d); err == nil && fi.IsDir() {
			return true
		}
	}
	return false
}

func (systemJournal) Tail(ctx context.Context) (string, error) {
	cursor := ""
	err := runJournal(ctx, append([]string{"-n", "1"}, sshdMatches...), 1, func(e journalEntry) { cursor = e.cursor })
	return cursor, err
}

func (systemJournal) Read(ctx context.Context, cursor string, since int64, limit int, fn func(ident, pid, msg string)) (string, error) {
	args := slices.Clone(sshdMatches)
	switch {
	case cursor != "":
		args = append(args, "--after-cursor="+cursor)
	case since > 0:
		args = append(args, "--since=@"+strconv.FormatInt(since, 10))
	}
	last := ""
	err := runJournal(ctx, args, limit, func(e journalEntry) {
		fn(e.ident, e.pid, e.msg)
		last = e.cursor
	})
	return last, err
}

// runJournal streams up to limit JSON entries to fn, then stops journalctl.
func runJournal(ctx context.Context, args []string, limit int, fn func(journalEntry)) error {
	ctx, cancel := context.WithTimeout(ctx, journalTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, "journalctl", append([]string{"--no-pager", "-q", "-o", "json"}, args...)...)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("journalctl: %w", err)
	}
	sc := bufio.NewScanner(out)
	sc.Buffer(make([]byte, 64<<10), 4<<20)
	n := 0
	for n < limit && sc.Scan() {
		if e, ok := parseJournalEntry(sc.Bytes()); ok {
			fn(e)
			n++
		}
	}
	stopped := n >= limit
	if stopped {
		cancel() // enough for this report; the rest is read next time
	}
	scanErr := sc.Err()
	waitErr := cmd.Wait()
	switch {
	case stopped:
		return nil
	case scanErr != nil:
		return fmt.Errorf("journalctl: %w", scanErr)
	case waitErr != nil:
		var ee *exec.ExitError
		// journalctl exits 1 with no output when nothing matches.
		if errors.As(waitErr, &ee) && ee.ExitCode() == 1 && n == 0 && strings.TrimSpace(stderr.String()) == "" {
			return nil
		}
		return fmt.Errorf("journalctl: %w: %s", waitErr, strings.TrimSpace(cleanString(stderr.String())))
	}
	return nil
}

type journalEntry struct {
	ident, pid, msg, cursor string
}

// parseJournalEntry decodes one `journalctl -o json` line. MESSAGE is a byte
// array when it is not valid UTF-8.
func parseJournalEntry(b []byte) (journalEntry, bool) {
	var raw map[string]json.RawMessage
	if json.Unmarshal(b, &raw) != nil {
		return journalEntry{}, false
	}
	e := journalEntry{
		ident:  journalField(raw["SYSLOG_IDENTIFIER"]),
		pid:    journalField(raw["SYSLOG_PID"]),
		msg:    journalField(raw["MESSAGE"]),
		cursor: journalField(raw["__CURSOR"]),
	}
	if e.pid == "" {
		e.pid = journalField(raw["_PID"])
	}
	return e, e.cursor != ""
}

func journalField(v json.RawMessage) string {
	if len(v) == 0 {
		return ""
	}
	var s string
	if json.Unmarshal(v, &s) == nil {
		return s
	}
	var bs []byte
	var nums []int
	if json.Unmarshal(v, &nums) == nil {
		bs = make([]byte, 0, len(nums))
		for _, c := range nums {
			bs = append(bs, byte(c))
		}
		return string(bs)
	}
	return ""
}

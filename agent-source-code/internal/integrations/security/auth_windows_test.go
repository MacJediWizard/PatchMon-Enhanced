//go:build windows

package security

import (
	"context"
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
	"unicode/utf16"
	"unsafe"
)

// fakeEventLog serves logon events from memory.
type fakeEventLog struct {
	newest uint64
	events []logonEvent
	err    error
	reads  []uint64 // the "after" of each Read
}

func (f *fakeEventLog) Newest(context.Context) (uint64, error) { return f.newest, f.err }

func (f *fakeEventLog) Read(_ context.Context, after uint64, limit int, fn func(logonEvent)) (uint64, error) {
	f.reads = append(f.reads, after)
	last := after
	for _, e := range f.events {
		if e.Record <= after || limit == 0 {
			continue
		}
		fn(e)
		last = e.Record
		limit--
	}
	return last, f.err
}

func TestWinAuthTally(t *testing.T) {
	salt := []byte("salt")
	tl := newWinAuthTally(salt)
	for _, e := range []logonEvent{
		{ID: eventLogonFailed, User: "Administrator", IP: "203.0.113.9", LogonType: logonNetwork},
		{ID: eventLogonFailed, User: "admin", IP: "203.0.113.9", LogonType: logonRemoteDesk},
		{ID: eventLogonFailed, User: "bob", IP: "::ffff:203.0.113.9", LogonType: logonNetwork}, // same source
		{ID: eventLogonFailed, User: "carol", IP: "-", LogonType: 2},                           // console: totals only
		{ID: eventLogonOK, User: "alice", IP: "198.51.100.7", LogonType: logonRemoteDesk},
		{ID: eventLogonOK, User: "alice", IP: "198.51.100.7", LogonType: logonNetwork},
		// Not counted: service and interactive logons, computer accounts,
		// anonymous and local logons.
		{ID: eventLogonOK, User: "SYSTEM", IP: "-", LogonType: 5},
		{ID: eventLogonOK, User: "alice", IP: "198.51.100.7", LogonType: 2},
		{ID: eventLogonOK, User: "FILESRV$", IP: "10.0.0.2", LogonType: logonNetwork},
		{ID: eventLogonOK, User: "ANONYMOUS LOGON", IP: "10.0.0.3", LogonType: logonNetwork},
		{ID: eventLogonOK, User: "dave", IP: "127.0.0.1", LogonType: logonNetwork},
		{ID: eventLogonOK, User: "dave", IP: "::1", LogonType: logonNetwork},
		{ID: 4634, User: "erin", IP: "10.0.0.4"},
	} {
		tl.event(e)
	}
	got := tl.stats()
	sorted := func(names ...string) []string {
		var out []string
		for _, n := range names {
			out = append(out, HashUser(salt, n))
		}
		slices.Sort(out)
		return out
	}
	want := AuthStats{Failures: 4, Successes: 2, BySource: []AuthSource{
		{IP: "203.0.113.9", Failures: 3, Users: sorted("Administrator", "admin", "bob")},
		{IP: "198.51.100.7", Successes: 2, Users: sorted("alice")},
	}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got  %+v\nwant %+v", got, want)
	}
	for _, s := range got.BySource {
		for _, u := range s.Users {
			if !strings.HasPrefix(u, "user_") {
				t.Errorf("username sent unhashed: %q", u)
			}
		}
	}
}

func TestWinAuthPositions(t *testing.T) {
	dir := t.TempDir()
	log := &fakeEventLog{newest: 500}
	now := time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)
	a := &winAuth{log: log, stateDir: dir, now: func() time.Time { return now }}
	env := Env{Salt: []byte("s")}

	// First run: nothing is read, the newest record becomes the position.
	r := a.collect(context.Background(), env)
	if r.Status != StatusOK || len(log.reads) != 0 {
		t.Fatalf("first run: %s %q reads=%v", r.Status, r.Reason, log.reads)
	}
	if s := r.Data.(AuthStats); s.Failures != 0 || s.Successes != 0 || s.BySource == nil {
		t.Fatalf("first run data: %+v", s)
	}
	if err := r.Commit(); err != nil {
		t.Fatal(err)
	}
	if b, err := os.ReadFile(filepath.Join(dir, winAuthStateFile)); err != nil || !strings.Contains(string(b), `"record_id":500`) {
		t.Fatalf("saved position: %s %v", b, err)
	}

	// New events after 500 are counted; without Commit the next report
	// reads them again.
	log.events = []logonEvent{
		{ID: eventLogonFailed, Record: 501, User: "root", IP: "192.0.2.1", LogonType: logonNetwork},
		{ID: eventLogonFailed, Record: 502, User: "root", IP: "192.0.2.1", LogonType: logonNetwork},
	}
	log.newest = 510
	now = now.Add(5 * time.Minute)
	r = a.collect(context.Background(), env)
	if s := r.Data.(AuthStats); s.Failures != 2 {
		t.Fatalf("resume: %+v", s)
	}
	r = a.collect(context.Background(), env)
	if s := r.Data.(AuthStats); s.Failures != 2 || !reflect.DeepEqual(log.reads, []uint64{500, 500}) {
		t.Fatalf("uncommitted reread: %+v reads=%v", s, log.reads)
	}
	if err := r.Commit(); err != nil {
		t.Fatal(err)
	}

	// A new agent process resumes from the saved position.
	b := &winAuth{log: log, stateDir: dir, now: a.now}
	r = b.collect(context.Background(), env)
	if s := r.Data.(AuthStats); s.Failures != 0 || log.reads[len(log.reads)-1] != 502 {
		t.Fatalf("restart: %+v reads=%v", s, log.reads)
	}

	// A cleared log (newest below the position) restarts from its end.
	log.newest, log.events = 3, nil
	r = b.collect(context.Background(), env)
	if err := r.Commit(); err != nil {
		t.Fatal(err)
	}
	if b.pos.RecordID != 3 {
		t.Fatalf("cleared log: position %d, want 3", b.pos.RecordID)
	}

	// A position older than winAuthStaleAfter is not resumed.
	log.newest = 900
	log.events = []logonEvent{{ID: eventLogonFailed, Record: 800, User: "x", IP: "192.0.2.2"}}
	now = now.Add(winAuthStaleAfter + time.Minute)
	reads := len(log.reads)
	r = b.collect(context.Background(), env)
	if s := r.Data.(AuthStats); s.Failures != 0 || len(log.reads) != reads {
		t.Fatalf("stale: %+v reads=%v", s, log.reads)
	}
}

func TestWinAuthErrors(t *testing.T) {
	a := &winAuth{log: &fakeEventLog{}, now: time.Now}
	if r := a.collect(context.Background(), Env{}); r.Status != StatusError || !strings.Contains(r.Reason, "salt") {
		t.Fatalf("no salt: %s %q", r.Status, r.Reason)
	}
	a.log = &fakeEventLog{err: errors.New("boom")}
	if r := a.collect(context.Background(), Env{Salt: []byte("s")}); r.Status != StatusError || !strings.Contains(r.Reason, "boom") {
		t.Fatalf("read error: %s %q", r.Status, r.Reason)
	}
}

func TestLogonQuery(t *testing.T) {
	q := logonQuery(42)
	if want := "*[System[EventRecordID>42 and (EventID=4624 or EventID=4625)]]"; q != want {
		t.Errorf("query %q, want %q", q, want)
	}
}

// renderedBuffer lays out EVT_VARIANT values the way EvtRender does, with
// string values pointing into the same buffer.
func renderedBuffer(t *testing.T, vals []any) ([]byte, uintptr) {
	t.Helper()
	buf := make([]byte, 4096)
	base := uintptr(unsafe.Pointer(&buf[0]))
	text := len(vals) * evtVariantSize
	for i, v := range vals {
		off := i * evtVariantSize
		switch x := v.(type) {
		case nil:
			binary.LittleEndian.PutUint32(buf[off+12:], evtVarTypeNull)
		case uint16:
			binary.LittleEndian.PutUint64(buf[off:], 0xdead0000|uint64(x)) // junk above the value
			binary.LittleEndian.PutUint32(buf[off+12:], evtVarTypeSByte+3)
		case uint32:
			binary.LittleEndian.PutUint64(buf[off:], uint64(x))
			binary.LittleEndian.PutUint32(buf[off+12:], evtVarTypeSByte+5)
		case uint64:
			binary.LittleEndian.PutUint64(buf[off:], x)
			binary.LittleEndian.PutUint32(buf[off+12:], evtVarTypeUInt64)
		case string:
			binary.LittleEndian.PutUint64(buf[off:], uint64(base)+uint64(text))
			binary.LittleEndian.PutUint32(buf[off+12:], evtVarTypeString)
			for _, c := range utf16.Encode([]rune(x)) {
				binary.LittleEndian.PutUint16(buf[text:], c)
				text += 2
			}
			text += 2 // NUL
		}
	}
	return buf, base
}

func TestDecodeLogon(t *testing.T) {
	buf, base := renderedBuffer(t, []any{uint16(4625), uint64(77), "Zoë", "203.0.113.9", uint32(10)})
	got := decodeLogon(buf, base)
	want := logonEvent{ID: 4625, Record: 77, User: "Zoë", IP: "203.0.113.9", LogonType: 10}
	if got != want {
		t.Fatalf("got %+v, want %+v", got, want)
	}

	// Null values, a logon type logged as text, and a pointer outside the
	// buffer.
	buf, base = renderedBuffer(t, []any{uint16(4624), uint64(78), nil, "-", "3"})
	if got := decodeLogon(buf, base); got.User != "" || got.IP != "-" || got.LogonType != 3 {
		t.Fatalf("got %+v", got)
	}
	binary.LittleEndian.PutUint64(buf[3*evtVariantSize:], uint64(base)+1<<20)
	if s := variantString(buf, base, 3); s != "" {
		t.Fatalf("pointer outside the buffer read %q", s)
	}
	if v := variantUint(buf[:evtVariantSize], base, 4); v != 0 {
		t.Fatalf("value past the buffer = %d", v)
	}
}

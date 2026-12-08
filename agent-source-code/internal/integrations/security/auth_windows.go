//go:build windows

package security

import (
	"cmp"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf16"
	"unsafe"

	"golang.org/x/sys/windows"
)

// The auth check on Windows counts logon failures (event 4625) and remote
// logons (event 4624, logon types 3 and 10) from the Security event log since
// the previous accepted report. It sends the same payload as the Unix SSH
// check: totals, and per source address the counts and HashUser pseudonyms.
// Only the event ID, record ID, account name, source address and logon type
// are read from each event.
const (
	winAuthStateFile = "security-auth.json"
	// winAuthMaxEvents bounds one report's read; the rest is picked up by
	// the next report.
	winAuthMaxEvents  = 200000
	winAuthMaxSources = 1000 // the server's limit
	winAuthMaxUsers   = 20   // usernames listed per source
	// winAuthStaleAfter: a read position older than this is not resumed, so
	// a host re-enabled after a long pause does not report old logons as new.
	winAuthStaleAfter = 2 * time.Hour

	eventLogonOK     = 4624
	eventLogonFailed = 4625
	logonNetwork     = 3  // SMB, WinRM, IIS and similar
	logonRemoteDesk  = 10 // Remote Desktop
)

// AuthStats is the auth check payload.
type AuthStats struct {
	Failures  int          `json:"failures"`
	Successes int          `json:"successes"`
	BySource  []AuthSource `json:"by_source"`
}

// AuthSource is the activity from one remote address.
type AuthSource struct {
	IP        string   `json:"ip"`
	Failures  int      `json:"failures"`
	Successes int      `json:"successes"`
	Users     []string `json:"users"`
}

// logonEvent is the part of a 4624 or 4625 event the check reads.
type logonEvent struct {
	ID        uint16
	Record    uint64
	User      string
	IP        string
	LogonType uint32
}

// eventLog reads logon events from the Security log.
type eventLog interface {
	// Newest returns the record ID of the newest Security event, or 0 when
	// the log is empty.
	Newest(ctx context.Context) (uint64, error)
	// Read calls fn, oldest first, for up to limit logon events with a
	// record ID above after, and returns the last record ID read (after
	// when there were none).
	Read(ctx context.Context, after uint64, limit int, fn func(logonEvent)) (uint64, error)
}

// winAuthPos is where the auth check resumes. It is saved under the agent's
// config directory only after the server accepts a report.
type winAuthPos struct {
	Source   string    `json:"source"` // always "eventlog"
	RecordID uint64    `json:"record_id"`
	SavedAt  time.Time `json:"saved_at"`
}

// winAuth is the auth check's state on Windows.
type winAuth struct {
	log      eventLog
	stateDir string // "" keeps the position in memory only
	now      func() time.Time

	mu  sync.Mutex
	pos *winAuthPos // nil until loaded from stateDir
}

func newWinAuth(stateDir string) *winAuth {
	return &winAuth{log: wevtLog{}, stateDir: stateDir, now: time.Now}
}

func (a *winAuth) collect(ctx context.Context, env Env) Result {
	if len(env.Salt) == 0 {
		return Result{Status: StatusError, Reason: "the server sent no salt for hashing usernames"}
	}
	a.mu.Lock()
	pos := a.load()
	a.mu.Unlock()

	newest, err := a.log.Newest(ctx)
	if err != nil {
		return Result{Status: StatusError, Reason: eventLogError(err)}
	}
	t := newWinAuthTally(env.Salt)
	next := winAuthPos{Source: "eventlog", RecordID: newest}
	switch {
	case pos.Source != "eventlog" || a.now().Sub(pos.SavedAt) > winAuthStaleAfter || newest < pos.RecordID:
		// First run, a long pause, or a cleared log: start from the newest
		// event so history is not reported as new activity.
	default:
		last, err := a.log.Read(ctx, pos.RecordID, winAuthMaxEvents, t.event)
		if err != nil {
			return Result{Status: StatusError, Reason: eventLogError(err)}
		}
		next.RecordID = last
	}
	return Result{Status: StatusOK, Data: t.stats(), Commit: func() error { return a.save(next) }}
}

// eventLogError explains a failure to read the Security log.
func eventLogError(err error) string {
	if errors.Is(err, windows.ERROR_ACCESS_DENIED) {
		return "reading the Security event log was denied; the agent must run as SYSTEM or a member of Event Log Readers"
	}
	return "read the Security event log: " + err.Error()
}

func (a *winAuth) load() winAuthPos {
	if a.pos == nil {
		var p winAuthPos
		if a.stateDir != "" {
			if b, err := os.ReadFile(filepath.Join(a.stateDir, winAuthStateFile)); err == nil {
				_ = json.Unmarshal(b, &p) // a corrupt file just restarts from the end
			}
		}
		a.pos = &p
	}
	return *a.pos
}

// save records the read position in memory and on disk. The memory copy is
// kept even when the write fails, so only a restart loses it.
func (a *winAuth) save(p winAuthPos) error {
	p.SavedAt = a.now().UTC()
	a.mu.Lock()
	defer a.mu.Unlock()
	a.pos = &p
	if a.stateDir == "" {
		return nil
	}
	b, err := json.Marshal(p)
	if err != nil {
		return err
	}
	dst := filepath.Join(a.stateDir, winAuthStateFile)
	tmp := dst + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return fmt.Errorf("save %s: %w", winAuthStateFile, err)
	}
	if err := os.Rename(tmp, dst); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("save %s: %w", winAuthStateFile, err)
	}
	return nil
}

// winAuthTally counts one read's worth of logon events.
type winAuthTally struct {
	salt                []byte
	failures, successes int
	sources             map[string]*winAuthSrc
}

type winAuthSrc struct {
	failures, successes int
	users               map[string]struct{}
}

func newWinAuthTally(salt []byte) *winAuthTally {
	return &winAuthTally{salt: salt, sources: map[string]*winAuthSrc{}}
}

// event counts one logon event. Every failure counts; a failure without a
// network address (a console logon) counts in the totals only. A success
// counts when it is a network or Remote Desktop logon from another host by
// a user account: logons by computer accounts ("NAME$"), anonymous logons
// and logons from this host are routine and left out.
func (t *winAuthTally) event(e logonEvent) {
	switch e.ID {
	case eventLogonFailed:
		t.add(e.IP, e.User, 1, 0)
	case eventLogonOK:
		if e.LogonType != logonNetwork && e.LogonType != logonRemoteDesk {
			return
		}
		if strings.HasSuffix(e.User, "$") || strings.EqualFold(e.User, "ANONYMOUS LOGON") {
			return
		}
		a, err := netip.ParseAddr(e.IP)
		if err != nil || a.Unmap().IsLoopback() || a.IsUnspecified() {
			return
		}
		t.add(e.IP, e.User, 0, 1)
	}
}

func (t *winAuthTally) add(ip, user string, failures, successes int) {
	t.failures += failures
	t.successes += successes
	a, err := netip.ParseAddr(ip)
	if err != nil || a.IsUnspecified() {
		return // "-" or empty: no network source
	}
	key := a.Unmap().WithZone("").String()
	s := t.sources[key]
	if s == nil {
		s = &winAuthSrc{users: map[string]struct{}{}}
		t.sources[key] = s
	}
	s.failures += failures
	s.successes += successes
	if user != "" && user != "-" && len(s.users) < winAuthMaxUsers {
		s.users[HashUser(t.salt, user)] = struct{}{}
	}
}

func (t *winAuthTally) stats() AuthStats {
	out := AuthStats{Failures: t.failures, Successes: t.successes, BySource: make([]AuthSource, 0, len(t.sources))}
	for ip, s := range t.sources {
		users := make([]string, 0, len(s.users))
		for u := range s.users {
			users = append(users, u)
		}
		slices.Sort(users)
		out.BySource = append(out.BySource, AuthSource{IP: ip, Failures: s.failures, Successes: s.successes, Users: users})
	}
	slices.SortFunc(out.BySource, func(a, b AuthSource) int {
		return cmp.Or(cmp.Compare(b.Failures+b.Successes, a.Failures+a.Successes), cmp.Compare(a.IP, b.IP))
	})
	if len(out.BySource) > winAuthMaxSources {
		out.BySource = out.BySource[:winAuthMaxSources]
	}
	return out
}

// logonQuery selects the logon events after a record ID. Logon types are
// filtered by the tally, which keeps the query to the simple form every
// supported Windows version accepts.
func logonQuery(after uint64) string {
	return "*[System[EventRecordID>" + strconv.FormatUint(after, 10) + " and (EventID=4624 or EventID=4625)]]"
}

// Windows Event Log API (wevtapi.dll). golang.org/x/sys/windows has no
// wrappers for it.
var (
	modWevtapi                 = windows.NewLazySystemDLL("wevtapi.dll")
	procEvtQuery               = modWevtapi.NewProc("EvtQuery")
	procEvtNext                = modWevtapi.NewProc("EvtNext")
	procEvtRender              = modWevtapi.NewProc("EvtRender")
	procEvtClose               = modWevtapi.NewProc("EvtClose")
	procEvtCreateRenderContext = modWevtapi.NewProc("EvtCreateRenderContext")
)

const (
	evtQueryChannelPath      = 0x1
	evtQueryForwardDirection = 0x100
	evtQueryReverseDirection = 0x200
	evtRenderContextValues   = 0
	evtRenderEventValues     = 0
	evtNextBatch             = 64
	evtNextTimeoutMS         = 10000

	// EVT_VARIANT_TYPE values.
	evtVarTypeNull   = 0
	evtVarTypeString = 1
	evtVarTypeSByte  = 3
	evtVarTypeUInt64 = 10
	evtVarTypeHex32  = 20
	evtVarTypeHex64  = 21
	// evtVariantSize is sizeof(EVT_VARIANT): an 8-byte value, then Count
	// and Type, on 32- and 64-bit Windows alike.
	evtVariantSize = 16
)

// logonValuePaths are the values rendered from each event, in the order
// decodeLogon reads them.
var logonValuePaths = []string{
	"Event/System/EventID",
	"Event/System/EventRecordID",
	"Event/EventData/Data[@Name='TargetUserName']",
	"Event/EventData/Data[@Name='IpAddress']",
	"Event/EventData/Data[@Name='LogonType']",
}

// wevtLog reads the Security log through wevtapi.
type wevtLog struct{}

func (wevtLog) Newest(ctx context.Context) (uint64, error) {
	var newest uint64
	err := wevtRead(ctx, "*", evtQueryReverseDirection, 1, []string{"Event/System/EventRecordID"}, func(buf []byte, base uintptr) {
		newest = variantUint(buf, base, 0)
	})
	return newest, err
}

func (wevtLog) Read(ctx context.Context, after uint64, limit int, fn func(logonEvent)) (uint64, error) {
	last := after
	err := wevtRead(ctx, logonQuery(after), evtQueryForwardDirection, limit, logonValuePaths, func(buf []byte, base uintptr) {
		e := decodeLogon(buf, base)
		if e.Record > last {
			last = e.Record
		}
		fn(e)
	})
	return last, err
}

// wevtRead runs query against the Security log and calls fn with the
// rendered values of up to limit events. base is the address of buf[0];
// string values point into buf.
func wevtRead(ctx context.Context, query string, dir uint32, limit int, paths []string, fn func(buf []byte, base uintptr)) error {
	if err := modWevtapi.Load(); err != nil {
		return err
	}
	pathPtrs := make([]*uint16, len(paths))
	for i, p := range paths {
		ptr, err := windows.UTF16PtrFromString(p)
		if err != nil {
			return err
		}
		pathPtrs[i] = ptr
	}
	rctx, _, err := procEvtCreateRenderContext.Call(uintptr(len(pathPtrs)), uintptr(unsafe.Pointer(&pathPtrs[0])), evtRenderContextValues)
	if rctx == 0 {
		return fmt.Errorf("EvtCreateRenderContext: %w", err)
	}
	defer evtClose(rctx)

	channel, err := windows.UTF16PtrFromString("Security")
	if err != nil {
		return err
	}
	q, err := windows.UTF16PtrFromString(query)
	if err != nil {
		return err
	}
	rs, _, err := procEvtQuery.Call(0, uintptr(unsafe.Pointer(channel)), uintptr(unsafe.Pointer(q)), uintptr(evtQueryChannelPath|dir))
	if rs == 0 {
		return fmt.Errorf("EvtQuery: %w", err)
	}
	defer evtClose(rs)

	buf := make([]byte, 4096)
	events := make([]uintptr, evtNextBatch)
	seen := 0
	for seen < limit {
		if err := ctx.Err(); err != nil {
			return err
		}
		var got uint32
		want := min(evtNextBatch, limit-seen)
		ok, _, err := procEvtNext.Call(rs, uintptr(want), uintptr(unsafe.Pointer(&events[0])), evtNextTimeoutMS, 0, uintptr(unsafe.Pointer(&got)))
		if ok == 0 {
			if errors.Is(err, windows.ERROR_NO_MORE_ITEMS) {
				return nil
			}
			return fmt.Errorf("EvtNext: %w", err)
		}
		for i := range int(got) {
			var rerr error
			buf, rerr = evtRender(rctx, events[i], buf)
			evtClose(events[i])
			if rerr != nil {
				for _, h := range events[i+1 : got] {
					evtClose(h)
				}
				return rerr
			}
			fn(buf, uintptr(unsafe.Pointer(&buf[0])))
			seen++
		}
	}
	return nil
}

// evtRender renders an event's values into buf, growing it when needed.
func evtRender(rctx, event uintptr, buf []byte) ([]byte, error) {
	for range 2 {
		var used, count uint32
		ok, _, err := procEvtRender.Call(rctx, event, evtRenderEventValues, uintptr(len(buf)),
			uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&used)), uintptr(unsafe.Pointer(&count)))
		if ok != 0 {
			return buf, nil
		}
		if !errors.Is(err, windows.ERROR_INSUFFICIENT_BUFFER) || int(used) <= len(buf) {
			return buf, fmt.Errorf("EvtRender: %w", err)
		}
		buf = make([]byte, used)
	}
	return buf, errors.New("EvtRender: the event kept growing")
}

func evtClose(h uintptr) { _, _, _ = procEvtClose.Call(h) }

// decodeLogon reads the logonValuePaths values from a rendered buffer.
func decodeLogon(buf []byte, base uintptr) logonEvent {
	return logonEvent{
		ID:        uint16(variantUint(buf, base, 0)),
		Record:    variantUint(buf, base, 1),
		User:      variantString(buf, base, 2),
		IP:        variantString(buf, base, 3),
		LogonType: uint32(variantUint(buf, base, 4)),
	}
}

// variant returns the raw value and type of the i-th EVT_VARIANT in buf.
func variant(buf []byte, i int) (uint64, uint32, bool) {
	off := i * evtVariantSize
	if off+evtVariantSize > len(buf) {
		return 0, evtVarTypeNull, false
	}
	return binary.LittleEndian.Uint64(buf[off:]), binary.LittleEndian.Uint32(buf[off+12:]), true
}

// variantUint is the i-th value as an unsigned integer, or 0 when it is
// null or not an integer. Values narrower than 64 bits are masked, since
// the rest of the union is not cleared.
func variantUint(buf []byte, base uintptr, i int) uint64 {
	v, typ, ok := variant(buf, i)
	if !ok {
		return 0
	}
	switch typ {
	case evtVarTypeSByte, evtVarTypeSByte + 1: // SByte, Byte
		return v & 0xff
	case evtVarTypeSByte + 2, evtVarTypeSByte + 3: // Int16, UInt16
		return v & 0xffff
	case evtVarTypeSByte + 4, evtVarTypeSByte + 5, evtVarTypeHex32: // Int32, UInt32, HexInt32
		return v & 0xffffffff
	case evtVarTypeSByte + 6, evtVarTypeUInt64, evtVarTypeHex64: // Int64, UInt64, HexInt64
		return v
	case evtVarTypeString:
		// Some providers log numbers as text.
		n, _ := strconv.ParseUint(strings.TrimSpace(variantString(buf, base, i)), 10, 64)
		return n
	}
	return 0
}

// variantString is the i-th value as text, or "" when it is null or not a
// string. A string value is a pointer to UTF-16 text that EvtRender placed
// in the same buffer; base is the buffer's address. A pointer outside the
// buffer gives "".
func variantString(buf []byte, base uintptr, i int) string {
	v, typ, ok := variant(buf, i)
	if !ok || typ != evtVarTypeString {
		return ""
	}
	ptr := uintptr(v) // the low 32 bits on 32-bit Windows
	if ptr < base || ptr-base >= uintptr(len(buf)) {
		return ""
	}
	var u []uint16
	for off := int(ptr - base); off+1 < len(buf); off += 2 {
		c := binary.LittleEndian.Uint16(buf[off:])
		if c == 0 {
			break
		}
		u = append(u, c)
	}
	return cleanString(string(utf16.Decode(u)))
}

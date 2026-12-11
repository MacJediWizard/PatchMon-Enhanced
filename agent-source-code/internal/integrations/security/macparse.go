//go:build linux

package security

import (
	"cmp"
	"path"
	"slices"
	"strings"
)

// Parsing of SELinux (AVC) and AppArmor denial records for the mac_denials
// check, which only the Linux agent collects.
//
// The same record text arrives three ways: as an audit.log line
// ("type=AVC msg=audit(T:SERIAL): ..."), as a kernel journal message
// ("audit: type=1400 audit(T:SERIAL): ...") and as a journald audit message.
// The parser looks for the denial marker anywhere in the line, so it reads
// all three.

// macGroupLimit is the most denial groups a report carries.
const macGroupLimit = 50

// macPendingLimit bounds the denials held while waiting for their event's
// SYSCALL record (which names the program).
const macPendingLimit = 256

// LSM names in the mac_denials payload.
const (
	lsmAppArmor = "apparmor"
	lsmSELinux  = "selinux"
	lsmNone     = "none"
)

// macTally groups the denials of one read.
type macTally struct {
	salt    []byte
	total   int
	groups  map[MACDenial]int
	pending map[string][]MACDenial // audit serial -> denials still missing exe
}

func newMACTally(salt []byte) *macTally {
	return &macTally{salt: salt, groups: map[MACDenial]int{}, pending: map[string][]MACDenial{}}
}

// line handles one log line or journal message.
func (t *macTally) line(s string) {
	serial := auditSerial(s)
	d, ok := parseMACDenial(s, t.salt)
	if !ok {
		// The event's SYSCALL record names the program; it follows the AVC
		// record with the same serial. Anything else with that serial (or
		// the end of the event) settles it.
		if serial == "" {
			return
		}
		ds, waiting := t.pending[serial]
		if !waiting {
			return
		}
		if exe := macExeField(s); exe != "" {
			exe = cleanString(aliasHome(exe, t.salt))
			for i := range ds {
				ds[i].Exe = exe
			}
		}
		if exeSettled(s) {
			t.settle(serial)
		}
		return
	}
	t.total++
	if exe := macExeField(s); exe != "" {
		// A user-space denial (USER_AVC from dbus-daemon) names its
		// program itself; no SYSCALL record follows.
		d.Exe = cleanString(aliasHome(exe, t.salt))
		t.groups[d]++
		return
	}
	if serial == "" {
		t.groups[d]++
		return
	}
	if len(t.pending) >= macPendingLimit {
		t.flush()
	}
	t.pending[serial] = append(t.pending[serial], d)
}

// exeSettled reports whether s is the record that names the program (a
// SYSCALL record) or one that ends an event.
func exeSettled(s string) bool {
	return strings.Contains(s, " exe=") || strings.Contains(s, "type=EOE") || strings.Contains(s, "type=PROCTITLE") ||
		strings.Contains(s, "type=1320") || strings.Contains(s, "type=1327")
}

func (t *macTally) settle(serial string) {
	for _, d := range t.pending[serial] {
		t.groups[d]++
	}
	delete(t.pending, serial)
}

// flush counts every denial still waiting for its program.
func (t *macTally) flush() {
	for s := range t.pending {
		t.settle(s)
	}
}

// stats is the payload: the most frequent groups first, at most
// macGroupLimit of them.
func (t *macTally) stats(lsm, mode string) MACDenialStats {
	t.flush()
	out := MACDenialStats{LSM: lsm, Mode: mode, Total: t.total, Denials: make([]MACDenial, 0, min(len(t.groups), macGroupLimit))}
	all := make([]MACDenial, 0, len(t.groups))
	for d, n := range t.groups {
		d.Count = n
		all = append(all, d)
	}
	slices.SortFunc(all, func(a, b MACDenial) int {
		return cmp.Or(cmp.Compare(b.Count, a.Count), cmp.Compare(a.LSM, b.LSM), cmp.Compare(a.Profile, b.Profile),
			cmp.Compare(a.Op, b.Op), cmp.Compare(a.Comm, b.Comm), cmp.Compare(a.Class, b.Class),
			cmp.Compare(a.Denied, b.Denied), cmp.Compare(a.Exe, b.Exe), cmp.Compare(a.Target, b.Target))
	})
	if len(all) > macGroupLimit {
		all, out.Truncated = all[:macGroupLimit], true
	}
	out.Denials = append(out.Denials, all...)
	return out
}

// auditSerial is the event serial in "audit(1700000000.123:456)", or "".
func auditSerial(s string) string {
	_, rest, ok := strings.Cut(s, "audit(")
	if !ok {
		return ""
	}
	stamp, _, ok := strings.Cut(rest, ")")
	if !ok {
		return ""
	}
	_, serial, ok := strings.Cut(stamp, ":")
	if !ok || serial == "" || strings.Trim(serial, "0123456789") != "" {
		return ""
	}
	return serial
}

// macExeField is the exe= value of a SYSCALL record line, or "".
func macExeField(s string) string {
	i := strings.Index(s, " exe=")
	if i < 0 {
		return ""
	}
	exe := auditString(auditFields(s[i+1:])["exe"])
	if !path.IsAbs(exe) {
		return ""
	}
	return path.Clean(exe)
}

// parseMACDenial reads one AppArmor DENIED or SELinux "avc: denied" record.
// User names never leave it: exe is left for the SYSCALL record, absolute
// paths have home folders aliased, and SELinux's name= (a bare file name,
// which can be a user name) is never used.
func parseMACDenial(s string, salt []byte) (MACDenial, bool) {
	if i := strings.Index(s, `apparmor="DENIED"`); i >= 0 {
		body := s[i:]
		if strings.Contains(s[:i], "msg='") {
			// USER_AVC: the fields sit inside msg='...'.
			if j := strings.LastIndexByte(body, '\''); j >= 0 {
				body = body[:j]
			}
		}
		return parseAppArmor(body, salt), true
	}
	if i := strings.Index(s, "avc:"); i >= 0 {
		rest := strings.TrimLeft(s[i+len("avc:"):], " ")
		if rest, ok := strings.CutPrefix(rest, "denied"); ok {
			return parseAVC(rest, salt)
		}
	}
	return MACDenial{}, false
}

// parseAppArmor reads the fields after apparmor="DENIED".
func parseAppArmor(s string, salt []byte) MACDenial {
	f := auditFields(s)
	get := func(k string) string { return cleanField(auditString(f[k])) }
	d := MACDenial{
		LSM:     lsmAppArmor,
		Profile: cmp.Or(get("profile"), get("label")),
		Op:      get("operation"),
		Class:   get("class"),
		Denied:  cmp.Or(get("denied_mask"), get("requested_mask"), get("mask"), get("capname")),
		Comm:    get("comm"),
	}
	if d.Class == "" {
		switch {
		case get("capname") != "" || get("capability") != "":
			d.Class = "cap"
		case get("family") != "":
			d.Class = "net"
		case get("signal") != "":
			d.Class = "signal"
		case get("bus") != "":
			d.Class = "dbus"
		case get("name") != "":
			d.Class = "file"
		}
	}
	switch {
	case path.IsAbs(get("name")):
		d.Target = get("name")
	case get("peer") != "" || get("peer_label") != "":
		d.Target = cmp.Or(get("peer"), get("peer_label"))
	case get("family") != "":
		d.Target = strings.TrimSpace(get("family") + " " + get("sock_type"))
	case get("interface") != "":
		d.Target = strings.TrimSuffix(get("interface")+"."+get("member"), ".")
	case get("capname") != "":
		d.Target = get("capname")
	}
	d.Profile = aliasHome(d.Profile, salt)
	d.Target = aliasHome(d.Target, salt)
	return d
}

// parseAVC reads an SELinux denial after "avc:  denied":
// "{ read write } for pid=1 comm="x" path="/p" scontext=... tcontext=... tclass=file".
func parseAVC(s string, salt []byte) (MACDenial, bool) {
	open := strings.IndexByte(s, '{')
	end := strings.IndexByte(s, '}')
	if open < 0 || end < open {
		return MACDenial{}, false
	}
	perms := strings.Join(strings.Fields(s[open+1:end]), " ")
	rest := strings.TrimSpace(s[end+1:])
	rest = strings.TrimPrefix(rest, "for")
	f := auditFields(rest)
	get := func(k string) string { return cleanField(auditString(f[k])) }
	d := MACDenial{
		LSM:     lsmSELinux,
		Profile: selinuxType(get("scontext")),
		Op:      cleanField(perms),
		Class:   get("tclass"),
		Denied:  cleanField(perms),
		Comm:    get("comm"),
	}
	if p := get("path"); path.IsAbs(p) {
		d.Target = aliasHome(path.Clean(p), salt)
	} else {
		d.Target = selinuxType(get("tcontext"))
	}
	return d, true
}

// selinuxType is the type of an SELinux context "user:role:type:level", or
// the context itself when it has no type part.
func selinuxType(ctx string) string {
	parts := strings.Split(ctx, ":")
	if len(parts) >= 3 {
		return parts[2]
	}
	return ctx
}

// cleanField caps a payload field at 512 bytes and drops control bytes.
func cleanField(s string) string {
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, s)
	if len(s) > 512 {
		s = s[:512]
	}
	return s
}

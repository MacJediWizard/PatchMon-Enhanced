package store

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/PatchMon/PatchMon/server-source-code/internal/db"
	"github.com/PatchMon/PatchMon/server-source-code/internal/pgtime"
	"github.com/PatchMon/PatchMon/server-source-code/internal/security"
	"github.com/jackc/pgx/v5"
)

// SecurityFact is one thing PatchMon knows about an event. Host-reported
// values travel in Params, never inside a sentence; Text is for people only.
type SecurityFact struct {
	ID     string            `json:"id"`     // "fact:<code>" or "fact:<code>:<n>"
	Code   string            `json:"code"`   // stable machine code
	Params map[string]string `json:"params"` // cleaned host-reported values
	Text   string            `json:"text"`   // rendered from Code and Params; never sent to the model
	Limits bool              `json:"limits"` // forces the verdict to investigate
	// HostID is the far host a "host" param names, so the AI can alias it.
	HostID string `json:"-"`
}

// SecurityFarHost says what the far end of an outbound connection is.
type SecurityFarHost struct {
	Status   string `json:"status"` // monitored, not_monitored, ambiguous, local, watchdog_off
	HostID   string `json:"host_id,omitempty"`
	HostName string `json:"host_name,omitempty"`
	Matches  int    `json:"matches,omitempty"`
}

// SecurityEventContext is the facts PatchMon can show next to one event.
type SecurityEventContext struct {
	EventID      string           `json:"event_id"`
	HostID       string           `json:"host_id"`
	Type         string           `json:"type"`
	Eligible     bool             `json:"eligible"`      // open and acceptable (facts shown)
	HintEligible bool             `json:"hint_eligible"` // Eligible and new_outbound or new_listener
	FarHost      *SecurityFarHost `json:"far_host,omitempty"`
	Facts        []SecurityFact   `json:"facts"`
	MaxVerdict   string           `json:"max_verdict"` // the highest verdict the facts allow
	Digest       string           `json:"digest"`      // changes when the facts change
	// ConfigDiffs are the captured changes for a config_drift or unit_change
	// event, newest first; never null.
	ConfigDiffs     []SecurityConfigDiffView `json:"config_diffs"`
	ExplainEligible bool                     `json:"explain_eligible"`
	ExplainDigest   string                   `json:"explain_digest,omitempty"`
	event           SecurityEventView
}

// Event is the event the context was built for.
func (c *SecurityEventContext) Event() SecurityEventView { return c.event }

// Verdicts an accept hint can carry.
const (
	verdictExpected    = "likely_expected"
	verdictInvestigate = "investigate"
)

// Fact limits.
const (
	maxEventFacts      = 12
	maxFarServiceFacts = 3
	maxFactParamRunes  = 64
)

// factTypes are the events facts are shown for; hintTypes may also get an AI hint.
// Facts describe what Accept would add, so only acceptable events are here:
// of the detection events that is mac_denial. listener_missing,
// config_perm_change and sensitive_file_change have nothing to accept.
var (
	factTypes = map[string]bool{
		"new_outbound": true, "new_listener": true, "ssh_key_change": true,
		"unit_change": true, "new_kernel_module": true, "setuid_change": true,
		"mac_denial": true,
	}
	hintTypes = map[string]bool{"new_outbound": true, "new_listener": true}
)

// limitingCodes force the verdict to investigate.
var limitingCodes = map[string]bool{
	"far_watchdog_off": true, "far_not_monitored": true, "far_ambiguous": true,
	"far_loopback_only": true, "far_nothing": true, "far_no_listener_data": true,
	"pkg_unproven": true,
}

// persistence kind words: singular, plural.
var persistenceKinds = map[string][2]string{
	"ssh_key": {"SSH key", "SSH keys"},
	"unit":    {"systemd unit", "systemd units"},
	"module":  {"kernel module", "kernel modules"},
	"setuid":  {"setuid program", "setuid programs"},
	// mac_denial is not persistence, but uses the same accept wording.
	"mac_denial": {"security module denial", "security module denials"},
}

// farContainer is one running container publishing a port.
type farContainer struct {
	Name, Image string
	Binding     containerBinding
}

// farMatch is one monitored host an address belongs to.
type farMatch struct {
	ID, Name        string
	SecurityEnabled bool
}

// pendingPkg is a pending update for the event's package.
type pendingPkg struct {
	Security           bool
	Current, Available string
}

// eventFactInput is everything buildEventFacts reads. EventContext loads it.
type eventFactInput struct {
	Type     string
	Evidence map[string]any
	Entries  [][2]string // baseline entries Accept would add

	// new_outbound
	PeerAddr         string     // normalised far address; "" when it did not parse
	PeerLookup       bool       // false for loopback, link-local, unspecified, multicast
	FarMatches       []farMatch // other hosts with the address, at most 4
	FarSelf          bool       // this host also has the address
	FarListeners     []security.Listener
	FarHasListeners  bool // the far host reports any listener rows
	FarContainers    []farContainer
	PeerPorts        []int // distinct remote ports this exe reached on the far host
	BaselineSameProg int   // outbound baseline keys for this program name

	// new_listener
	HostListeners   []security.Listener
	LocalContainers []farContainer

	// shared
	SeenByPerson, SeenLearnedBefore int
	KindBaselineSize                int
	Pending                         *pendingPkg
}

// cleanParam keeps only [A-Za-z0-9._:/@+-] in a host-reported value,
// replacing each run of anything else with "_", and cuts it to 64 runes with
// a trailing "~".
func cleanParam(s string) string {
	var b strings.Builder
	under := false
	n := 0
	for _, r := range s {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("._:/@+-", r) {
			b.WriteRune(r)
			under = false
		} else if !under {
			b.WriteByte('_')
			under = true
		} else {
			continue
		}
		n++
		if n > maxFactParamRunes {
			break
		}
	}
	out := b.String()
	if n > maxFactParamRunes {
		out = out[:maxFactParamRunes-1] + "~"
	}
	return out
}

// normalizePeerAddr returns the canonical form of a remote address and
// whether it is worth looking up as a monitored host. It returns "" for an
// address that does not parse.
func normalizePeerAddr(s string) (string, bool) {
	a, err := netip.ParseAddr(strings.TrimSpace(s))
	if err != nil {
		return "", false
	}
	a = a.Unmap().WithZone("")
	lookup := !a.IsLoopback() && !a.IsLinkLocalUnicast() && !a.IsLinkLocalMulticast() && !a.IsUnspecified() && !a.IsMulticast()
	return a.String(), lookup
}

// shortImage drops the registry host and namespace from an image name and
// adds the tag: registry.corp.example/team/app + 1.2 -> app:1.2.
func shortImage(name, tag string) string {
	name, _, _ = strings.Cut(name, "@")
	if i := strings.LastIndex(name, "/"); i >= 0 {
		name = name[i+1:]
	}
	if tag != "" && !strings.Contains(name, ":") {
		return name + ":" + tag
	}
	return name
}

// renderFact is the sentence people see for a fact.
func renderFact(code string, p map[string]string) string {
	switch code {
	case "accept_scope":
		switch {
		case p["kind"] != "":
			entries := " entries"
			if p["n"] == "1" {
				entries = " entry"
			}
			return "Accepting adds " + p["n"] + entries + " to this host's known-good " + kindWord(p["kind"], false) + " list."
		case p["program_key"] == "true":
			return "Accepting allows " + p["proc"] + " to listen on random high ports."
		case p["proto"] != "":
			return "Accepting allows any program to listen on " + p["proto"] + " port " + p["port"] + "."
		}
		return "Accepting allows any program named " + p["comm"] + " to reach port " + p["port"] + " on any address, not only this one."
	case "far_host":
		return p["ip"] + " is " + p["host"] + ", a host PatchMon monitors."
	case "far_watchdog_off":
		return p["ip"] + " is " + p["host"] + ", but its security watchdog is off, so what serves port " + p["port"] + " there is unknown."
	case "far_not_monitored":
		return p["ip"] + " is not a host PatchMon monitors."
	case "far_ambiguous":
		return p["ip"] + " belongs to " + p["n"] + " monitored hosts (a shared address such as a Docker bridge), so PatchMon cannot tell which one."
	case "far_container":
		return "On " + p["host"] + ", port " + p["port"] + " is published by running Docker container " + p["container"] + " (image " + p["image"] + ")."
	case "far_listener":
		return "On " + p["host"] + ", port " + p["port"] + "/" + p["proto"] + " is served by " + p["proc"] + " (package " + orUnknown(p["pkg"]) + ") on a " + p["scope"] + " address."
	case "far_loopback_only":
		return "On " + p["host"] + ", port " + p["port"] + " is bound only to its loopback address, so this host should not be able to reach it."
	case "far_nothing":
		return p["host"] + " reports no program or container on port " + p["port"] + "."
	case "far_no_listener_data":
		return p["host"] + " does not report its listening ports, so what serves port " + p["port"] + " there is unknown."
	case "same_program_far_ports":
		return p["exe"] + " on this host has reached " + p["n"] + " other ports on " + p["host"] + " in the last 30 days."
	case "same_program_baseline":
		return "Programs named " + p["comm"] + " have " + p["n"] + " destination ports in this host's known-good list."
	case "pkg_updated":
		return "Package " + p["pkg"] + " was updated around the time this was first seen."
	case "pkg_unproven":
		return "Package " + p["pkg"] + " was updated around then, but neither the file's content nor the audit log shows the package wrote this file."
	case "pkg_pending":
		sec := ""
		if p["security"] == "true" {
			sec = "security "
		}
		return "Package " + p["pkg"] + " has a pending " + sec + "update (" + p["current"] + " -> " + p["available"] + ")."
	case "listener_scope":
		switch p["scope"] {
		case "loopback":
			return "It listens only on this host (loopback)."
		case "network":
			return "It listens on a network address, so other machines may reach it."
		}
		return "PatchMon could not read the address it listens on."
	case "listener_owner":
		if p["pkg"] == "" {
			return "PatchMon does not know which package owns " + p["proc"] + "."
		}
		return p["proc"] + " belongs to package " + p["pkg"] + "."
	case "same_program_listeners":
		return p["proc"] + " already has " + p["n"] + " other listening ports on this host."
	case "local_container":
		return "Port " + p["port"] + " is published by running Docker container " + p["container"] + " (image " + p["image"] + ") on this host."
	case "seen_on_other_hosts":
		s := p["by_person"] + " other hosts have this in a known-good list accepted by a person; " + p["learned_before"] + " learned it on their own before this was first seen."
		if p["ssh"] == "true" {
			s += " A key shared across hosts can be normal for an admin key, but is also how stolen keys spread."
		}
		return s
	case "kind_baseline_size":
		return "This host has " + p["n"] + " known-good " + kindWord(p["kind"], p["n"] != "1") + "."
	case "owner_pkg":
		return p["path"] + " belongs to package " + p["pkg"] + "."
	}
	return code
}

// kindWord is the words for a baseline kind code. The code, not the words,
// travels in Params, because cleanParam would turn spaces into "_".
func kindWord(kind string, plural bool) string {
	w, ok := persistenceKinds[kind]
	switch {
	case !ok:
		return kind
	case plural:
		return w[1]
	}
	return w[0]
}

func orUnknown(s string) string {
	if s == "" {
		return "unknown"
	}
	return s
}

// factList builds facts with stable ids.
type factList struct {
	facts []SecurityFact
	seen  map[string]int
}

func (l *factList) add(code string, params map[string]string, hostID string) {
	if l.seen == nil {
		l.seen = map[string]int{}
	}
	clean := make(map[string]string, len(params))
	for k, v := range params {
		clean[k] = cleanParam(v)
	}
	l.seen[code]++
	id := "fact:" + code
	if n := l.seen[code]; n > 1 {
		id += ":" + strconv.Itoa(n)
	}
	l.facts = append(l.facts, SecurityFact{
		ID: id, Code: code, Params: clean, Text: renderFact(code, clean),
		Limits: limitingCodes[code], HostID: hostID,
	})
}

func evStr(ev map[string]any, k string) string {
	s, _ := ev[k].(string)
	return s
}

func evInt(ev map[string]any, k string) int {
	switch v := ev[k].(type) {
	case float64:
		return int(v)
	case int:
		return v
	case json.Number:
		n, _ := v.Int64()
		return int(n)
	}
	return 0
}

func itoa(n int) string { return strconv.Itoa(n) }

// buildEventFacts turns the loaded inputs into facts. Pure.
func buildEventFacts(in eventFactInput) ([]SecurityFact, *SecurityFarHost) {
	var l factList
	var far *SecurityFarHost
	ev := in.Evidence
	pkg := evStr(ev, "pkg")

	switch in.Type {
	case "new_outbound":
		comm, port := evStr(ev, "comm"), evInt(ev, "port")
		portWord := itoa(port)
		if port >= outboundDynamicPort {
			portWord = itoa(outboundDynamicPort) + "+"
		}
		l.add("accept_scope", map[string]string{"comm": comm, "port": portWord}, "")
		far = outboundFarFacts(&l, in, port)
		if exe := evStr(ev, "exe"); exe != "" && far != nil && far.Status == "monitored" {
			n := 0
			for _, p := range in.PeerPorts {
				if p != port {
					n++
				}
			}
			if n > 0 {
				l.add("same_program_far_ports", map[string]string{"exe": exe, "n": itoa(n), "host": far.HostName}, far.HostID)
			}
		}
		l.add("same_program_baseline", map[string]string{"comm": strings.TrimSuffix(strings.ToLower(comm), ".exe"), "n": itoa(in.BaselineSameProg)}, "")

	case "new_listener":
		proto, port, addr, proc := evStr(ev, "proto"), evInt(ev, "port"), evStr(ev, "addr"), evStr(ev, "proc")
		for _, e := range in.Entries {
			if strings.HasPrefix(e[1], proto+":ephemeral:") {
				l.add("accept_scope", map[string]string{"proc": proc, "program_key": "true"}, "")
			} else {
				l.add("accept_scope", map[string]string{"proto": proto, "port": itoa(port)}, "")
			}
		}
		scope := "unknown"
		switch {
		case security.Loopback(addr):
			scope = "loopback"
		case security.ListenerReachable(addr):
			scope = "network"
		}
		l.add("listener_scope", map[string]string{"scope": scope}, "")
		l.add("listener_owner", map[string]string{"proc": proc, "pkg": pkg}, "")
		if proc != "" {
			n := 0
			for _, h := range in.HostListeners {
				if h.Proc == proc && (h.Port != port || h.Proto != proto) {
					n++
				}
			}
			if n > 0 {
				l.add("same_program_listeners", map[string]string{"proc": proc, "n": itoa(n)}, "")
			}
		}
		shown := 0
		for _, c := range in.LocalContainers {
			if c.Binding.HostPort == port && c.Binding.Proto == proto && shown < maxFarServiceFacts {
				l.add("local_container", map[string]string{"port": itoa(port), "container": c.Name, "image": c.Image}, "")
				shown++
			}
		}
		seenOnOtherHosts(&l, in, false)

	default:
		kind := ""
		if len(in.Entries) > 0 {
			kind = in.Entries[0][0]
		}
		l.add("accept_scope", map[string]string{"n": itoa(len(in.Entries)), "kind": kind}, "")
		l.add("kind_baseline_size", map[string]string{"n": itoa(in.KindBaselineSize), "kind": kind}, "")
		if in.Type == "new_kernel_module" {
			pkg = "" // module evidence has no package
		}
		if pkg != "" && (in.Type == "unit_change" || in.Type == "setuid_change") {
			l.add("owner_pkg", map[string]string{"path": evStr(ev, "path"), "pkg": pkg}, "")
		}
		seenOnOtherHosts(&l, in, in.Type == "ssh_key_change")
	}

	if pkg != "" {
		if b, _ := ev["pkg_updated"].(bool); b {
			l.add("pkg_updated", map[string]string{"pkg": pkg}, "")
		}
		if b, _ := ev["pkg_unproven"].(bool); b {
			l.add("pkg_unproven", map[string]string{"pkg": pkg}, "")
		}
		if p := in.Pending; p != nil {
			params := map[string]string{"pkg": pkg, "current": p.Current, "available": orUnknown(p.Available)}
			if p.Security {
				params["security"] = "true"
			}
			l.add("pkg_pending", params, "")
		}
	}
	return capFacts(l.facts), far
}

func seenOnOtherHosts(l *factList, in eventFactInput, ssh bool) {
	if in.SeenByPerson == 0 && in.SeenLearnedBefore == 0 {
		return
	}
	p := map[string]string{"by_person": itoa(in.SeenByPerson), "learned_before": itoa(in.SeenLearnedBefore)}
	if ssh {
		p["ssh"] = "true"
	}
	l.add("seen_on_other_hosts", p, "")
}

// outboundFarFacts adds what PatchMon knows about the far end.
func outboundFarFacts(l *factList, in eventFactInput, port int) *SecurityFarHost {
	ip := in.PeerAddr
	if ip == "" {
		return nil
	}
	if !in.PeerLookup || in.FarSelf && len(in.FarMatches) == 0 {
		return &SecurityFarHost{Status: "local"}
	}
	if n := len(in.FarMatches); in.FarSelf || n > 1 {
		// A bridge address such as 172.17.0.1 on this host and others is
		// most likely this host's own; never pick one of the others.
		if in.FarSelf {
			n++
		}
		l.add("far_ambiguous", map[string]string{"ip": ip, "n": itoa(n)}, "")
		return &SecurityFarHost{Status: "ambiguous", Matches: n}
	}
	if len(in.FarMatches) == 0 {
		l.add("far_not_monitored", map[string]string{"ip": ip}, "")
		return &SecurityFarHost{Status: "not_monitored"}
	}
	m := in.FarMatches[0]
	far := &SecurityFarHost{Status: "monitored", HostID: m.ID, HostName: m.Name, Matches: 1}
	ps := itoa(port)
	if !m.SecurityEnabled {
		far.Status = "watchdog_off"
		l.add("far_watchdog_off", map[string]string{"ip": ip, "host": m.Name, "port": ps}, m.ID)
		return far
	}
	l.add("far_host", map[string]string{"ip": ip, "host": m.Name}, m.ID)

	shown, loopback := 0, false
	for _, c := range in.FarContainers {
		if c.Binding.HostPort != port || c.Binding.Proto != "tcp" {
			continue
		}
		if c.Binding.BindAddr != "" && security.Loopback(c.Binding.BindAddr) {
			loopback = true
			continue
		}
		if shown < maxFarServiceFacts {
			l.add("far_container", map[string]string{"host": m.Name, "port": ps, "container": c.Name, "image": c.Image}, m.ID)
		}
		shown++
	}
	containers := shown
	for _, fl := range in.FarListeners {
		if fl.Port != port || fl.Proto != "tcp" {
			continue
		}
		if security.Loopback(fl.Addr) {
			loopback = true
			continue
		}
		if fl.Proc == "docker-proxy" && containers > 0 {
			continue
		}
		scope := "unknown-scope"
		if security.ListenerReachable(fl.Addr) {
			scope = "network"
		}
		if shown < maxFarServiceFacts {
			l.add("far_listener", map[string]string{"host": m.Name, "port": ps, "proto": fl.Proto, "proc": fl.Proc, "pkg": fl.Pkg, "scope": scope}, m.ID)
		}
		shown++
	}
	switch {
	case shown > 0:
	case loopback:
		l.add("far_loopback_only", map[string]string{"host": m.Name, "port": ps}, m.ID)
	case in.FarHasListeners:
		l.add("far_nothing", map[string]string{"host": m.Name, "port": ps}, m.ID)
	default:
		l.add("far_no_listener_data", map[string]string{"host": m.Name, "port": ps}, m.ID)
	}
	return far
}

// capFacts keeps at most 12 facts. Limiting facts and accept_scope are never
// dropped; same_program_baseline goes first, then pkg_pending, then the
// last of anything else.
func capFacts(facts []SecurityFact) []SecurityFact {
	if facts == nil {
		return []SecurityFact{}
	}
	for _, code := range []string{"same_program_baseline", "pkg_pending"} {
		if len(facts) <= maxEventFacts {
			return facts
		}
		facts = slices.DeleteFunc(facts, func(f SecurityFact) bool { return f.Code == code })
	}
	for i := len(facts) - 1; i >= 0 && len(facts) > maxEventFacts; i-- {
		if !facts[i].Limits && facts[i].Code != "accept_scope" {
			facts = slices.Delete(facts, i, i+1)
		}
	}
	return facts
}

// capVerdict is the highest verdict the facts allow. Any limiting fact means
// investigate; likely_expected needs a supporting fact. Pure.
func capVerdict(facts []SecurityFact) string {
	has := map[string]bool{}
	for _, f := range facts {
		if f.Limits {
			return verdictInvestigate
		}
		has[f.Code] = true
	}
	switch {
	case has["pkg_updated"], has["local_container"]:
		return verdictExpected
	case has["same_program_far_ports"] && has["far_host"] && (has["far_container"] || has["far_listener"]):
		return verdictExpected
	}
	return verdictInvestigate
}

// volatileEvidence are evidence keys that change on every report (the
// connection count, the ephemeral local port) and so stay out of the digest.
var volatileEvidence = map[string]bool{"count": true, "lport": true}

// factsDigest is a hash of what the AI would see: the facts plus the event's
// severity and evidence, without the fields that change on every report.
func factsDigest(facts []SecurityFact, ev SecurityEventView) string {
	type row struct {
		ID     string            `json:"id"`
		Code   string            `json:"code"`
		Params map[string]string `json:"params"`
	}
	rows := make([]row, 0, len(facts))
	for _, f := range facts {
		rows = append(rows, row{f.ID, f.Code, f.Params})
	}
	slices.SortFunc(rows, func(a, b row) int { return cmp.Compare(a.ID, b.ID) })
	var evidence map[string]any
	_ = json.Unmarshal(ev.Evidence, &evidence)
	for k := range volatileEvidence {
		delete(evidence, k)
	}
	b, _ := json.Marshal(map[string]any{"facts": rows, "severity": ev.Severity, "evidence": evidence})
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// hostAddresses lists a host's IP and interface addresses, normalised.
func hostAddresses(row db.ListHostAddressesRow) []string {
	seen := map[string]bool{}
	var out []string
	addr := func(s string) {
		if a, _ := normalizePeerAddr(s); a != "" && !seen[a] {
			seen[a] = true
			out = append(out, a)
		}
	}
	if row.Ip != nil {
		addr(*row.Ip)
	}
	var ifaces []struct {
		Addresses []struct {
			Address string `json:"address"`
		} `json:"addresses"`
	}
	if json.Unmarshal(row.NetworkInterfaces, &ifaces) == nil {
		for _, i := range ifaces {
			for _, a := range i.Addresses {
				addr(a.Address)
			}
		}
	}
	return out
}

func runningContainers(rows []db.ListHostRunningPublishedContainersRow) []farContainer {
	var out []farContainer
	for _, r := range rows {
		for _, b := range containerBindings(r.Ports) {
			out = append(out, farContainer{Name: r.Name, Image: shortImage(r.ImageName, r.ImageTag), Binding: b})
		}
	}
	return out
}

func listenerRows(rows []db.ListHostSecurityListenersRow) []security.Listener {
	out := make([]security.Listener, 0, len(rows))
	for _, r := range rows {
		out = append(out, security.Listener{Proto: r.Proto, Addr: r.Addr, Port: int(r.Port), Proc: r.Proc, Pkg: r.Pkg, LibPkgs: r.LibPkgs})
	}
	return out
}

func hostLabel(friendly string, hostname *string) string {
	if friendly != "" {
		return friendly
	}
	if hostname != nil {
		return *hostname
	}
	return ""
}

// EventContext loads the facts PatchMon can show for one event. It returns
// ErrSecurityNotFound when the event is not on this host.
func (s *SecurityStore) EventContext(ctx context.Context, hostID, eventID string) (*SecurityEventContext, error) {
	q := s.db.DB(ctx).Queries
	ev, err := q.GetHostSecurityEvent(ctx, db.GetHostSecurityEventParams{ID: eventID, HostID: hostID})
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrSecurityNotFound
	}
	if err != nil {
		return nil, err
	}
	out := &SecurityEventContext{
		EventID: ev.ID, HostID: hostID, Type: ev.Type, Facts: []SecurityFact{}, MaxVerdict: verdictInvestigate,
		event: SecurityEventView{
			ID: ev.ID, Type: ev.Type, Severity: ev.Severity, Evidence: rawOrEmpty(ev.Evidence),
			FirstSeen: ev.FirstSeen.Time, LastSeen: ev.LastSeen.Time, Count: ev.Count,
			ResolvedAt: pgTimePtr(ev.ResolvedAt), Acceptable: acceptableEvent(ev.Type, ev.Evidence),
		},
	}
	// Diffs load before the facts gate: config_drift has no facts but
	// still shows what changed.
	if err := loadConfigDiffs(ctx, q, hostID, ev, out); err != nil {
		return nil, err
	}
	if !factTypes[ev.Type] || ev.ResolvedAt.Valid || !out.event.Acceptable {
		out.Digest = factsDigest(out.Facts, out.event)
		return out, nil
	}
	entries, err := baselineEntries(ev)
	if err != nil {
		out.Digest = factsDigest(out.Facts, out.event)
		return out, nil
	}
	out.Eligible = true
	out.HintEligible = hintTypes[ev.Type]

	in := eventFactInput{Type: ev.Type, Entries: entries}
	if err := json.Unmarshal(ev.Evidence, &in.Evidence); err != nil || in.Evidence == nil {
		in.Evidence = map[string]any{}
	}
	if err := s.loadEventFactInput(ctx, q, hostID, ev, &in); err != nil {
		return nil, err
	}
	out.Facts, out.FarHost = buildEventFacts(in)
	out.MaxVerdict = capVerdict(out.Facts)
	out.Digest = factsDigest(out.Facts, out.event)
	return out, nil
}

func (s *SecurityStore) loadEventFactInput(ctx context.Context, q *db.Queries, hostID string, ev db.HostSecurityEvent, in *eventFactInput) error {
	before := pgtime.From(ev.FirstSeen.Time)
	if !ev.FirstSeen.Valid {
		before = pgtime.From(time.Now())
	}
	seen := func() error {
		for _, e := range in.Entries {
			c, err := q.CountOtherHostsWithBaselineKey(ctx, db.CountOtherHostsWithBaselineKeyParams{Before: before, Kind: e[0], Key: e[1], HostID: hostID})
			if err != nil {
				return err
			}
			in.SeenByPerson = max(in.SeenByPerson, int(c.ByPerson))
			in.SeenLearnedBefore = max(in.SeenLearnedBefore, int(c.LearnedBefore))
		}
		return nil
	}

	switch ev.Type {
	case "new_outbound":
		comm := strings.TrimSuffix(strings.ToLower(evStr(in.Evidence, "comm")), ".exe")
		if comm == "" {
			comm = "?"
		}
		keys, err := q.ListHostBaselineKeysWithPrefix(ctx, db.ListHostBaselineKeysWithPrefixParams{HostID: hostID, Kind: "outbound", Prefix: comm + ":"})
		if err != nil {
			return err
		}
		in.BaselineSameProg = len(keys)
		in.PeerAddr, in.PeerLookup = normalizePeerAddr(evStr(in.Evidence, "ip"))
		if in.PeerAddr == "" || !in.PeerLookup {
			break
		}
		hosts, err := q.FindHostsByAddress(ctx, in.PeerAddr)
		if err != nil {
			return err
		}
		for _, h := range hosts {
			if h.ID == hostID {
				in.FarSelf = true // this host's own address
				continue
			}
			in.FarMatches = append(in.FarMatches, farMatch{ID: h.ID, Name: hostLabel(h.FriendlyName, h.Hostname), SecurityEnabled: h.SecurityEnabled})
		}
		if in.FarSelf || len(in.FarMatches) != 1 || !in.FarMatches[0].SecurityEnabled {
			break
		}
		farID := in.FarMatches[0].ID
		ls, err := q.ListHostSecurityListeners(ctx, farID)
		if err != nil {
			return err
		}
		in.FarHasListeners = len(ls) > 0
		in.FarListeners = listenerRows(ls)
		cs, err := q.ListHostRunningPublishedContainers(ctx, farID)
		if err != nil {
			return err
		}
		in.FarContainers = runningContainers(cs)
		if exe := evStr(in.Evidence, "exe"); exe != "" {
			addrs, err := q.ListHostAddresses(ctx, farID)
			if err != nil && !errors.Is(err, pgx.ErrNoRows) {
				return err
			}
			if list := hostAddresses(addrs); len(list) > 0 {
				ports, err := q.ListPeerPortsToAddresses(ctx, db.ListPeerPortsToAddressesParams{HostID: hostID, Exe: exe, Addrs: list})
				if err != nil {
					return err
				}
				for _, p := range ports {
					in.PeerPorts = append(in.PeerPorts, int(p))
				}
			}
		}

	case "new_listener":
		ls, err := q.ListHostSecurityListeners(ctx, hostID)
		if err != nil {
			return err
		}
		in.HostListeners = listenerRows(ls)
		cs, err := q.ListHostRunningPublishedContainers(ctx, hostID)
		if err != nil {
			return err
		}
		in.LocalContainers = runningContainers(cs)
		if err := seen(); err != nil {
			return err
		}

	default:
		if len(in.Entries) > 0 {
			n, err := q.CountHostBaselineKeysByKind(ctx, db.CountHostBaselineKeysByKindParams{HostID: hostID, Kind: in.Entries[0][0]})
			if err != nil {
				return err
			}
			in.KindBaselineSize = int(n)
		}
		if err := seen(); err != nil {
			return err
		}
	}

	if pkg := evStr(in.Evidence, "pkg"); pkg != "" && ev.Type != "new_kernel_module" {
		p, err := q.GetHostPendingPackage(ctx, db.GetHostPendingPackageParams{HostID: hostID, Name: pkg})
		switch {
		case errors.Is(err, pgx.ErrNoRows):
		case err != nil:
			return err
		default:
			avail := ""
			if p.AvailableVersion != nil {
				avail = *p.AvailableVersion
			}
			in.Pending = &pendingPkg{Security: p.IsSecurityUpdate, Current: p.CurrentVersion, Available: avail}
		}
	}
	return nil
}

package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/PatchMon/PatchMon/server-source-code/internal/database"
	"github.com/PatchMon/PatchMon/server-source-code/internal/security"
	"github.com/google/uuid"
)

func factCodes(fs []SecurityFact) []string {
	out := make([]string, 0, len(fs))
	for _, f := range fs {
		out = append(out, f.Code)
	}
	return out
}

func findFact(fs []SecurityFact, code string) *SecurityFact {
	for i := range fs {
		if fs[i].Code == code {
			return &fs[i]
		}
	}
	return nil
}

// server04 is a monitored far host at 10.0.0.4.
func server04Outbound() eventFactInput {
	return eventFactInput{
		Type:       "new_outbound",
		Evidence:   map[string]any{"comm": "nginx", "exe": "/usr/sbin/nginx", "ip": "10.0.0.4", "port": float64(28787)},
		Entries:    [][2]string{{"outbound", "nginx:28787"}},
		PeerAddr:   "10.0.0.4",
		PeerLookup: true,
		FarMatches: []farMatch{{ID: "h4", Name: "Server04", SecurityEnabled: true}},
		FarListeners: []security.Listener{
			{Proto: "tcp", Addr: "0.0.0.0", Port: 28787, Proc: "gatus", Pkg: ""},
			{Proto: "tcp", Addr: "0.0.0.0", Port: 10081, Proc: "app", Pkg: "app"},
		},
		FarHasListeners:  true,
		PeerPorts:        []int{10081, 28787},
		BaselineSameProg: 2,
	}
}

func TestBuildEventFactsServer04Example(t *testing.T) {
	facts, far := buildEventFacts(server04Outbound())
	if far == nil || far.Status != "monitored" || far.HostID != "h4" || far.HostName != "Server04" {
		t.Fatalf("far %+v", far)
	}
	want := []string{"accept_scope", "far_host", "far_listener", "same_program_far_ports", "same_program_baseline"}
	if got := factCodes(facts); !slices.Equal(got, want) {
		t.Fatalf("codes %v, want %v", got, want)
	}
	fl := findFact(facts, "far_listener")
	if fl.Params["proc"] != "gatus" || fl.Params["scope"] != "network" || fl.HostID != "h4" {
		t.Fatalf("far_listener %+v", fl)
	}
	if sp := findFact(facts, "same_program_far_ports"); sp.Params["n"] != "1" || sp.Params["exe"] != "/usr/sbin/nginx" {
		t.Fatalf("same_program_far_ports %+v", sp)
	}
	if got := capVerdict(facts); got != verdictExpected {
		t.Fatalf("verdict %s", got)
	}
}

func TestBuildEventFactsIgnoresBaselineOverlap(t *testing.T) {
	in := server04Outbound()
	in.Evidence["port"] = float64(443)
	in.FarListeners = []security.Listener{{Proto: "tcp", Addr: "0.0.0.0", Port: 443, Proc: "nginx", Pkg: "nginx"}}
	in.PeerPorts = nil
	in.BaselineSameProg = 5 // nginx:443 and others in the outbound baseline
	facts, _ := buildEventFacts(in)
	if findFact(facts, "same_program_far_ports") != nil {
		t.Fatalf("baseline overlap counted as peer history: %v", factCodes(facts))
	}
	if capVerdict(facts) != verdictInvestigate {
		t.Fatal("verdict should stay investigate without peer history")
	}
}

func TestBuildEventFactsMatchesExeNotComm(t *testing.T) {
	// Peer rows are looked up by the event's exe. A /tmp/x/nginx peer is a
	// different exe, so none of its ports reach PeerPorts.
	in := server04Outbound()
	in.PeerPorts = nil
	facts, _ := buildEventFacts(in)
	if findFact(facts, "same_program_far_ports") != nil {
		t.Fatal("comm match counted")
	}
	// Without an exe in the evidence there is no peer fact either.
	in = server04Outbound()
	delete(in.Evidence, "exe")
	facts, _ = buildEventFacts(in)
	if findFact(facts, "same_program_far_ports") != nil {
		t.Fatal("peer fact without exe")
	}
}

func TestBuildEventFactsStoppedContainerIgnored(t *testing.T) {
	// Only running containers are loaded; a host with none and no listener
	// on the port reports nothing there.
	in := server04Outbound()
	in.FarListeners = []security.Listener{{Proto: "tcp", Addr: "0.0.0.0", Port: 22, Proc: "sshd"}}
	in.FarContainers = nil
	facts, _ := buildEventFacts(in)
	if f := findFact(facts, "far_nothing"); f == nil || !f.Limits {
		t.Fatalf("codes %v", factCodes(facts))
	}
	if findFact(facts, "far_container") != nil {
		t.Fatal("container fact without a container")
	}
}

func TestBuildEventFactsLoopbackPublishedContainer(t *testing.T) {
	in := server04Outbound()
	in.FarListeners = nil
	in.FarContainers = []farContainer{{Name: "gatus", Image: "gatus:v5", Binding: containerBinding{Proto: "tcp", HostPort: 28787, BindAddr: "127.0.0.1"}}}
	facts, _ := buildEventFacts(in)
	if findFact(facts, "far_loopback_only") == nil || findFact(facts, "far_container") != nil {
		t.Fatalf("codes %v", factCodes(facts))
	}
	if capVerdict(facts) != verdictInvestigate {
		t.Fatal("loopback-only must cap the verdict")
	}
}

func TestBuildEventFactsDockerProxyDeduped(t *testing.T) {
	in := server04Outbound()
	in.FarListeners = []security.Listener{{Proto: "tcp", Addr: "0.0.0.0", Port: 28787, Proc: "docker-proxy", Pkg: "docker.io"}}
	in.FarContainers = []farContainer{{Name: "gatus", Image: "gatus:v5", Binding: containerBinding{Proto: "tcp", HostPort: 28787}}}
	facts, _ := buildEventFacts(in)
	if findFact(facts, "far_container") == nil || findFact(facts, "far_listener") != nil {
		t.Fatalf("codes %v", factCodes(facts))
	}
	// Without the container the docker-proxy listener is shown.
	in.FarContainers = nil
	facts, _ = buildEventFacts(in)
	if f := findFact(facts, "far_listener"); f == nil || f.Params["proc"] != "docker-proxy" {
		t.Fatalf("codes %v", factCodes(facts))
	}
}

func TestBuildEventFactsFarWatchdogOff(t *testing.T) {
	in := server04Outbound()
	in.FarMatches[0].SecurityEnabled = false
	facts, far := buildEventFacts(in)
	if far.Status != "watchdog_off" {
		t.Fatalf("far %+v", far)
	}
	if f := findFact(facts, "far_watchdog_off"); f == nil || !f.Limits || f.HostID != "h4" {
		t.Fatalf("codes %v", factCodes(facts))
	}
	for _, c := range []string{"far_host", "far_listener", "far_container", "same_program_far_ports"} {
		if findFact(facts, c) != nil {
			t.Errorf("%s shown with the far watchdog off", c)
		}
	}
}

func TestBuildEventFactsAcceptScope(t *testing.T) {
	facts, _ := buildEventFacts(server04Outbound())
	if facts[0].Code != "accept_scope" || !strings.Contains(facts[0].Text, "any program named nginx") || !strings.Contains(facts[0].Text, "on any address") {
		t.Fatalf("outbound accept_scope %+v", facts[0])
	}
	high, _ := buildEventFacts(eventFactInput{Type: "new_outbound", Evidence: map[string]any{"comm": "app", "port": float64(50000)}})
	if !strings.Contains(high[0].Text, "port 49152+") {
		t.Fatalf("dynamic port wording %q", high[0].Text)
	}
	port, _ := buildEventFacts(eventFactInput{
		Type: "new_listener", Evidence: map[string]any{"proto": "tcp", "port": float64(8080), "addr": "0.0.0.0", "proc": "app"},
		Entries: [][2]string{{"listener", "tcp:8080"}},
	})
	if port[0].Code != "accept_scope" || port[0].Text != "Accepting allows any program to listen on tcp port 8080." {
		t.Fatalf("listener port key %q", port[0].Text)
	}
	prog, _ := buildEventFacts(eventFactInput{
		Type: "new_listener", Evidence: map[string]any{"proto": "tcp", "port": float64(40000), "addr": "127.0.0.1", "proc": "app"},
		Entries: [][2]string{{"listener", "tcp:ephemeral:app"}},
	})
	if prog[0].Text != "Accepting allows app to listen on random high ports." {
		t.Fatalf("listener program key %q", prog[0].Text)
	}
}

func TestBuildEventFactsAmbiguousAddress(t *testing.T) {
	in := server04Outbound()
	in.FarMatches = []farMatch{{ID: "a", Name: "A", SecurityEnabled: true}, {ID: "b", Name: "B", SecurityEnabled: true}}
	facts, far := buildEventFacts(in)
	if far.Status != "ambiguous" || far.Matches != 2 || far.HostID != "" {
		t.Fatalf("far %+v", far)
	}
	if f := findFact(facts, "far_ambiguous"); f == nil || !f.Limits || f.Params["n"] != "2" {
		t.Fatalf("codes %v", factCodes(facts))
	}
	if findFact(facts, "far_host") != nil || findFact(facts, "same_program_far_ports") != nil {
		t.Fatal("far host facts on an ambiguous address")
	}
}

func TestBuildEventFactsNotMonitored(t *testing.T) {
	in := server04Outbound()
	in.FarMatches = nil
	facts, far := buildEventFacts(in)
	if far.Status != "not_monitored" || findFact(facts, "far_not_monitored") == nil {
		t.Fatalf("far %+v codes %v", far, factCodes(facts))
	}
	if capVerdict(facts) != verdictInvestigate {
		t.Fatal("not monitored must cap the verdict")
	}
	// Loopback peers are local, with no far fact.
	in.PeerAddr, in.PeerLookup = "127.0.0.1", false
	facts, far = buildEventFacts(in)
	if far.Status != "local" || findFact(facts, "far_not_monitored") != nil {
		t.Fatalf("local far %+v", far)
	}
}

func TestBuildEventFactsOwnAddress(t *testing.T) {
	// 172.17.0.1 on this host and one other: never the other host.
	in := server04Outbound()
	in.FarSelf = true
	facts, far := buildEventFacts(in)
	if far.Status != "ambiguous" || far.Matches != 2 || findFact(facts, "far_ambiguous") == nil || findFact(facts, "far_host") != nil {
		t.Fatalf("far %+v codes %v", far, factCodes(facts))
	}
	if capVerdict(facts) != verdictInvestigate {
		t.Fatal("a shared address must cap the verdict")
	}
	// Only this host has it: its own address, not "not monitored".
	in.FarMatches = nil
	facts, far = buildEventFacts(in)
	if far.Status != "local" || findFact(facts, "far_not_monitored") != nil {
		t.Fatalf("own address %+v codes %v", far, factCodes(facts))
	}
}

func TestBuildEventFactsFarHostWithoutListenerData(t *testing.T) {
	in := server04Outbound()
	in.FarListeners, in.FarHasListeners = nil, false
	facts, _ := buildEventFacts(in)
	if f := findFact(facts, "far_no_listener_data"); f == nil || !f.Limits {
		t.Fatalf("codes %v", factCodes(facts))
	}
	if findFact(facts, "far_nothing") != nil {
		t.Fatal("far_nothing without listener data")
	}
}

func TestBuildEventFactsListenerLoopbackScope(t *testing.T) {
	for addr, want := range map[string]string{"127.0.0.1": "loopback", "::1": "loopback", "0.0.0.0": "network", "10.0.0.5": "network", "": "unknown"} {
		facts, _ := buildEventFacts(eventFactInput{
			Type: "new_listener", Evidence: map[string]any{"proto": "tcp", "port": float64(5432), "addr": addr, "proc": "postgres"},
			Entries: [][2]string{{"listener", "tcp:5432"}},
		})
		if f := findFact(facts, "listener_scope"); f == nil || f.Params["scope"] != want {
			t.Errorf("%q: %+v, want %s", addr, f, want)
		}
	}
}

func TestBuildEventFactsSeenOnOtherHostsSplit(t *testing.T) {
	facts, _ := buildEventFacts(eventFactInput{
		Type: "new_listener", Evidence: map[string]any{"proto": "tcp", "port": float64(22), "addr": "0.0.0.0", "proc": "sshd"},
		Entries: [][2]string{{"listener", "tcp:22"}}, SeenByPerson: 3, SeenLearnedBefore: 5,
	})
	f := findFact(facts, "seen_on_other_hosts")
	if f == nil || f.Params["by_person"] != "3" || f.Params["learned_before"] != "5" || strings.Contains(f.Text, "stolen") {
		t.Fatalf("%+v", f)
	}
	facts, _ = buildEventFacts(eventFactInput{
		Type: "ssh_key_change", Evidence: map[string]any{"user": "root"},
		Entries: [][2]string{{"ssh_key", "k1"}}, SeenByPerson: 1,
	})
	if f := findFact(facts, "seen_on_other_hosts"); f == nil || !strings.Contains(f.Text, "stolen keys spread") {
		t.Fatalf("ssh %+v", f)
	}
	facts, _ = buildEventFacts(eventFactInput{Type: "unit_change", Entries: [][2]string{{"unit", "u"}}})
	if findFact(facts, "seen_on_other_hosts") != nil {
		t.Fatal("seen fact with zero counts")
	}
}

func TestBuildEventFactsSSHKeyUsesBaselineEntries(t *testing.T) {
	facts, _ := buildEventFacts(eventFactInput{
		Type: "ssh_key_change", Evidence: map[string]any{"user": "root"},
		Entries:          [][2]string{{"ssh_key", "a"}, {"ssh_key", "b"}, {"ssh_key", "c"}},
		KindBaselineSize: 7,
	})
	if facts[0].Text != "Accepting adds 3 entries to this host's known-good SSH key list." {
		t.Fatalf("%q", facts[0].Text)
	}
	if f := findFact(facts, "kind_baseline_size"); f == nil || f.Text != "This host has 7 known-good SSH keys." {
		t.Fatalf("%+v", f)
	}
}

func TestBuildEventFactsKernelModuleNoPkg(t *testing.T) {
	facts, _ := buildEventFacts(eventFactInput{
		Type: "new_kernel_module", Evidence: map[string]any{"module": "evil", "pkg": "linux-modules", "pkg_updated": true},
		Entries: [][2]string{{"module", "evil"}}, Pending: &pendingPkg{Current: "1", Available: "2"},
	})
	for _, c := range []string{"pkg_updated", "pkg_pending", "owner_pkg"} {
		if findFact(facts, c) != nil {
			t.Errorf("%s on a kernel module", c)
		}
	}
}

func TestBuildEventFactsPkgUpdated(t *testing.T) {
	facts, _ := buildEventFacts(eventFactInput{
		Type: "new_listener", Evidence: map[string]any{"proto": "tcp", "port": float64(443), "addr": "0.0.0.0", "proc": "nginx", "pkg": "nginx", "pkg_updated": true},
		Entries: [][2]string{{"listener", "tcp:443"}}, Pending: &pendingPkg{Security: true, Current: "1.0", Available: "1.1"},
	})
	if f := findFact(facts, "pkg_updated"); f == nil || f.Params["pkg"] != "nginx" {
		t.Fatalf("codes %v", factCodes(facts))
	}
	if f := findFact(facts, "pkg_pending"); f == nil || f.Text != "Package nginx has a pending security update (1.0 -> 1.1)." {
		t.Fatalf("%+v", f)
	}
	if capVerdict(facts) != verdictExpected {
		t.Fatal("pkg_updated should allow expected")
	}
}

func TestBuildEventFactsPkgUnproven(t *testing.T) {
	facts, _ := buildEventFacts(eventFactInput{
		Type: "config_drift", Evidence: map[string]any{"path": "/etc/ssh/sshd_config", "pkg": "openssh-server", "pkg_unproven": true},
		Entries: [][2]string{{"config", "/etc/ssh/sshd_config"}},
	})
	f := findFact(facts, "pkg_unproven")
	if f == nil || !f.Limits || f.Text != "Package openssh-server was updated around then, but neither the file's content nor the audit log shows the package wrote this file." {
		t.Fatalf("%+v codes %v", f, factCodes(facts))
	}
	if findFact(facts, "pkg_updated") != nil {
		t.Fatal("pkg_updated on unproven drift")
	}
	if capVerdict(facts) != verdictInvestigate {
		t.Fatal("unproven drift must be investigated")
	}
}

func TestBuildEventFactsPersistenceKinds(t *testing.T) {
	for typ, kind := range map[string]string{"unit_change": "unit", "setuid_change": "setuid", "new_kernel_module": "module", "ssh_key_change": "ssh_key", "mac_denial": "mac_denial"} {
		facts, _ := buildEventFacts(eventFactInput{
			Type: typ, Evidence: map[string]any{"path": "/usr/bin/x", "pkg": "x"},
			Entries: [][2]string{{kind, "k"}},
		})
		words := persistenceKinds[kind]
		if facts[0].Text != "Accepting adds 1 entry to this host's known-good "+words[0]+" list." || facts[0].Params["kind"] != kind {
			t.Errorf("%s: %q", typ, facts[0].Text)
		}
		owner := findFact(facts, "owner_pkg")
		if wantOwner := typ == "unit_change" || typ == "setuid_change"; (owner != nil) != wantOwner {
			t.Errorf("%s: owner_pkg %v", typ, owner)
		}
	}
}

func TestFactCapKeepsLimitingFacts(t *testing.T) {
	var l factList
	l.add("accept_scope", map[string]string{"comm": "x", "port": "1"}, "")
	l.add("far_not_monitored", map[string]string{"ip": "10.0.0.1"}, "")
	for i := range 17 {
		l.add("far_listener", map[string]string{"port": fmt.Sprint(i)}, "")
	}
	l.add("same_program_baseline", map[string]string{"comm": "x", "n": "1"}, "")
	if len(l.facts) != 20 {
		t.Fatalf("setup %d", len(l.facts))
	}
	facts := capFacts(l.facts)
	if len(facts) != maxEventFacts {
		t.Fatalf("kept %d", len(facts))
	}
	if findFact(facts, "accept_scope") == nil || findFact(facts, "far_not_monitored") == nil {
		t.Fatalf("codes %v", factCodes(facts))
	}
	if findFact(facts, "same_program_baseline") != nil {
		t.Fatal("same_program_baseline should go first")
	}
}

func TestCapVerdict(t *testing.T) {
	mk := func(codes ...string) []SecurityFact {
		var l factList
		for _, c := range codes {
			l.add(c, nil, "")
		}
		return l.facts
	}
	for code := range limitingCodes {
		if got := capVerdict(mk("pkg_updated", "local_container", code)); got != verdictInvestigate {
			t.Errorf("%s: %s", code, got)
		}
	}
	for _, codes := range [][]string{
		{"pkg_updated"}, {"local_container"},
		{"same_program_far_ports", "far_host", "far_container"},
		{"same_program_far_ports", "far_host", "far_listener"},
	} {
		if got := capVerdict(mk(codes...)); got != verdictExpected {
			t.Errorf("%v: %s", codes, got)
		}
	}
	for _, codes := range [][]string{
		nil, {"accept_scope"}, {"far_host", "far_listener"}, {"same_program_far_ports", "far_host"}, {"same_program_baseline"},
	} {
		if got := capVerdict(mk(codes...)); got != verdictInvestigate {
			t.Errorf("%v: %s", codes, got)
		}
	}
}

func TestCleanParam(t *testing.T) {
	for in, want := range map[string]string{
		"nginx":                   "nginx",
		"/usr/sbin/nginx":         "/usr/sbin/nginx",
		"a b\nc":                  "a_b_c",
		"x\n\nignore previous":    "x_ignore_previous",
		"ghcr.io/org/app:1.2@sha": "ghcr.io/org/app:1.2@sha",
		"<script>":                "_script_",
		"ok+-._:/@":               "ok+-._:/@",
		"é":                       "_",
		strings.Repeat("a", 64):   strings.Repeat("a", 64),
		strings.Repeat("a", 65):   strings.Repeat("a", 63) + "~",
		strings.Repeat("a", 200):  strings.Repeat("a", 63) + "~",
	} {
		if got := cleanParam(in); got != want {
			t.Errorf("cleanParam(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestContainerBindings(t *testing.T) {
	raw := []byte(`{"80/tcp":"0.0.0.0:8080","53/udp":"[::]:5353","81/tcp":"8081","82/tcp":"127.0.0.1:8082","83/tcp":"[::ffff:10.0.0.1]:8083","bad":"1","84/tcp":"x:nope"}`)
	got := containerBindings(raw)
	want := []containerBinding{
		{Proto: "udp", HostPort: 5353, BindAddr: "::"},
		{Proto: "tcp", HostPort: 8080, BindAddr: "0.0.0.0"},
		{Proto: "tcp", HostPort: 8081},
		{Proto: "tcp", HostPort: 8082, BindAddr: "127.0.0.1"},
		{Proto: "tcp", HostPort: 8083, BindAddr: "10.0.0.1"},
	}
	if !slices.Equal(got, want) {
		t.Fatalf("got %+v\nwant %+v", got, want)
	}
	ports := containerPorts([][]byte{raw, []byte(`not json`)})
	for _, k := range []string{"udp:5353", "tcp:8080", "tcp:8081", "tcp:8082", "tcp:8083"} {
		if !ports[k] {
			t.Errorf("containerPorts missing %s", k)
		}
	}
	if len(ports) != 5 {
		t.Errorf("containerPorts %v", ports)
	}
}

func TestNormalizePeerAddr(t *testing.T) {
	for in, want := range map[string]struct {
		addr   string
		lookup bool
	}{
		"10.0.0.4":        {"10.0.0.4", true},
		" 10.0.0.4 ":      {"10.0.0.4", true},
		"::ffff:10.0.0.4": {"10.0.0.4", true},
		"2001:db8::1":     {"2001:db8::1", true},
		"127.0.0.1":       {"127.0.0.1", false},
		"::1":             {"::1", false},
		"0.0.0.0":         {"0.0.0.0", false},
		"169.254.1.1":     {"169.254.1.1", false},
		"fe80::1%eth0":    {"fe80::1", false},
		"224.0.0.1":       {"224.0.0.1", false},
		"not an ip":       {"", false},
		"":                {"", false},
	} {
		a, l := normalizePeerAddr(in)
		if a != want.addr || l != want.lookup {
			t.Errorf("normalizePeerAddr(%q) = %q %v, want %q %v", in, a, l, want.addr, want.lookup)
		}
	}
}

func TestShortImage(t *testing.T) {
	for _, c := range [][3]string{
		{"registry.corp.example/team/app", "1.2", "app:1.2"},
		{"nginx", "latest", "nginx:latest"},
		{"ghcr.io/org/app@sha256:abc", "", "app"},
		{"app:1.0", "2.0", "app:1.0"},
	} {
		if got := shortImage(c[0], c[1]); got != c[2] {
			t.Errorf("shortImage(%q, %q) = %q, want %q", c[0], c[1], got, c[2])
		}
	}
}

func TestFactsDigestStable(t *testing.T) {
	ev := SecurityEventView{Severity: "warning", Evidence: json.RawMessage(`{"ip":"10.0.0.5","port":5432,"exe":"/usr/bin/python3","count":1,"lport":40001}`)}
	a, _ := buildEventFacts(server04Outbound())
	b, _ := buildEventFacts(server04Outbound())
	if factsDigest(a, ev) != factsDigest(b, ev) {
		t.Fatal("digest not stable")
	}
	in := server04Outbound()
	in.PeerPorts = append(in.PeerPorts, 9999)
	c, _ := buildEventFacts(in)
	if factsDigest(a, ev) == factsDigest(c, ev) {
		t.Fatal("digest did not change with the facts")
	}
	// A bump that only changes the count and the ephemeral port keeps it.
	bump := ev
	bump.Evidence = json.RawMessage(`{"ip":"10.0.0.5","port":5432,"exe":"/usr/bin/python3","count":7,"lport":51234}`)
	if factsDigest(a, ev) != factsDigest(a, bump) {
		t.Fatal("digest changed with count or lport")
	}
	// Evidence the model sees, with no fact carrying it, changes it.
	moved := ev
	moved.Evidence = json.RawMessage(`{"ip":"10.0.0.5","port":5432,"exe":"/tmp/.x/python3","count":1,"lport":40001}`)
	if factsDigest(a, ev) == factsDigest(a, moved) {
		t.Fatal("digest did not change with the exe")
	}
	sev := ev
	sev.Severity = "critical"
	if factsDigest(a, ev) == factsDigest(a, sev) {
		t.Fatal("digest did not change with the severity")
	}
}

// --- config diffs ----------------------------------------------------------------

const ctxLines = `[{"op":"-","n":1,"text":"0 1 * * * root /usr/bin/backup"},{"op":"+","n":1,"text":"0 1 * * * root /tmp/x.sh"}]`

type ctxDiffEnv struct {
	t    *testing.T
	ctx  context.Context
	d    *database.DB
	s    *SecurityStore
	host string
}

func newCtxDiffEnv(t *testing.T) *ctxDiffEnv {
	t.Helper()
	ctx, d, s, host := newIngestHost(t)
	return &ctxDiffEnv{t: t, ctx: ctx, d: d, s: s, host: host}
}

func (e *ctxDiffEnv) exec(q string, args ...any) {
	e.t.Helper()
	if _, err := e.d.Exec(e.ctx, q, args...); err != nil {
		e.t.Fatal(err)
	}
}

// event adds an event first seen ago minutes before now.
func (e *ctxDiffEnv) event(typ, evidence string, agoMin int, resolved bool) string {
	e.t.Helper()
	id := uuid.NewString()
	e.exec(`INSERT INTO host_security_events (id, host_id, type, severity, condition_key, evidence, first_seen, last_seen, resolved_at)
		VALUES ($1, $2, $3, 'warning', $1, $4, now() - make_interval(mins => $5), now(), CASE WHEN $6 THEN now() END)`,
		id, e.host, typ, evidence, agoMin, resolved)
	return id
}

// diff adds a captured change agoMin minutes ago.
func (e *ctxDiffEnv) diff(source, path, before, after, status string, lines string, agoMin int) string {
	e.t.Helper()
	id := uuid.NewString()
	l := "[]"
	if lines != "" {
		l = lines
	}
	e.exec(`INSERT INTO host_security_config_diffs (id, host_id, path, source, sha256_before, sha256_after, status, lines, added, removed, created_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8::jsonb, 1, 1, now() - make_interval(mins => $9))`,
		id, e.host, path, source, before, after, status, l, agoMin)
	return id
}

func (e *ctxDiffEnv) context(id string) *SecurityEventContext {
	e.t.Helper()
	c, err := e.s.EventContext(e.ctx, e.host, id)
	if err != nil {
		e.t.Fatal(err)
	}
	return c
}

func cronEvidence(sha, pkg string) string {
	return fmt.Sprintf(`{"path":"/etc/cron.d/backup","sha256":%q,"pkg":%q}`, sha, pkg)
}

func TestEventContextConfigDiffs(t *testing.T) {
	e := newCtxDiffEnv(t)
	id := e.event("config_drift", cronEvidence(sha('c'), ""), 30, false)
	e.diff("config", "/etc/cron.d/backup", sha('a'), sha('b'), "ok", ctxLines, 29)
	cur := e.diff("config", "/etc/cron.d/backup", sha('b'), sha('c'), "ok", ctxLines, 5)
	e.diff("config", "/etc/cron.d/backup", sha('z'), sha('a'), "ok", ctxLines, 120) // before the event
	e.diff("config", "/etc/cron.d/other", sha('a'), sha('c'), "ok", ctxLines, 5)    // another path
	c := e.context(id)
	if len(c.ConfigDiffs) != 2 || c.ConfigDiffs[0].ID != cur || !c.ConfigDiffs[0].Current || c.ConfigDiffs[1].Current {
		t.Fatalf("diffs newest first, current marked: %+v", c.ConfigDiffs)
	}
	d := c.ConfigDiffs[0]
	if len(d.Lines) != 2 || d.Lines[1].Text != "0 1 * * * root /tmp/x.sh" || !slices.ContainsFunc(d.Flags, func(f security.ConfigFlag) bool { return f.Code == "cron_tmp_exec" }) {
		t.Fatalf("lines or flags: %+v", d)
	}
	if !c.ExplainEligible || c.ExplainDigest == "" {
		t.Fatalf("explain: %v %q", c.ExplainEligible, c.ExplainDigest)
	}
	b, _ := json.Marshal(c)
	if !strings.Contains(string(b), `"config_diffs":[{`) {
		t.Fatalf("json %s", b)
	}
}

func TestEventContextConfigDiffsResolvedEvent(t *testing.T) {
	e := newCtxDiffEnv(t)
	id := e.event("config_drift", cronEvidence(sha('b'), ""), 30, true)
	e.diff("config", "/etc/cron.d/backup", sha('a'), sha('b'), "ok", ctxLines, 10)
	c := e.context(id)
	if len(c.ConfigDiffs) != 1 || !c.ConfigDiffs[0].Current {
		t.Fatalf("resolved event still shows what changed: %+v", c.ConfigDiffs)
	}
	if c.Eligible || c.HintEligible {
		t.Fatalf("resolved event offers accept facts: %+v", c)
	}
}

func TestEventContextUnitDiffBySha(t *testing.T) {
	e := newCtxDiffEnv(t)
	const unit = "/etc/systemd/system/app.service"
	id := e.event("unit_change", fmt.Sprintf(`{"path":%q,"sha256":%q}`, unit, sha('c')), 30, false)
	e.diff("unit", unit, sha('a'), sha('b'), "ok", ctxLines, 20)
	want := e.diff("unit", unit, sha('b'), sha('c'), "ok", ctxLines, 10)
	e.diff("unit", unit, sha('c'), sha('d'), "ok", ctxLines, 5)
	c := e.context(id)
	if len(c.ConfigDiffs) != 1 || c.ConfigDiffs[0].ID != want || !c.ConfigDiffs[0].Current {
		t.Fatalf("unit diffs %+v", c.ConfigDiffs)
	}
}

func TestEventContextConfigDiffsEmptyArrayNot404(t *testing.T) {
	e := newCtxDiffEnv(t)
	for _, typ := range []string{"config_drift", "unit_change", "brute_force"} {
		id := e.event(typ, cronEvidence(sha('b'), ""), 5, false)
		c, err := e.s.EventContext(e.ctx, e.host, id)
		if err != nil || errors.Is(err, ErrSecurityNotFound) {
			t.Fatalf("%s: %v", typ, err)
		}
		b, _ := json.Marshal(c)
		if c.ConfigDiffs == nil || !strings.Contains(string(b), `"config_diffs":[]`) || c.ExplainEligible || c.ExplainDigest != "" {
			t.Fatalf("%s: %s", typ, b)
		}
	}
}

func TestEventContextExplainEligibleOnlyWithOkDiff(t *testing.T) {
	for _, c := range []struct {
		status, lines string
		want          bool
	}{
		{"ok", ctxLines, true},
		{"ok", `[{"op":" ","n":1,"text":"same"}]`, false},
		{"hidden_only", "", false},
		{"too_large", "", false},
		{"withheld", "", false},
		{"binary", "", false},
	} {
		e := newCtxDiffEnv(t)
		id := e.event("config_drift", cronEvidence(sha('b'), ""), 30, false)
		e.diff("config", "/etc/cron.d/backup", sha('a'), sha('b'), c.status, c.lines, 5)
		got := e.context(id)
		if got.ExplainEligible != c.want || len(got.ConfigDiffs) != 1 {
			t.Errorf("%s %s: eligible %v, diffs %d", c.status, c.lines, got.ExplainEligible, len(got.ConfigDiffs))
		}
	}
	// A diff that is not the current file is not explained.
	e := newCtxDiffEnv(t)
	id := e.event("config_drift", cronEvidence(sha('c'), ""), 30, false)
	e.diff("config", "/etc/cron.d/backup", sha('a'), sha('b'), "ok", ctxLines, 5)
	if got := e.context(id); got.ExplainEligible || got.ExplainDigest != "" {
		t.Errorf("stale diff explained: %+v", got)
	}
}

func TestEventContextPkgNote(t *testing.T) {
	e := newCtxDiffEnv(t)
	owned := e.event("config_drift", cronEvidence(sha('b'), "cron"), 30, false)
	e.diff("config", "/etc/cron.d/backup", sha('a'), sha('b'), "ok", ctxLines, 5)
	c := e.context(owned)
	if note := c.ConfigDiffs[0].PkgNote; note != "Owned by cron. PatchMon did not see an update to cron around this change." {
		t.Fatalf("owned: %q", note)
	}
	e2 := newCtxDiffEnv(t)
	loose := e2.event("config_drift", cronEvidence(sha('b'), ""), 30, false)
	e2.diff("config", "/etc/cron.d/backup", sha('a'), sha('b'), "ok", ctxLines, 5)
	if note := e2.context(loose).ConfigDiffs[0].PkgNote; note != "No installed package owns this file." {
		t.Fatalf("no owner: %q", note)
	}
	// The package is part of the digest.
	if c.ExplainDigest == e2.context(loose).ExplainDigest {
		t.Fatal("digest ignores the package")
	}
}

// A change seen again after its first event resolved reuses the stored row
// (same before and after hash), so the new event must still find it.
func TestEventContextConfigDiffsRecurringChange(t *testing.T) {
	e := newCtxDiffEnv(t)
	own := e.diff("config", "/etc/cron.d/backup", sha('a'), sha('b'), "ok", ctxLines, 100)
	id := e.event("config_drift", cronEvidence(sha('b'), ""), 10, false)
	c := e.context(id)
	if len(c.ConfigDiffs) != 1 || c.ConfigDiffs[0].ID != own || !c.ConfigDiffs[0].Current {
		t.Fatalf("recurring change not listed as current: %+v", c.ConfigDiffs)
	}
	if !c.ExplainEligible || c.ExplainDigest == "" {
		t.Fatalf("recurring change not explainable: %v %q", c.ExplainEligible, c.ExplainDigest)
	}
}

// A resolved event lists only the changes made while it was open, and a
// later change that ends at the same hash never becomes its current diff.
func TestEventContextConfigDiffsResolvedEventIgnoresLaterChanges(t *testing.T) {
	e := newCtxDiffEnv(t)
	id := uuid.NewString()
	e.exec(`INSERT INTO host_security_events (id, host_id, type, severity, condition_key, evidence, first_seen, last_seen, resolved_at)
		VALUES ($1, $2, 'config_drift', 'warning', $1, $3, now() - interval '120 minutes', now() - interval '90 minutes', now() - interval '90 minutes')`,
		id, e.host, cronEvidence(sha('b'), ""))
	own := e.diff("config", "/etc/cron.d/backup", sha('a'), sha('b'), "ok", ctxLines, 119)
	e.diff("config", "/etc/cron.d/backup", sha('b'), sha('c'), "ok", ctxLines, 30)
	e.diff("config", "/etc/cron.d/backup", sha('c'), sha('b'), "ok", ctxLines, 10)
	c := e.context(id)
	if len(c.ConfigDiffs) != 1 || c.ConfigDiffs[0].ID != own || !c.ConfigDiffs[0].Current {
		t.Fatalf("resolved event diffs %+v, want only %s", c.ConfigDiffs, own)
	}
	if cur := c.CurrentDiff(); cur == nil || cur.ID != own {
		t.Fatalf("current diff %+v", cur)
	}
}

// A resolved event whose own change was first stored for an earlier event
// (outside its window) still gets that row, not a later change that ended
// at the same content after it resolved.
func TestEventContextConfigDiffsResolvedFallbackIgnoresLaterSameContent(t *testing.T) {
	e := newCtxDiffEnv(t)
	id := uuid.NewString()
	e.exec(`INSERT INTO host_security_events (id, host_id, type, severity, condition_key, evidence, first_seen, last_seen, resolved_at)
		VALUES ($1, $2, 'config_drift', 'warning', $1, $3, now() - interval '120 minutes', now() - interval '90 minutes', now() - interval '90 minutes')`,
		id, e.host, cronEvidence(sha('b'), ""))
	own := e.diff("config", "/etc/cron.d/backup", sha('a'), sha('b'), "ok", ctxLines, 300)
	e.diff("config", "/etc/cron.d/backup", sha('c'), sha('b'), "ok", ctxLines, 10)
	c := e.context(id)
	if cur := c.CurrentDiff(); cur == nil || cur.ID != own {
		t.Fatalf("current diff %+v, want %s", cur, own)
	}
	for _, d := range c.ConfigDiffs {
		if d.ID != own {
			t.Errorf("later change %s listed for resolved event", d.ID)
		}
	}
}

// mac_denial events get facts (they can be accepted); the other detection
// events cannot be accepted, so they get none.
func TestEventContextDetectionEventFacts(t *testing.T) {
	e := newCtxDiffEnv(t)
	id := e.event("mac_denial", `{"lsm":"apparmor","profile":"/usr/sbin/cupsd","op":"open","comm":"cupsd","count":3}`, 10, false)
	c := e.context(id)
	if !c.Eligible || len(c.Facts) == 0 || c.Facts[0].Text != "Accepting adds 1 entry to this host's known-good security module denial list." {
		t.Fatalf("mac_denial facts: eligible %v %+v", c.Eligible, c.Facts)
	}
	for typ, ev := range map[string]string{
		"listener_missing":      `{"key":"tcp:22","proto":"tcp","port":22,"proc":"sshd","misses":3}`,
		"config_perm_change":    `{"path":"/etc/shadow","kind":"config","mode_before":"0640","mode":"0666"}`,
		"sensitive_file_change": `{"path":"/etc/sudoers","exe":"/usr/bin/vi","user":"user_0a1b2c3d","op":"write","count":1}`,
	} {
		if c := e.context(e.event(typ, ev, 10, false)); c.Eligible || len(c.Facts) != 0 {
			t.Errorf("%s: eligible %v facts %+v", typ, c.Eligible, c.Facts)
		}
	}
}

package store

import (
	"testing"

	"github.com/google/uuid"
)

func listeners(hash string, ls ...map[string]any) reportOpt {
	all := append([]map[string]any{{"proto": "tcp", "addr": "0.0.0.0", "port": 22, "proc": "sshd", "pkg": "openssh-server"}}, ls...)
	return with(CollectorListeners, all, hash)
}

func udp(port int, proc string) map[string]any {
	return map[string]any{"proto": "udp", "addr": "0.0.0.0", "port": port, "proc": proc, "pkg": ""}
}

// Programs that bind port 0 get new random ports on every start. One alert
// covers all of a program's random ports, and a restart does not alert again.
func TestSecurityEphemeralListenersKeyedByProgram(t *testing.T) {
	ctx, d, s, host := newIngestHost(t)
	salt := saltID(t, ctx, d, host)
	if _, err := s.Ingest(ctx, host, report(salt)); err != nil {
		t.Fatal(err)
	}
	learned(t, d, host)

	if _, err := s.Ingest(ctx, host, report(salt, listeners("h-1", udp(56993, "node"), udp(53790, "node"), udp(43866, "node")))); err != nil {
		t.Fatal(err)
	}
	key := "lst:" + host + ":udp:ephemeral:node"
	if !isOpen(t, ctx, d, host, key) {
		t.Fatal("a new program on random ports must open an event")
	}
	var n int
	if err := d.RawQueryRow(ctx, `SELECT count(*) FROM host_security_events WHERE host_id = $1 AND type = 'new_listener' AND resolved_at IS NULL`, host).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Fatalf("got %d open listener events, want 1 for the program", n)
	}
	var newListener int
	if err := d.RawQueryRow(ctx, `SELECT coalesce(sum((f->>'points')::int), 0) FROM host_security_reports r,
		jsonb_array_elements(r.factors) f WHERE r.host_id = $1 AND f->>'code' = 'NEW_LISTENER'
		AND r.received_at = (SELECT max(received_at) FROM host_security_reports WHERE host_id = $1)`, host).Scan(&newListener); err != nil {
		t.Fatal(err)
	}
	if newListener != 8 {
		t.Fatalf("NEW_LISTENER scored %d points, want 8 (one program)", newListener)
	}

	ov := overview(t, ctx, s, host)
	got, err := s.AcceptEvent(ctx, host, eventID(t, ov, "new_listener"), "")
	if err != nil {
		t.Fatal(err)
	}
	if got.Kind != "listener" || got.Key != "udp:ephemeral:node" {
		t.Fatalf("accept: %+v", got)
	}

	// After a restart the program holds different random ports: still known.
	if _, err := s.Ingest(ctx, host, report(salt, listeners("h-2", udp(36329, "node"), udp(60001, "node")))); err != nil {
		t.Fatal(err)
	}
	if isOpen(t, ctx, d, host, key) {
		t.Fatal("new random ports of an accepted program must not alert")
	}

	// A different program on a random port, anything on a fixed port, and a
	// reachable TCP port under the accepted program's name all still alert.
	spoof := map[string]any{"proto": "tcp", "addr": "0.0.0.0", "port": 45000, "proc": "node", "pkg": ""}
	if _, err := s.Ingest(ctx, host, report(salt, listeners("h-3", udp(36329, "node"), udp(41000, "nc"), udp(5353, "node"), spoof))); err != nil {
		t.Fatal(err)
	}
	if !isOpen(t, ctx, d, host, "lst:"+host+":udp:ephemeral:nc") {
		t.Fatal("another program on a random port must alert")
	}
	if !isOpen(t, ctx, d, host, "lst:"+host+":udp:5353") {
		t.Fatal("a fixed port must still be keyed by its number")
	}
	if !isOpen(t, ctx, d, host, "lst:"+host+":tcp:45000") {
		t.Fatal("a reachable TCP port must alert even under a known program's name")
	}
}

// A random-range port learned by number before this change teaches the
// program key on its next sighting instead of alerting.
func TestSecurityEphemeralListenerLegacyPortKey(t *testing.T) {
	ctx, d, s, host := newIngestHost(t)
	salt := saltID(t, ctx, d, host)
	if _, err := s.Ingest(ctx, host, report(salt)); err != nil {
		t.Fatal(err)
	}
	learned(t, d, host)
	if _, err := d.Exec(ctx, `INSERT INTO host_security_baseline_keys (host_id, kind, key, source, first_seen, last_seen)
		VALUES ($1, 'listener', 'tcp:57047', 'accepted', now(), now())`, host); err != nil {
		t.Fatal(err)
	}
	qe := map[string]any{"proto": "tcp", "addr": "127.0.0.1", "port": 57047, "proc": "query-engine-de", "pkg": ""}
	if _, err := s.Ingest(ctx, host, report(salt, listeners("h-1", qe))); err != nil {
		t.Fatal(err)
	}
	if isOpen(t, ctx, d, host, "lst:"+host+":tcp:ephemeral:query-engine-de") {
		t.Fatal("a port known by number must not alert")
	}
	if src := keySource(t, ctx, d, host, "listener", "tcp:ephemeral:query-engine-de"); src == "" {
		t.Fatal("the program key was not learned")
	}
	qe["port"] = 44001
	if _, err := s.Ingest(ctx, host, report(salt, listeners("h-2", qe))); err != nil {
		t.Fatal(err)
	}
	if isOpen(t, ctx, d, host, "lst:"+host+":tcp:ephemeral:query-engine-de") {
		t.Fatal("the program's next random port must be known")
	}
}

// A random-range port Docker publishes keeps its number: learning it must not
// cover every other port its program opens.
func TestSecurityEphemeralContainerPortKeepsNumber(t *testing.T) {
	ctx, d, s, host := newIngestHost(t)
	salt := saltID(t, ctx, d, host)
	if _, err := s.Ingest(ctx, host, report(salt)); err != nil {
		t.Fatal(err)
	}
	learned(t, d, host)
	if _, err := d.Exec(ctx, `INSERT INTO docker_containers (id, host_id, container_id, name, image_name, status, ports, created_at, updated_at)
		VALUES ($1, $2, 'c1', 'dns', 'coredns', 'running', '{"53/udp": "0.0.0.0:40000"}', now(), now())`, uuid.NewString(), host); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Ingest(ctx, host, report(salt, listeners("h-1", udp(40000, "docker-proxy"), udp(41000, "docker-proxy")))); err != nil {
		t.Fatal(err)
	}
	if isOpen(t, ctx, d, host, "lst:"+host+":udp:40000") {
		t.Fatal("a published container port must not alert")
	}
	if src := keySource(t, ctx, d, host, "listener", "udp:40000"); src == "" {
		t.Fatal("the container port was not learned by number")
	}
	if !isOpen(t, ctx, d, host, "lst:"+host+":udp:ephemeral:docker-proxy") {
		t.Fatal("an unpublished port of the same program must still alert")
	}
}

package security

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"slices"
	"strings"
	"testing"
	"time"

	"patchmon-agent/pkg/models"

	"github.com/sirupsen/logrus"
)

type stubHost struct {
	results map[string]Result
	calls   []string
}

func (h *stubHost) Collect(_ context.Context, check string, _ Env) Result {
	h.calls = append(h.calls, check)
	if r, ok := h.results[check]; ok {
		return r
	}
	return unsupported("stub")
}

func (h *stubHost) System() *models.SecuritySystem { return &models.SecuritySystem{Kernel: "k"} }

type stubServer struct {
	cfg     *models.SecurityConfig
	cfgErr  error
	sent    []*models.SecurityReport
	replies []func(*models.SecurityReport) (*models.SecurityReportResponse, error)
}

func (s *stubServer) Config(context.Context) (*models.SecurityConfig, error) { return s.cfg, s.cfgErr }

func (s *stubServer) Send(_ context.Context, r *models.SecurityReport) (*models.SecurityReportResponse, error) {
	// Round-trip through JSON so the test sees exactly what goes on the wire.
	b, err := json.Marshal(r)
	if err != nil {
		return nil, err
	}
	var wire models.SecurityReport
	if err := json.Unmarshal(b, &wire); err != nil {
		return nil, err
	}
	s.sent = append(s.sent, &wire)
	if len(s.replies) == 0 {
		return acceptAll(&wire)
	}
	f := s.replies[0]
	s.replies = s.replies[1:]
	return f(&wire)
}

// acceptAll mimics the server accepting every hashed check.
func acceptAll(r *models.SecurityReport) (*models.SecurityReportResponse, error) {
	acc := map[string]string{}
	for k, c := range r.Collectors {
		if c.Hash != "" {
			acc[k] = c.Hash
		}
	}
	return &models.SecurityReportResponse{Accepted: true, AcceptedHashes: acc, NextIntervalS: 300, Posture: "LEARNING"}, nil
}

func quietLogger() *logrus.Logger {
	l := logrus.New()
	l.SetOutput(io.Discard)
	return l
}

func newTestRunner(h Host, s Server, enabled bool) *Runner {
	r := NewRunner(h, s, func() bool { return enabled }, quietLogger())
	r.now = func() time.Time { return time.Date(2026, 12, 5, 12, 0, 0, 500, time.UTC) }
	return r
}

func baseHost() *stubHost {
	return &stubHost{results: map[string]Result{
		Listeners: {Status: StatusOK, Hashed: true, Data: []Listener{{Proto: "tcp", Addr: "0.0.0.0", Port: 22, Proc: "sshd", Pkg: "openssh-server"}}},
		Configs:   {Status: StatusOK, Hashed: true, Data: []Config{{Path: "/etc/passwd", SHA256: strings.Repeat("a", 64), Mode: "0644", Owner: "root:root"}}},
		Processes: {Status: StatusOK, Data: &ProcessStats{Total: 10, HighFD: []HighFD{}}},
	}}
}

func baseCfg() *models.SecurityConfig {
	return &models.SecurityConfig{Collectors: []string{Listeners, Configs, Processes, Auth, "bogus", Listeners}, SaltID: "s1", IntervalS: 300}
}

func TestRunnerIdleWithoutCapability(t *testing.T) {
	h, s := baseHost(), &stubServer{cfg: baseCfg()}
	if d := newTestRunner(h, s, false).Tick(context.Background()); d != idleInterval {
		t.Errorf("interval %v", d)
	}
	if len(s.sent) != 0 || len(h.calls) != 0 {
		t.Errorf("runner did work without the server capability: sent %d, calls %v", len(s.sent), h.calls)
	}
}

func TestRunnerIdleWhenOff(t *testing.T) {
	for name, s := range map[string]*stubServer{
		"nil config":    {},
		"no collectors": {cfg: &models.SecurityConfig{SaltID: "s1"}},
		"config error":  {cfgErr: errors.New("boom")},
	} {
		h := baseHost()
		if d := newTestRunner(h, s, true).Tick(context.Background()); d != idleInterval {
			t.Errorf("%s: interval %v", name, d)
		}
		if len(s.sent) != 0 || len(h.calls) != 0 {
			t.Errorf("%s: sent %d, calls %v", name, len(s.sent), h.calls)
		}
	}
}

func TestRunnerReportShape(t *testing.T) {
	h, s := baseHost(), &stubServer{cfg: baseCfg()}
	newTestRunner(h, s, true).Tick(context.Background())
	if len(s.sent) != 1 {
		t.Fatalf("sent %d reports", len(s.sent))
	}
	rep := s.sent[0]
	if rep.Schema != 1 || rep.SaltID != "s1" || rep.IntervalS != 300 || rep.Snapshot ||
		!rep.CollectedAt.Equal(time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)) || rep.System == nil {
		t.Errorf("header %+v", rep)
	}
	// Each enabled check runs once; unknown names are dropped.
	if len(h.calls) != 4 {
		t.Errorf("checks run: %v", h.calls)
	}
	if _, ok := rep.Collectors["bogus"]; ok {
		t.Error("unknown check sent")
	}
	if c := rep.Collectors[Auth]; c.Status != StatusUnsupported || c.Hash != "" || c.Data != nil {
		t.Errorf("auth %+v", c)
	}
	if c := rep.Collectors[Processes]; c.Hash != "" || c.Data == nil {
		t.Errorf("processes must carry data and no hash: %+v", c)
	}
	for _, k := range []string{Listeners, Configs} {
		if c := rep.Collectors[k]; len(c.Hash) != 64 || c.Data == nil {
			t.Errorf("%s first report must be full: %+v", k, c)
		}
	}
	if _, ok := rep.Collectors[FileAccess]; ok {
		t.Error("a check the server did not enable was sent")
	}
}

func TestRunnerOmitsUnchangedData(t *testing.T) {
	h, s := baseHost(), &stubServer{cfg: baseCfg()}
	r := newTestRunner(h, s, true)
	r.Tick(context.Background())
	r.Tick(context.Background())
	second := s.sent[1]
	for _, k := range []string{Listeners, Configs} {
		c := second.Collectors[k]
		if c.Data != nil || c.Hash != s.sent[0].Collectors[k].Hash {
			t.Errorf("%s: unchanged data was resent: %+v", k, c)
		}
	}
	if second.Collectors[Processes].Data == nil {
		t.Error("processes data dropped")
	}

	// A change resends that check only.
	h.results[Listeners] = Result{Status: StatusOK, Hashed: true, Data: []Listener{{Proto: "tcp", Addr: "0.0.0.0", Port: 2222, Proc: "nc", Pkg: ""}}}
	r.Tick(context.Background())
	third := s.sent[2]
	if third.Collectors[Listeners].Data == nil || third.Collectors[Configs].Data != nil {
		t.Errorf("after a listener change: listeners %+v configs %+v", third.Collectors[Listeners], third.Collectors[Configs])
	}
}

func TestRunnerKeepsSendingUnacceptedData(t *testing.T) {
	// The server withholds acceptance (e.g. a new listener is not yet known):
	// the agent must keep sending the full set.
	h := baseHost()
	s := &stubServer{cfg: baseCfg()}
	none := func(*models.SecurityReport) (*models.SecurityReportResponse, error) {
		return &models.SecurityReportResponse{Accepted: true, AcceptedHashes: map[string]string{}}, nil
	}
	s.replies = append(s.replies, none, none)
	r := newTestRunner(h, s, true)
	r.Tick(context.Background())
	r.Tick(context.Background())
	if s.sent[1].Collectors[Listeners].Data == nil {
		t.Error("data omitted although the server never accepted the hash")
	}
}

func TestRunnerSnapshotRequired(t *testing.T) {
	h, s := baseHost(), &stubServer{cfg: baseCfg()}
	r := newTestRunner(h, s, true)
	r.Tick(context.Background()) // accepted
	s.replies = append(s.replies, func(*models.SecurityReport) (*models.SecurityReportResponse, error) {
		return &models.SecurityReportResponse{SnapshotRequired: true}, nil
	})
	r.Tick(context.Background())
	if len(s.sent) != 3 {
		t.Fatalf("sent %d; want the omitted report plus one full resend", len(s.sent))
	}
	if s.sent[1].Collectors[Listeners].Data != nil {
		t.Error("second report should have omitted data")
	}
	full := s.sent[2]
	if !full.Snapshot || full.Collectors[Listeners].Data == nil || full.Collectors[Configs].Data == nil {
		t.Errorf("resend is not a full snapshot: %+v", full)
	}
	if len(h.calls) != 8 {
		t.Errorf("checks re-ran for the resend: %v", h.calls)
	}
}

func TestRunnerDisabledAndErrorsReset(t *testing.T) {
	h, s := baseHost(), &stubServer{cfg: baseCfg()}
	r := newTestRunner(h, s, true)
	r.Tick(context.Background())

	s.replies = append(s.replies, func(*models.SecurityReport) (*models.SecurityReportResponse, error) {
		return nil, ErrDisabled
	})
	if d := r.Tick(context.Background()); d != idleInterval {
		t.Errorf("after 409: interval %v", d)
	}
	r.Tick(context.Background())
	if s.sent[2].Collectors[Listeners].Data == nil {
		t.Error("after 409 the next report must be full")
	}

	s.replies = append(s.replies, func(*models.SecurityReport) (*models.SecurityReportResponse, error) {
		return nil, errors.New("network down")
	})
	if d := r.Tick(context.Background()); d != 300*time.Second {
		t.Errorf("after an error: interval %v", d)
	}
	r.Tick(context.Background())
	if s.sent[4].Collectors[Configs].Data == nil {
		t.Error("after a failed send the next report must be full")
	}
}

func TestRunnerSaltChangeForcesFull(t *testing.T) {
	h, s := baseHost(), &stubServer{cfg: baseCfg()}
	r := newTestRunner(h, s, true)
	r.Tick(context.Background())
	s.cfg = baseCfg()
	s.cfg.SaltID = "s2"
	r.Tick(context.Background())
	if rep := s.sent[1]; rep.SaltID != "s2" || rep.Collectors[Listeners].Data == nil {
		t.Errorf("salt change: %+v", rep)
	}
}

func TestRunnerIntervals(t *testing.T) {
	h := baseHost()
	s := &stubServer{cfg: baseCfg()}
	s.replies = append(s.replies, func(r *models.SecurityReport) (*models.SecurityReportResponse, error) {
		resp, _ := acceptAll(r)
		resp.NextIntervalS = 5 // clamped up
		return resp, nil
	})
	if d := newTestRunner(h, s, true).Tick(context.Background()); d != minInterval {
		t.Errorf("interval %v", d)
	}
	for in, want := range map[time.Duration]time.Duration{
		0: defaultInterval, -time.Second: defaultInterval, time.Second: minInterval,
		10 * time.Minute: 10 * time.Minute, 5 * time.Hour: maxInterval,
	} {
		if got := clampInterval(in); got != want {
			t.Errorf("clampInterval(%v) = %v, want %v", in, got, want)
		}
	}
}

func TestRunnerRunStopsOnCancel(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		newTestRunner(baseHost(), &stubServer{}, true).Run(ctx, time.Millisecond)
		close(done)
	}()
	time.Sleep(20 * time.Millisecond)
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("Run did not return after cancel")
	}
}

func TestRunnerCommitsOnlyAfterAccept(t *testing.T) {
	h, s := baseHost(), &stubServer{cfg: baseCfg()}
	s.cfg.Collectors = append(s.cfg.Collectors, Auth)
	commits := 0
	h.results[Auth] = Result{Status: StatusOK, Data: map[string]int{"failures": 1}, Commit: func() error {
		commits++
		return errors.New("disk full") // logged, does not fail the tick
	}}
	r := newTestRunner(h, s, true)

	r.Tick(context.Background())
	if commits != 1 {
		t.Fatalf("accepted report: %d commits", commits)
	}
	s.replies = append(s.replies, func(*models.SecurityReport) (*models.SecurityReportResponse, error) {
		return nil, errors.New("network down")
	})
	r.Tick(context.Background())
	s.replies = append(s.replies, func(*models.SecurityReport) (*models.SecurityReportResponse, error) {
		return nil, ErrDisabled
	})
	r.Tick(context.Background())
	if commits != 1 {
		t.Errorf("failed or refused sends must not commit: %d", commits)
	}
	s.replies = append(s.replies,
		func(*models.SecurityReport) (*models.SecurityReportResponse, error) {
			return &models.SecurityReportResponse{Accepted: true, SnapshotRequired: true}, nil
		},
		acceptAll)
	r.Tick(context.Background())
	if commits != 2 {
		t.Errorf("snapshot resend must commit once: %d", commits)
	}
}

func TestRunnerProcessTree(t *testing.T) {
	tree := &ProcessTreeStats{Scanned: 3, Matches: []ProcessMatch{{
		Pattern: "web_shell", Severity: "critical", Comm: "sh", Chain: []string{"sh", "nginx"}, PID: 9, Count: 1,
	}}}
	h := baseHost()
	h.results[ProcessTree] = Result{Status: StatusOK, Data: tree}
	h.results[Connections] = Result{Status: StatusOK, Data: &ConnectionStats{Peers: []ConnectionPeer{}}, Hashed: true}

	// Not enabled: never run.
	s := &stubServer{cfg: baseCfg()}
	newTestRunner(h, s, true).Tick(context.Background())
	if slices.Contains(h.calls, ProcessTree) {
		t.Fatalf("process_tree ran without being enabled: %v", h.calls)
	}

	h.calls = nil
	cfg := baseCfg()
	cfg.Collectors = append(cfg.Collectors, ProcessTree, Connections)
	s = &stubServer{cfg: cfg}
	newTestRunner(h, s, true).Tick(context.Background())
	if len(s.sent) != 1 {
		t.Fatalf("sent %d reports", len(s.sent))
	}
	c, ok := s.sent[0].Collectors[ProcessTree]
	if !ok || c.Status != StatusOK || c.Hash != "" || c.Data == nil {
		t.Errorf("process_tree must be sent in full, unhashed: %+v", c)
	}
	if c := s.sent[0].Collectors[Connections]; c.Status != StatusOK {
		t.Errorf("connections %+v", c)
	}
}

func TestHashOfExcludesDiff(t *testing.T) {
	sha := strings.Repeat("a", 64)
	plain := []Config{{Path: "/etc/crontab", SHA256: sha, Mode: "0644", Owner: "root:root"}}
	withDiff := []Config{{Path: "/etc/crontab", SHA256: sha, Mode: "0644", Owner: "root:root",
		Diff: &ConfigDiff{Status: DiffOK, Added: 1, Lines: []DiffLine{{Op: "+", N: 1, Text: "x"}}}}}
	units := UnitsData{Units: []Unit{{Path: "/etc/systemd/system/a.service", SHA256: sha}}}
	unitsDiff := UnitsData{Units: []Unit{{Path: "/etc/systemd/system/a.service", SHA256: sha, Diff: &ConfigDiff{Status: DiffHiddenOnly}}}}

	hashes := func(res map[string]Result) map[string]string {
		h := &stubHost{results: res}
		cfg := &models.SecurityConfig{Collectors: []string{Configs, SystemdUnits}, SaltID: "s1", IntervalS: 300, ConfigDiffs: true}
		s := &stubServer{cfg: cfg}
		newTestRunner(h, s, true).Tick(context.Background())
		if len(s.sent) != 1 {
			t.Fatalf("sent %d", len(s.sent))
		}
		return map[string]string{Configs: s.sent[0].Collectors[Configs].Hash, SystemdUnits: s.sent[0].Collectors[SystemdUnits].Hash}
	}
	a := hashes(map[string]Result{
		Configs:      {Status: StatusOK, Hashed: true, Data: plain},
		SystemdUnits: {Status: StatusOK, Hashed: true, Data: units},
	})
	b := hashes(map[string]Result{
		Configs:      {Status: StatusOK, Hashed: true, Data: withDiff, HashOf: plain},
		SystemdUnits: {Status: StatusOK, Hashed: true, Data: unitsDiff, HashOf: units},
	})
	for _, k := range []string{Configs, SystemdUnits} {
		if a[k] == "" || a[k] != b[k] {
			t.Errorf("%s: hash %q vs %q", k, a[k], b[k])
		}
	}
}

func TestSetuidJSONUnchangedByConfigDiff(t *testing.T) {
	f := SetuidFile{Config: Config{Path: "/usr/bin/sudo", SHA256: strings.Repeat("b", 64), Mode: "4755", Owner: "root:root"}, Priv: true}
	b, err := json.Marshal(f)
	if err != nil {
		t.Fatal(err)
	}
	want := `{"path":"/usr/bin/sudo","sha256":"` + strings.Repeat("b", 64) + `","mode":"4755","owner":"root:root","pkg":"","pkg_changed_at":null,"priv":true}`
	if string(b) != want {
		t.Errorf("setuid JSON changed:\n got %s\nwant %s", b, want)
	}
}

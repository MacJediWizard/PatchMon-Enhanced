package commands

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"patchmon-agent/internal/client"
	"patchmon-agent/internal/config"
	"patchmon-agent/pkg/models"

	"github.com/sirupsen/logrus"
)

// startupPingFixture serves /hosts/ping, failing the first `failures` calls
// with failStatus (a 502 is what a reverse proxy returns while the server is
// still starting).
func startupPingFixture(t *testing.T, failures int32, failStatus int) (*client.Client, *atomic.Int32) {
	t.Helper()
	return startupPingFixtureWith(t, failures, failStatus, `{"success":false}`)
}

// startupPingFixtureWith also sets the integration status the server returns.
func startupPingFixtureWith(t *testing.T, failures int32, failStatus int, integrations string) (*client.Client, *atomic.Int32) {
	t.Helper()
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/v1/hosts/ping":
		case "/api/v1/settings/update-interval":
			_, _ = io.WriteString(w, `{"updateInterval":30}`)
			return
		case "/api/v1/hosts/integrations":
			_, _ = io.WriteString(w, integrations)
			return
		default:
			http.NotFound(w, r)
			return
		}
		if calls.Add(1) <= failures {
			http.Error(w, http.StatusText(failStatus), failStatus)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"message": "Ping successful", "capabilities": []string{"security"}})
	}))
	t.Cleanup(srv.Close)
	return newTestClient(t, srv.URL), &calls
}

// newTestClient points the package's config at serverURL and returns a client.
func newTestClient(t *testing.T, serverURL string) *client.Client {
	t.Helper()
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.yml")
	if err := os.WriteFile(cfgPath, []byte("patchmon_server: "+serverURL+"\napi_version: v1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "credentials.yml"), []byte("api_id: patchmon_test\napi_key: testkey\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	m := config.New()
	m.SetConfigFile(cfgPath)
	cfg := m.GetConfig()
	cfg.CredentialsFile = filepath.Join(dir, "credentials.yml")
	cfg.LogFile = filepath.Join(dir, "agent.log")
	if err := m.LoadConfig(); err != nil {
		t.Fatal(err)
	}
	if err := m.LoadCredentials(); err != nil {
		t.Fatal(err)
	}

	prevCfg, prevLogger := cfgManager, logger
	prevFirst, prevMax := startupPingFirstRetry, startupPingMaxRetry
	cfgManager = m
	logger = logrus.New()
	logger.SetOutput(io.Discard)
	startupPingFirstRetry, startupPingMaxRetry = 10*time.Millisecond, 20*time.Millisecond
	serverAcceptsSecurity.Store(false)
	serverCapsKnown.Store(false)
	t.Cleanup(func() {
		cfgManager, logger = prevCfg, prevLogger
		startupPingFirstRetry, startupPingMaxRetry = prevFirst, prevMax
		serverAcceptsSecurity.Store(false)
		serverCapsKnown.Store(false)
	})
	return client.New(m, logger)
}

// startNotify runs notifyStartup and, at test end, stops it and waits for the
// retry goroutine to exit before the fixture restores logger and cfgManager.
func startNotify(t *testing.T, c *client.Client, onLate func()) (cancel context.CancelFunc, done <-chan struct{}) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	_, done = notifyStartup(ctx, c, onLate)
	t.Cleanup(func() {
		cancel()
		<-done
	})
	return cancel, done
}

func waitFor(t *testing.T, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatal("condition not met within 5s")
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// Loop gaps are 10-20 ms in tests, so 100 ms covers several more attempts.
func assertNoMorePings(t *testing.T, calls *atomic.Int32, want int32) {
	t.Helper()
	time.Sleep(100 * time.Millisecond)
	if got := calls.Load(); got != want {
		t.Errorf("pings = %d, want %d", got, want)
	}
}

// A server still starting (502) must not leave the security watchdog off
// until the first scheduled check-in: the startup ping retries until it lands,
// then resends the startup report once.
func TestNotifyStartupRetriesUntilCapabilitiesRecorded(t *testing.T) {
	c, calls := startupPingFixture(t, 2, http.StatusBadGateway)
	var late atomic.Int32
	startNotify(t, c, func() { late.Add(1) })
	if serverAcceptsSecurity.Load() {
		t.Fatal("security accepted after a failed ping")
	}
	waitFor(t, func() bool { return late.Load() > 0 })
	if !serverAcceptsSecurity.Load() {
		t.Error("security not accepted after the retry got through")
	}
	assertNoMorePings(t, calls, 3)
	if got := late.Load(); got != 1 {
		t.Errorf("late callback ran %d times, want 1", got)
	}
}

func TestNotifyStartupSucceedsFirstTime(t *testing.T) {
	c, calls := startupPingFixture(t, 0, http.StatusBadGateway)
	var late atomic.Int32
	startNotify(t, c, func() { late.Add(1) })
	if !serverAcceptsSecurity.Load() || calls.Load() != 1 {
		t.Fatalf("security %v after %d pings, want true after 1", serverAcceptsSecurity.Load(), calls.Load())
	}
	if late.Load() != 0 {
		t.Error("late callback ran although the first ping got through")
	}
}

// 429 means "later", so it is retried like a 5xx.
func TestNotifyStartupRetriesTooManyRequests(t *testing.T) {
	c, calls := startupPingFixture(t, 1, http.StatusTooManyRequests)
	startNotify(t, c, nil)
	waitFor(t, serverAcceptsSecurity.Load)
	assertNoMorePings(t, calls, 2)
}

// Revoked credentials or a deleted host cannot fix themselves: no retry loop.
func TestNotifyStartupStopsOnRejection(t *testing.T) {
	for _, status := range []int{http.StatusUnauthorized, http.StatusForbidden, http.StatusNotFound} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			c, calls := startupPingFixture(t, 1000, status)
			var late atomic.Int32
			_, done := startNotify(t, c, func() { late.Add(1) })
			select {
			case <-done:
			case <-time.After(5 * time.Second):
				t.Fatal("notifyStartup kept retrying after a rejection")
			}
			assertNoMorePings(t, calls, 1)
			if serverAcceptsSecurity.Load() || late.Load() != 0 {
				t.Errorf("security %v, late %d after a rejected ping", serverAcceptsSecurity.Load(), late.Load())
			}
		})
	}
}

// Stopping the service cancels the context, which ends the retry loop.
func TestNotifyStartupStopsWhenContextCancelled(t *testing.T) {
	c, calls := startupPingFixture(t, 1000, http.StatusBadGateway)
	cancel, done := startNotify(t, c, nil)
	waitFor(t, func() bool { return calls.Load() >= 2 })
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("retry loop still running after cancel")
	}
	assertNoMorePings(t, calls, calls.Load())
}

// A check-in that records the capabilities first (runCheckIn calls
// recordServerCapabilities) ends the retry loop without another ping. The
// server answered, so the catch-up still runs.
func TestNotifyStartupStopsWhenCheckInRecordedCapabilities(t *testing.T) {
	c, calls := startupPingFixture(t, 1000, http.StatusBadGateway)
	startupPingFirstRetry, startupPingMaxRetry = 50*time.Millisecond, 50*time.Millisecond
	var late atomic.Int32
	_, done := startNotify(t, c, func() { late.Add(1) })
	recordServerCapabilities(&models.PingResponse{Capabilities: []string{capabilitySecurity}})
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("retry loop still running after a check-in recorded the capabilities")
	}
	assertNoMorePings(t, calls, 1)
	if !serverAcceptsSecurity.Load() || late.Load() != 1 {
		t.Errorf("security %v, catch-up ran %d times, want 1", serverAcceptsSecurity.Load(), late.Load())
	}
}

// Check-ins recording capabilities while retries run must not race (go test -race).
func TestNotifyStartupOverlapsCheckIn(t *testing.T) {
	c, _ := startupPingFixture(t, 3, http.StatusBadGateway)
	startNotify(t, c, nil)
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			recordServerCapabilities(&models.PingResponse{Capabilities: []string{capabilitySecurity}})
		})
	}
	wg.Wait()
	waitFor(t, serverAcceptsSecurity.Load)
}

// A server that drops connections while it starts gives a transport error, not
// a status. That is retried too. Each failed ping already took resty's own
// three retries (about 6 s), so this test is slow by design.
func TestNotifyStartupRetriesTransportErrors(t *testing.T) {
	var raw atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if raw.Add(1) <= 4 { // the first ping and its three resty retries
			conn, _, err := w.(http.Hijacker).Hijack()
			if err == nil {
				_ = conn.Close()
			}
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"message":"Ping successful","capabilities":["security"]}`)
	}))
	t.Cleanup(srv.Close)
	c := newTestClient(t, srv.URL)

	var reached atomic.Int32
	ctx, cancel := context.WithCancel(context.Background())
	first, done := notifyStartup(ctx, c, func() { reached.Add(1) })
	// Stop the retries before the fixture restores logger and cfgManager.
	t.Cleanup(func() { cancel(); <-done })
	if first != pingRetry || serverAcceptsSecurity.Load() {
		t.Fatalf("first ping = %v, security %v; want a retry", first, serverAcceptsSecurity.Load())
	}
	select {
	case <-done:
	case <-time.After(30 * time.Second):
		t.Fatal("no successful retry within 30s")
	}
	if reached.Load() != 1 || !serverAcceptsSecurity.Load() {
		t.Errorf("reached %d, security %v after the server came up", reached.Load(), serverAcceptsSecurity.Load())
	}
}

// The catch-up after a late ping waits for the initial report, then queues the
// server's settings before the check-in, all on the service loop.
func TestResyncAfterLateStartupWaitsForInitialReport(t *testing.T) {
	c, _ := startupPingFixture(t, 0, http.StatusBadGateway)
	initialDone := make(chan struct{})
	out := make(chan wsMsg, 4)
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		resyncAfterLateStartup(context.Background(), c, initialDone, out)
	}()

	select {
	case m := <-out:
		t.Fatalf("%s queued before the initial report finished", m.kind)
	case <-time.After(50 * time.Millisecond):
	}
	close(initialDone)
	<-finished
	close(out)
	var kinds []string
	for m := range out {
		kinds = append(kinds, m.kind)
		if m.kind == "settings_update" && m.interval != 30 {
			t.Errorf("settings_update interval %d, want 30", m.interval)
		}
	}
	if len(kinds) != 2 || kinds[0] != "settings_update" || kinds[1] != "startup_check_in" {
		t.Errorf("queued %v, want [settings_update startup_check_in]", kinds)
	}
}

func TestResyncAfterLateStartupStopsWithService(t *testing.T) {
	c, calls := startupPingFixture(t, 0, http.StatusBadGateway)
	ctx, cancel := context.WithCancel(context.Background())
	out := make(chan wsMsg, 4)
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		resyncAfterLateStartup(ctx, c, make(chan struct{}), out)
	}()
	cancel()
	select {
	case <-finished:
	case <-time.After(5 * time.Second):
		t.Fatal("resync still waiting after the service stopped")
	}
	if len(out) != 0 || calls.Load() != 0 {
		t.Errorf("queued %d messages, made %d requests after stop", len(out), calls.Load())
	}
}

// drain collects the kinds queued on out until done closes.
func drain(t *testing.T, out chan wsMsg, done <-chan struct{}) []string {
	t.Helper()
	var kinds []string
	for _, m := range drainMsgs(t, out, done) {
		kinds = append(kinds, m.kind)
	}
	return kinds
}

func drainMsgs(t *testing.T, out chan wsMsg, done <-chan struct{}) []wsMsg {
	t.Helper()
	var msgs []wsMsg
	for {
		select {
		case m := <-out:
			msgs = append(msgs, m)
		case <-done:
			for len(out) > 0 {
				msgs = append(msgs, <-out)
			}
			return msgs
		case <-time.After(5 * time.Second):
			t.Fatalf("startup sync still running; queued %d messages", len(msgs))
		}
	}
}

// The first ping can land after the interval and integration fetches failed
// (the server came up in between). The catch-up must still run.
func TestStartStartupSyncCatchesUpAfterFailedFetches(t *testing.T) {
	c, _ := startupPingFixture(t, 0, http.StatusBadGateway)
	initialDone := make(chan struct{})
	close(initialDone)
	out := make(chan wsMsg, 4)
	kinds := drain(t, out, startStartupSync(context.Background(), c, true, initialDone, out))
	if len(kinds) != 2 || kinds[0] != "settings_update" || kinds[1] != msgStartupCheckIn {
		t.Errorf("queued %v, want [settings_update %s]", kinds, msgStartupCheckIn)
	}
}

func TestStartStartupSyncNoCatchUpWhenStartupWorked(t *testing.T) {
	c, _ := startupPingFixture(t, 0, http.StatusBadGateway)
	initialDone := make(chan struct{})
	close(initialDone)
	out := make(chan wsMsg, 4)
	if kinds := drain(t, out, startStartupSync(context.Background(), c, false, initialDone, out)); len(kinds) != 0 {
		t.Errorf("queued %v after a clean startup", kinds)
	}
}

func TestStartStartupSyncCatchesUpAfterLatePing(t *testing.T) {
	c, _ := startupPingFixture(t, 2, http.StatusBadGateway)
	initialDone := make(chan struct{})
	close(initialDone)
	out := make(chan wsMsg, 4)
	kinds := drain(t, out, startStartupSync(context.Background(), c, false, initialDone, out))
	if len(kinds) != 2 || kinds[1] != msgStartupCheckIn {
		t.Errorf("queued %v, want settings then %s", kinds, msgStartupCheckIn)
	}
}

// The catch-up is sent once, so a busy service loop must delay it, not drop it
// the way dispatchWSMessage drops WebSocket messages.
func TestResyncAfterLateStartupWaitsForBusyLoop(t *testing.T) {
	c, _ := startupPingFixture(t, 0, http.StatusBadGateway)
	prev := wsDispatchWait
	wsDispatchWait = 10 * time.Millisecond
	t.Cleanup(func() { wsDispatchWait = prev })
	initialDone := make(chan struct{})
	close(initialDone)
	out := make(chan wsMsg) // unbuffered: the loop is busy until we read
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		resyncAfterLateStartup(context.Background(), c, initialDone, out)
	}()
	time.Sleep(100 * time.Millisecond) // ten dispatch timeouts
	var kinds []string
	for range 2 {
		select {
		case m := <-out:
			kinds = append(kinds, m.kind)
		case <-time.After(5 * time.Second):
			t.Fatalf("catch-up dropped while the loop was busy; got %v", kinds)
		}
	}
	<-finished
	if kinds[1] != msgStartupCheckIn {
		t.Errorf("queued %v", kinds)
	}
}

// The catch-up waits on done, so it must close whether the report worked or not.
func TestSendInitialReportClosesDone(t *testing.T) {
	prev := logger
	t.Cleanup(func() { logger = prev })
	logger = logrus.New()
	logger.SetOutput(io.Discard)
	for _, err := range []error{nil, errors.New("server down")} {
		done := make(chan struct{})
		sent := false
		sendInitialReport(done, func(force bool) error {
			if force {
				t.Error("initial report forced")
			}
			sent = true
			return err
		})
		select {
		case <-done:
		default:
			t.Errorf("done still open after the report returned %v", err)
		}
		if !sent {
			t.Error("report not sent")
		}
	}
}

// stubStartupWork records the catch-up work the service loop would run.
func stubStartupWork(t *testing.T, restartDeferred bool, restartErr error) (checkIns, restarts *atomic.Int32) {
	t.Helper()
	checkIns, restarts = new(atomic.Int32), new(atomic.Int32)
	prevCheckIn, prevRestart := startupCheckIn, startupRestart
	startupCheckIn = func(context.Context, bool) error { checkIns.Add(1); return nil }
	startupRestart = func() (bool, error) { restarts.Add(1); return restartDeferred, restartErr }
	t.Cleanup(func() { startupCheckIn, startupRestart = prevCheckIn, prevRestart })
	return checkIns, restarts
}

// startStartup holds the wiring runServiceLoop uses: the catch-up waits for the
// initial report it returns, and the loop runs what the catch-up queues.
func TestStartStartupRunsCatchUpAfterInitialReport(t *testing.T) {
	c, _ := startupPingFixture(t, 0, http.StatusBadGateway)
	checkIns, restarts := stubStartupWork(t, false, nil)
	out := make(chan wsMsg, 4)
	var sent atomic.Int32
	initialReport, synced := startStartup(context.Background(), c, true, func(bool) error { sent.Add(1); return nil }, out)
	select {
	case m := <-out:
		t.Fatalf("catch-up queued %q before the initial report", m.kind)
	case <-time.After(100 * time.Millisecond):
	}
	initialReport()
	msgs := drainMsgs(t, out, synced)
	if sent.Load() != 1 || len(msgs) != 2 || msgs[0].kind != "settings_update" || msgs[1].kind != msgStartupCheckIn {
		t.Fatalf("sent %d, queued %d messages", sent.Load(), len(msgs))
	}
	runStartupWork(context.Background(), msgs[1])
	if checkIns.Load() != 1 || restarts.Load() != 0 {
		t.Errorf("check-ins %d, restarts %d", checkIns.Load(), restarts.Load())
	}
}

// Integration settings fetched late only reach config.yml; the schedulers and
// monitors already running need a restart to pick them up. The settings are saved
// on the service loop, after the interval, not on the catch-up goroutine.
func TestResyncAfterLateStartupRestartsOnIntegrationChange(t *testing.T) {
	c, _ := startupPingFixtureWith(t, 0, http.StatusBadGateway, `{"success":true,"integrations":{"docker":true}}`)
	checkIns, restarts := stubStartupWork(t, false, nil)
	initialDone := make(chan struct{})
	close(initialDone)
	out := make(chan wsMsg, 4)
	msgs := drainMsgs(t, out, startStartupSync(context.Background(), c, true, initialDone, out))
	if len(msgs) != 2 || msgs[0].kind != "settings_update" || msgs[1].kind != msgStartupCheckIn || msgs[1].integrationStatus == nil {
		t.Fatalf("queued %d messages, want settings_update then %s with the integration status", len(msgs), msgStartupCheckIn)
	}
	if cfgManager.IsIntegrationEnabled("docker") {
		t.Fatal("integration settings saved off the service loop")
	}
	runStartupWork(context.Background(), msgs[1])
	if !cfgManager.IsIntegrationEnabled("docker") {
		t.Error("docker integration not saved to config")
	}
	if restarts.Load() != 1 || checkIns.Load() != 0 {
		t.Errorf("restarts %d, check-ins %d, want 1 and 0", restarts.Load(), checkIns.Load())
	}
}

// A server push applied while the late fetch was in flight is newer: the
// fetched values must not overwrite it.
func TestResyncValuesYieldToNewerPush(t *testing.T) {
	c, _ := startupPingFixtureWith(t, 0, http.StatusBadGateway, `{"success":true,"integrations":{"docker":true}}`)
	checkIns, restarts := stubStartupWork(t, false, nil)
	initialDone := make(chan struct{})
	close(initialDone)
	out := make(chan wsMsg, 4)
	msgs := drainMsgs(t, out, startStartupSync(context.Background(), c, true, initialDone, out))
	if len(msgs) != 2 || !msgs[0].fromResync || !msgs[1].fromResync {
		t.Fatalf("queued %d messages, want 2 marked as late startup fetches", len(msgs))
	}

	if !acceptSettingsUpdate(wsMsg{kind: "settings_update", interval: 15}) {
		t.Fatal("a server push was refused")
	}
	integrationGen.Add(1) // an apply_config ran on the loop
	if acceptSettingsUpdate(msgs[0]) {
		t.Error("late fetched settings overwrote a newer server push")
	}
	runStartupWork(context.Background(), msgs[1])
	if cfgManager.IsIntegrationEnabled("docker") {
		t.Error("late fetched integration settings overwrote a newer apply_config")
	}
	if restarts.Load() != 0 || checkIns.Load() != 1 {
		t.Errorf("restarts %d, check-ins %d, want 0 and 1", restarts.Load(), checkIns.Load())
	}

	// With nothing newer, a late fetch applies.
	if !acceptSettingsUpdate(wsMsg{kind: "settings_update", fromResync: true, fetchedAtGen: settingsGen.Load()}) {
		t.Error("late fetched settings refused with no newer push")
	}
}

func TestRunStartupWorkRestart(t *testing.T) {
	for _, tc := range []struct {
		name         string
		docker       bool // the server's setting; config starts with docker off
		deferred     bool
		restartErr   error
		wantRestarts int32
		wantCheckIns int32
	}{
		{"restarted", true, false, nil, 1, 0},
		{"restart failed", true, false, errors.New("no service manager"), 1, 1},
		{"restart deferred", true, true, nil, 1, 1},
		{"no change", false, false, nil, 0, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			startupPingFixture(t, 0, http.StatusOK)
			checkIns, restarts := stubStartupWork(t, tc.deferred, tc.restartErr)
			runStartupWork(context.Background(), wsMsg{kind: msgStartupCheckIn, fetchedAtGen: integrationGen.Load(), integrationStatus: &models.IntegrationStatusResponse{
				Success: true, Integrations: map[string]bool{"docker": tc.docker},
			}})
			// A failed or deferred restart still sends the catch-up report.
			if restarts.Load() != tc.wantRestarts || checkIns.Load() != tc.wantCheckIns {
				t.Errorf("restarts %d, check-ins %d, want %d and %d",
					restarts.Load(), checkIns.Load(), tc.wantRestarts, tc.wantCheckIns)
			}
		})
	}
}

// fetchStartupSettings sets fetchFailed when either startup fetch fails, which is
// what makes the catch-up run after a ping that succeeds.
func TestFetchStartupSettingsReportsFailedFetch(t *testing.T) {
	for _, tc := range []struct {
		name                       string
		intervalOK, integrationsOK bool
		integrationsBody           string
		wantFailed                 bool
		wantInterval               int
	}{
		{"both ok", true, true, `{"success":true,"integrations":{}}`, false, 30},
		{"interval fails", false, true, `{"success":true,"integrations":{}}`, true, 60},
		{"integrations fail", true, false, "", true, 30},
		{"integrations report failure", true, true, `{"success":false}`, true, 30},
	} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			switch {
			case r.URL.Path == "/api/v1/settings/update-interval" && tc.intervalOK:
				_, _ = io.WriteString(w, `{"updateInterval":30}`)
			case r.URL.Path == "/api/v1/hosts/integrations" && tc.integrationsOK:
				_, _ = io.WriteString(w, tc.integrationsBody)
			default:
				http.Error(w, "unavailable", http.StatusServiceUnavailable)
			}
		}))
		c := newTestClient(t, srv.URL)
		interval, failed := fetchStartupSettings(context.Background(), c, 60)
		srv.Close()
		if failed != tc.wantFailed || interval != tc.wantInterval {
			t.Errorf("%s: interval %d, failed %v, want %d and %v", tc.name, interval, failed, tc.wantInterval, tc.wantFailed)
		}
	}
}

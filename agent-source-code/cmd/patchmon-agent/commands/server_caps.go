package commands

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"sync/atomic"
	"time"

	"patchmon-agent/internal/client"
	"patchmon-agent/pkg/models"
)

const (
	capabilityWingetPinned   = "wingetPinned"
	capabilityWingetStoreApp = "wingetStoreApp"
	capabilitySecurity       = "security"
)

var (
	serverAcceptsWingetPinned   atomic.Bool
	serverAcceptsWingetStoreApp atomic.Bool
	serverAcceptsSecurity       atomic.Bool
	// serverCapsKnown is set once any ping has recorded the capabilities.
	serverCapsKnown atomic.Bool
)

// Counted on the service loop: settings_update and apply_config messages from the
// server. A late startup fetch is dropped when its count moved, as the server's
// newer push already applied.
var settingsGen, integrationGen atomic.Uint64

// acceptSettingsUpdate runs on the service loop for each settings_update. A
// server push counts and is applied; a late startup fetch is applied only if no
// push came after it was read, since a push always carries every setting.
func acceptSettingsUpdate(m wsMsg) bool {
	if !m.fromResync {
		settingsGen.Add(1)
		return true
	}
	if m.fetchedAtGen != settingsGen.Load() {
		logger.Info("Skipping settings fetched after startup: newer settings arrived meanwhile")
		return false
	}
	return true
}

// Gaps between retries of a failed startup ping: doubling from first, up to max.
var (
	startupPingFirstRetry = 5 * time.Second
	startupPingMaxRetry   = 5 * time.Minute
)

func recordServerCapabilities(resp *models.PingResponse) {
	if resp == nil {
		return
	}
	serverAcceptsWingetPinned.Store(slices.Contains(resp.Capabilities, capabilityWingetPinned))
	serverAcceptsWingetStoreApp.Store(slices.Contains(resp.Capabilities, capabilityWingetStoreApp))
	serverAcceptsSecurity.Store(slices.Contains(resp.Capabilities, capabilitySecurity))
	serverCapsKnown.Store(true)
}

// notifyStartup sends the startup ping, which records the server's
// capabilities. When it fails, for example because the server is still
// starting after a reboot of the machine it shares with this agent, it retries
// in the background until a ping gets through. Otherwise the security watchdog
// stays off until the first scheduled check-in, which can be more than an hour
// away. Retries stop when ctx ends, when a check-in records the capabilities
// first, or when the server rejects the agent (a 4xx other than 408 or 429),
// which retrying cannot fix. onReachable runs in the retry goroutine when the
// server is reached after the first ping failed: a retry got through or a
// check-in did. It returns the first ping's result and a channel that closes
// once no retry (and no onReachable) is running.
func notifyStartup(ctx context.Context, c *client.Client, onReachable func()) (pingResult, <-chan struct{}) {
	done := make(chan struct{})
	first := startupPing(ctx, c)
	if first != pingRetry {
		close(done)
		return first, done
	}
	wait, maxWait := startupPingFirstRetry, startupPingMaxRetry
	go func() {
		defer close(done)
		for {
			select {
			case <-ctx.Done():
				return
			case <-time.After(wait):
			}
			result := pingOK
			if !serverCapsKnown.Load() {
				result = startupPing(ctx, c)
			}
			switch result {
			case pingOK:
				if onReachable != nil {
					onReachable()
				}
				return
			case pingRejected:
				return
			}
			wait = min(wait*2, maxWait)
		}
	}()
	return pingRetry, done
}

// msgStartupCheckIn is the catch-up work resyncAfterLateStartup hands to the service loop.
const msgStartupCheckIn = "startup_check_in"

// Swapped by tests.
var (
	startupCheckIn = runCheckIn
	startupRestart = restartAgentUnlessPatching
)

// startStartup starts the startup ping and its catch-up. It returns the initial
// report for the caller to run in the background, and a channel that closes
// once the ping retries and any catch-up have finished. The catch-up waits for
// that report, so the two never overlap.
func startStartup(ctx context.Context, c *client.Client, fetchFailed bool, send func(bool) error, out chan<- wsMsg) (initialReport func(), synced <-chan struct{}) {
	done := make(chan struct{})
	synced = startStartupSync(ctx, c, fetchFailed, done, out)
	return func() { sendInitialReport(done, send) }, synced
}

// runStartupWork does, on the service loop, the catch-up work that
// resyncAfterLateStartup queued. Config writes stay on the loop this way, in the
// order the server's settings arrived.
func runStartupWork(ctx context.Context, m wsMsg) {
	if m.integrationStatus != nil && m.fetchedAtGen != integrationGen.Load() {
		logger.Info("Skipping integration settings fetched after startup: newer settings arrived meanwhile")
	} else if m.integrationStatus != nil && syncIntegrationStatus(m.integrationStatus) {
		// The compliance scheduler and integration monitors were built from the
		// old config. Only a restart rebuilds them, as apply_config does, and the
		// restarted agent sends its own report. A restart waits for a patch run,
		// so the check-in below still runs meanwhile.
		logger.Info("Integration settings changed while the server was unreachable, restarting to apply them")
		deferred, err := startupRestart()
		switch {
		case err != nil:
			logger.WithError(err).Warn("Restart to apply integration settings failed; they apply at the next restart")
		case !deferred:
			return
		}
	}
	if err := startupCheckIn(ctx, false); err != nil {
		logger.WithError(err).Warn("startup check-in failed")
	}
}

// startStartupSync sends the startup ping and arranges the catch-up
// (resyncAfterLateStartup) for when startup ran without the server: the ping
// failed, or the interval and integration fetches before it did. The returned
// channel closes once the ping retries and any catch-up have finished.
func startStartupSync(ctx context.Context, c *client.Client, fetchFailed bool, initialReportDone <-chan struct{}, out chan<- wsMsg) <-chan struct{} {
	resync := func() { resyncAfterLateStartup(ctx, c, initialReportDone, out) }
	first, done := notifyStartup(ctx, c, resync)
	if first != pingOK || !fetchFailed {
		return done
	}
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		resync()
	}()
	return finished
}

// sendInitialReport sends the startup report, then closes done so the
// catch-up can follow it without the two running at once.
func sendInitialReport(done chan<- struct{}, send func(bool) error) {
	defer close(done)
	logger.Info("Sending initial report on startup (background)...")
	if err := send(false); err != nil {
		logger.WithError(err).Warn("initial report failed")
		return
	}
	logger.Info("Initial report sent successfully")
}

type pingResult int

const (
	pingOK pingResult = iota
	pingRetry
	pingRejected
)

func startupPing(ctx context.Context, c *client.Client) pingResult {
	// A nil body: no hashes yet (collectors have not run), so the server
	// treats it as a plain heartbeat and metrics ride on the first check-in.
	resp, err := c.Ping(ctx, nil)
	if err != nil {
		var se *client.StatusError
		if errors.As(err, &se) && se.Code >= 400 && se.Code < 500 &&
			se.Code != http.StatusRequestTimeout && se.Code != http.StatusTooManyRequests {
			logger.WithError(err).Error("startup ping rejected by server; not retrying until the next check-in")
			return pingRejected
		}
		if ctx.Err() == nil {
			logger.WithError(err).Warn("startup ping failed, will retry")
		}
		return pingRetry
	}
	logger.Info("Startup notification sent to server")
	reconcileHostID(resp.HostID)
	// Last: serverCapsKnown is what ends a retry loop and what callers wait on.
	recordServerCapabilities(resp)
	return pingOK
}

// resyncAfterLateStartup catches up on what startup could not fetch while the
// server was unreachable. It waits for the initial report so the two never
// overlap, then hands the work to the service loop: a settings_update with the
// server's interval and apt setting, then a hash-gated check-in. The check-in
// resends only what the server lacks: everything if the initial report failed,
// the packages if it went out without the winget fields (capabilities were not
// known yet). Integration status is synced to config.yml as at startup; if that
// changed anything, a restart replaces the check-in so the change takes effect.
// Unlike WebSocket messages, these wait for the loop instead of being dropped
// when it is busy: they are sent once and nothing else repeats them.
func resyncAfterLateStartup(ctx context.Context, c *client.Client, initialReportDone <-chan struct{}, out chan<- wsMsg) {
	select {
	case <-ctx.Done():
		return
	case <-initialReportDone:
	}
	logger.Info("Server reachable again, catching up on startup settings and report")
	// Each count is read before its fetch: a push the loop applies after that is newer.
	gen := settingsGen.Load()
	if resp, err := c.GetUpdateInterval(ctx); err == nil && resp.UpdateInterval > 0 {
		m := wsMsg{kind: "settings_update", interval: resp.UpdateInterval, aptDisableRetries: resp.AptDisableRetries, fromResync: true, fetchedAtGen: gen}
		if !queueLoopWork(ctx, out, m) {
			return
		}
	} else if err != nil {
		logger.WithError(err).Warn("Failed to fetch interval from server after startup")
	}
	work := wsMsg{kind: msgStartupCheckIn, fromResync: true, fetchedAtGen: integrationGen.Load()}
	if ir, err := c.GetIntegrationStatus(ctx); err == nil && ir.Success {
		work.integrationStatus = ir
	} else {
		if err == nil {
			err = errors.New("server reported failure")
		}
		logger.WithError(err).Warn("Failed to fetch integration status from server after startup")
	}
	queueLoopWork(ctx, out, work)
}

// queueLoopWork waits until the service loop takes m or ctx ends.
func queueLoopWork(ctx context.Context, out chan<- wsMsg, m wsMsg) bool {
	if ctx.Err() != nil {
		return false
	}
	select {
	case out <- m:
		return true
	case <-ctx.Done():
		return false
	}
}

// withServerSupportedFields drops fields an older server would reject. These flags are in the
// packages hash, so sending one to a server that does not hash it fails every report.
func withServerSupportedFields(pkgs []models.Package) []models.Package {
	pinned, store := serverAcceptsWingetPinned.Load(), serverAcceptsWingetStoreApp.Load()
	for i := range pkgs {
		if !pinned {
			pkgs[i].WingetPinned = false
		}
		if !store {
			pkgs[i].WingetStoreApp = false
		}
	}
	return pkgs
}

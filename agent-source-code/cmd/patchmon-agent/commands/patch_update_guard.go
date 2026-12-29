package commands

import (
	"context"
	"sync"
	"time"

	"patchmon-agent/internal/client"
	"patchmon-agent/internal/logutil"
)

// Nothing here waits for another update or restart to finish. The service loop is one of
// the callers, and it has to keep taking WebSocket messages.
var (
	patchUpdateMu       sync.Mutex
	activePatchRuns     int
	agentUpdateDeferred bool
	agentUpdating       bool
	agentUpdater        = updateAgent

	// agentRestartDeferred records a restart that could not run yet. applyDeferredWork
	// runs it when the last patch run ends, when an agent update returns without
	// replacing the agent, or once a pending host restart has expired without happening.
	agentRestartDeferred bool
	agentRestarting      bool
	agentRestarter       = func() error { return restartService("", "") }

	// rebootRetryScheduled is set while one afterRebootWindow retry is waiting, so a
	// pending host restart never has more than one.
	rebootRetryScheduled bool
	afterRebootWindow    = func(d time.Duration, f func()) { time.AfterFunc(d, f) }
)

const (
	msgAgentUpdating   = "Agent update in progress, retry shortly"
	msgAgentRestarting = "Agent restart in progress, retry shortly"
)

// beginPatchRun marks a patch run active, or refuses it while an agent update or agent
// restart is running or waiting, or a requested host restart is pending, since each ends
// the process. Refusing while one waits lets the active runs drain, so overlapping runs
// cannot hold it back forever. The returned func ends the run and applies any agent
// update or agent restart that arrived meanwhile, after the run's post-patch report.
func beginPatchRun() (end func(), ok bool) {
	patchUpdateMu.Lock()
	if agentUpdating || agentRestarting || agentUpdateDeferred || agentRestartDeferred || rebootPendingLocked() {
		patchUpdateMu.Unlock()
		return nil, false
	}
	activePatchRuns++
	patchUpdateMu.Unlock()
	return func() {
		patchUpdateMu.Lock()
		activePatchRuns--
		patchUpdateMu.Unlock()
		applyDeferredWork()
	}, true
}

// applyDeferredWork runs what was deferred once nothing blocks it: the agent update first,
// since a restart would end the process and drop it, then the agent restart. A pending host
// restart blocks both; if it was cancelled on the host, this runs again once its window
// has passed.
func applyDeferredWork() {
	patchUpdateMu.Lock()
	idle := activePatchRuns == 0 && !agentUpdating && !agentRestarting
	if idle && (agentUpdateDeferred || agentRestartDeferred) && rebootPendingLocked() {
		scheduleRebootRetryLocked()
		patchUpdateMu.Unlock()
		return
	}
	update := idle && agentUpdateDeferred
	if update {
		agentUpdateDeferred = false
		agentUpdating = true
	}
	patchUpdateMu.Unlock()
	if update {
		logger.Info("Applying the deferred agent update")
		if err := runAgentUpdate(); err != nil {
			logger.WithError(err).Warn("Deferred agent update failed")
		}
		return
	}
	if ran, err := runDeferredRestart(); ran && err != nil {
		logger.WithError(err).Warn("Deferred agent restart failed")
	}
}

// scheduleRebootRetryLocked calls applyDeferredWork once the pending host restart's window
// has passed, unless a retry is already waiting.
func scheduleRebootRetryLocked() {
	if rebootRetryScheduled {
		return
	}
	rebootRetryScheduled = true
	afterRebootWindow(time.Until(rebootDue.Add(rebootCancelledAfter))+time.Second, func() {
		patchUpdateMu.Lock()
		rebootRetryScheduled = false
		patchUpdateMu.Unlock()
		applyDeferredWork()
	})
}

// updateAgentUnlessPatching updates the agent now, or leaves it to an update that will run
// anyway: the one deferred until the active patch run ends or a pending host restart is
// cancelled, or the one already running. deferred is true in those cases, so the caller
// neither waits nor reports the update done. During an agent restart it refuses: that
// restart ends the process, so nothing recorded here would survive it.
func updateAgentUnlessPatching() (deferred bool, err error) {
	patchUpdateMu.Lock()
	if agentRestarting {
		patchUpdateMu.Unlock()
		return false, errAgentRestarting
	}
	if activePatchRuns > 0 {
		agentUpdateDeferred = true
		patchUpdateMu.Unlock()
		logger.Info("Deferring agent update until the patch run finishes")
		return true, nil
	}
	// An update restarts the agent, which can take the pending host restart down with it.
	// If that host restart is cancelled, applyDeferredWork runs the update after its window.
	if rebootPendingLocked() {
		agentUpdateDeferred = true
		patchUpdateMu.Unlock()
		logger.Info("Deferring agent update until the pending host restart; it runs if that restart is cancelled")
		applyDeferredWork()
		return true, nil
	}
	// Reports run concurrently and each can ask for an update; one at a time.
	if agentUpdating {
		patchUpdateMu.Unlock()
		logger.Info("Agent update already in progress")
		return true, nil
	}
	agentUpdating = true
	patchUpdateMu.Unlock()
	return false, runAgentUpdate()
}

// runAgentUpdate expects agentUpdating to be set. A successful update exits the process.
// Any return means the agent was not replaced (it was already current, or the update
// failed), so patch runs are allowed again and a deferred restart still has to run.
func runAgentUpdate() error {
	err := agentUpdater()
	patchUpdateMu.Lock()
	agentUpdating = false
	patchUpdateMu.Unlock()
	applyDeferredWork()
	return err
}

// restartAgentUnlessPatching restarts the agent now, or records the restart for
// applyDeferredWork. deferred is true when it did not run now. A request made during a
// restart is recorded too: if that restart fails, the request still runs later.
func restartAgentUnlessPatching() (deferred bool, err error) {
	patchUpdateMu.Lock()
	agentRestartDeferred = true
	if agentRestarting {
		patchUpdateMu.Unlock()
		logger.Info("Agent restart already in progress; this request runs if that restart fails")
		return true, nil
	}
	patchUpdateMu.Unlock()
	ran, err := runDeferredRestart()
	if !ran {
		logger.Info("Deferring agent restart until the patch run, agent update or host restart is over")
		applyDeferredWork()
	}
	return !ran, err
}

// runDeferredRestart runs the recorded restart unless something still stops it, including
// a deferred agent update, which has to run first.
func runDeferredRestart() (ran bool, err error) {
	patchUpdateMu.Lock()
	if !agentRestartDeferred || agentUpdateDeferred || activePatchRuns > 0 || agentUpdating ||
		agentRestarting || rebootPendingLocked() {
		patchUpdateMu.Unlock()
		return false, nil
	}
	agentRestartDeferred, agentRestarting = false, true
	patchUpdateMu.Unlock()
	err = agentRestarter()
	// A successful restart exits the process; any return means patch runs are allowed again.
	patchUpdateMu.Lock()
	agentRestarting = false
	patchUpdateMu.Unlock()
	if err != nil {
		// Runs a restart requested while this one was running, once.
		applyDeferredWork()
	}
	return true, err
}

func rejectPatchRun(patchRunID, reason string) {
	logger.WithField("patch_run_id", logutil.Sanitize(patchRunID)).Warn("Patch run refused: " + reason)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	if err := client.New(cfgManager, logger).SendPatchOutput(ctx, patchRunID, "failed", "", reason); err != nil {
		logger.WithError(err).Warn("Failed to send patch failed output to server")
	}
}

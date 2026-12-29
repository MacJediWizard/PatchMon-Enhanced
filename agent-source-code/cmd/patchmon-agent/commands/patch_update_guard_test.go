package commands

import (
	"errors"
	"fmt"
	"net/http"
	"sync/atomic"
	"testing"
	"time"
)

func stubAgentUpdater(t *testing.T) *int {
	t.Helper()
	calls := 0
	prev := agentUpdater
	agentUpdater = func() error { calls++; return nil }
	t.Cleanup(func() {
		agentUpdater = prev
		patchUpdateMu.Lock()
		activePatchRuns, agentUpdateDeferred, agentUpdating = 0, false, false
		agentRestartDeferred, agentRestarting, rebootRetryScheduled = false, false, false
		patchUpdateMu.Unlock()
	})
	return &calls
}

func stubAgentRestarter(t *testing.T) *atomic.Int32 {
	t.Helper()
	var calls atomic.Int32
	prev, prevWindow := agentRestarter, afterRebootWindow
	agentRestarter = func() error { calls.Add(1); return nil }
	afterRebootWindow = func(time.Duration, func()) { t.Error("restart retry scheduled with no host restart pending") }
	t.Cleanup(func() {
		agentRestarter, afterRebootWindow = prev, prevWindow
		patchUpdateMu.Lock()
		rebootDue = time.Time{}
		patchUpdateMu.Unlock()
	})
	return &calls
}

// A restart would kill the patch run, so it waits for the run to end.
func TestAgentRestartDeferredUntilPatchRunEnds(t *testing.T) {
	stubAgentUpdater(t)
	restarts := stubAgentRestarter(t)
	end, ok := beginPatchRun()
	if !ok {
		t.Fatal("patch run refused")
	}
	deferred, err := restartAgentUnlessPatching()
	if err != nil || !deferred || restarts.Load() != 0 {
		t.Fatalf("during run: deferred=%v err=%v restarts=%d", deferred, err, restarts.Load())
	}
	end()
	if restarts.Load() != 1 {
		t.Fatalf("after run: restarts=%d, want 1", restarts.Load())
	}
	end2, _ := beginPatchRun()
	end2()
	if restarts.Load() != 1 {
		t.Fatal("a later run with no deferred restart must not restart")
	}
}

func TestPatchRunRefusedWhileAgentRestarts(t *testing.T) {
	stubAgentUpdater(t)
	restarts := stubAgentRestarter(t)
	release, started := make(chan struct{}), make(chan struct{})
	agentRestarter = func() error { restarts.Add(1); close(started); <-release; return errors.New("no service manager") }
	done := make(chan struct{})
	go func() { _, _ = restartAgentUnlessPatching(); close(done) }()
	<-started
	if _, ok := beginPatchRun(); ok {
		t.Fatal("patch run started during an agent restart")
	}
	if got := patchRefusalReason(); got != msgAgentRestarting {
		t.Errorf("refusal reason %q", got)
	}
	close(release)
	<-done
	end, ok := beginPatchRun()
	if !ok {
		t.Fatal("patch run refused after a failed restart")
	}
	end()
}

// An update that returns did not replace the agent: it was already current (nil)
// or it failed. Either way the deferred restart still runs.
func TestDeferredRestartFollowsDeferredUpdate(t *testing.T) {
	for _, updateErr := range []error{nil, errors.New("download failed")} {
		t.Run(fmt.Sprint(updateErr), func(t *testing.T) {
			calls := stubAgentUpdater(t)
			agentUpdater = func() error { *calls++; return updateErr }
			restarts := stubAgentRestarter(t)
			end, ok := beginPatchRun()
			if !ok {
				t.Fatal("patch run refused")
			}
			if deferred, _ := updateAgentUnlessPatching(); !deferred {
				t.Fatal("update not deferred")
			}
			if deferred, _ := restartAgentUnlessPatching(); !deferred {
				t.Fatal("restart not deferred")
			}
			end()
			if *calls != 1 || restarts.Load() != 1 {
				t.Errorf("updates %d, restarts %d, want 1 and 1", *calls, restarts.Load())
			}
		})
	}
}

// A restart asked for during an update returns at once, deferred, so the service
// loop is not held up, and runs when the update returns.
func TestAgentRestartDuringUpdateRunsAfterIt(t *testing.T) {
	for _, updateErr := range []error{nil, errors.New("download failed")} {
		t.Run(fmt.Sprint(updateErr), func(t *testing.T) {
			calls := stubAgentUpdater(t)
			restarts := stubAgentRestarter(t)
			release, started := make(chan struct{}), make(chan struct{})
			agentUpdater = func() error { *calls++; close(started); <-release; return updateErr }
			updated := make(chan struct{})
			go func() { _, _ = updateAgentUnlessPatching(); close(updated) }()
			<-started
			deferred, err := restartAgentUnlessPatching()
			if !deferred || err != nil || restarts.Load() != 0 {
				t.Fatalf("during the update: deferred=%v err=%v restarts=%d", deferred, err, restarts.Load())
			}
			close(release)
			<-updated
			if restarts.Load() != 1 {
				t.Errorf("after the update: restarts=%d, want 1", restarts.Load())
			}
		})
	}
}

// A pending host restart restarts the agent too. If it was cancelled on the host,
// the deferred restart runs once the restart window has passed.
func TestDeferredRestartRetriedAfterCancelledReboot(t *testing.T) {
	for _, duringRun := range []bool{false, true} {
		t.Run(fmt.Sprintf("during run %v", duringRun), func(t *testing.T) {
			stubAgentUpdater(t)
			restarts := stubAgentRestarter(t)
			var retry func()
			var wait time.Duration
			afterRebootWindow = func(d time.Duration, f func()) { wait, retry = d, f }
			var end func()
			if duringRun {
				end, _ = beginPatchRun()
				if deferred, _ := restartAgentUnlessPatching(); !deferred {
					t.Fatal("restart not deferred during the run")
				}
			}
			// A patch run may schedule its own host restart.
			patchUpdateMu.Lock()
			rebootDue = time.Now().Add(time.Minute)
			patchUpdateMu.Unlock()
			if duringRun {
				end()
			} else if deferred, _ := restartAgentUnlessPatching(); !deferred {
				t.Fatal("restart not deferred while a host restart is pending")
			}
			if restarts.Load() != 0 || retry == nil {
				t.Fatalf("restarts %d, retry scheduled %v", restarts.Load(), retry != nil)
			}
			if wait < time.Minute+rebootCancelledAfter-time.Second {
				t.Errorf("retry after %v, before the restart window ends", wait)
			}
			// The window passed and the agent is still running: the host restart was cancelled.
			patchUpdateMu.Lock()
			rebootDue = time.Now().Add(-rebootCancelledAfter - time.Second)
			patchUpdateMu.Unlock()
			retry()
			if restarts.Load() != 1 {
				t.Errorf("after the window: restarts=%d, want 1", restarts.Load())
			}
		})
	}
}

// A pending host restart also holds back a deferred update. If the host restart was
// cancelled, the update runs first, then the restart, whether the retry or a new restart
// request gets there first. Only one retry waits however many callers find the host
// restart pending.
func TestDeferredUpdateRetriedAfterCancelledReboot(t *testing.T) {
	for _, viaRequest := range []bool{false, true} {
		t.Run(fmt.Sprintf("via restart request %v", viaRequest), func(t *testing.T) {
			calls := stubAgentUpdater(t)
			restarts := stubAgentRestarter(t)
			var order []string
			agentUpdater = func() error { *calls++; order = append(order, "update"); return nil }
			agentRestarter = func() error { restarts.Add(1); order = append(order, "restart"); return nil }
			var retries []func()
			afterRebootWindow = func(_ time.Duration, f func()) { retries = append(retries, f) }
			end, ok := beginPatchRun()
			if !ok {
				t.Fatal("patch run refused")
			}
			if deferred, _ := updateAgentUnlessPatching(); !deferred {
				t.Fatal("update not deferred")
			}
			if deferred, _ := restartAgentUnlessPatching(); !deferred {
				t.Fatal("restart not deferred")
			}
			patchUpdateMu.Lock()
			rebootDue = time.Now().Add(time.Minute)
			patchUpdateMu.Unlock()
			end()
			if deferred, _ := restartAgentUnlessPatching(); !deferred {
				t.Fatal("restart not deferred while a host restart is pending")
			}
			if len(order) != 0 || len(retries) != 1 {
				t.Fatalf("ran %v, retries scheduled %d, want none and 1", order, len(retries))
			}
			patchUpdateMu.Lock()
			rebootDue = time.Now().Add(-rebootCancelledAfter - time.Second)
			patchUpdateMu.Unlock()
			if viaRequest {
				_, _ = restartAgentUnlessPatching()
			} else {
				retries[0]()
			}
			if fmt.Sprint(order) != "[update restart]" || len(retries) != 1 {
				t.Errorf("ran %v, retries scheduled %d, want [update restart] and 1", order, len(retries))
			}
		})
	}
}

// A restart asked for while another is running is recorded, so if the running restart
// fails, the request runs straight after it, once.
func TestRestartRequestedDuringFailedRestartRunsAfterIt(t *testing.T) {
	stubAgentUpdater(t)
	restarts := stubAgentRestarter(t)
	release, started := make(chan struct{}), make(chan struct{})
	agentRestarter = func() error { restarts.Add(1); close(started); <-release; return errors.New("no service manager") }
	done := make(chan struct{})
	go func() { _, _ = restartAgentUnlessPatching(); close(done) }()
	<-started
	if deferred, err := restartAgentUnlessPatching(); !deferred || err != nil {
		t.Fatalf("second request: deferred=%v err=%v", deferred, err)
	}
	agentRestarter = func() error { restarts.Add(1); return errors.New("no service manager") }
	close(release)
	<-done
	if restarts.Load() != 2 {
		t.Errorf("restarts %d, want 2", restarts.Load())
	}
	end, ok := beginPatchRun()
	if !ok {
		t.Fatal("patch run refused after failed restarts")
	}
	end()
	if restarts.Load() != 2 {
		t.Errorf("after a later run: restarts %d, want 2", restarts.Load())
	}
}

// An update asked for during an agent restart is refused, not recorded: the restart
// ends the process, so a recorded update would be lost while the caller thinks it waits.
func TestAgentUpdateRefusedDuringRestart(t *testing.T) {
	calls := stubAgentUpdater(t)
	restarts := stubAgentRestarter(t)
	agentRestarter = func() error {
		restarts.Add(1)
		if deferred, err := updateAgentUnlessPatching(); deferred || !errors.Is(err, errAgentRestarting) {
			t.Errorf("update during restart: deferred=%v err=%v", deferred, err)
		}
		return errors.New("no service manager")
	}
	_, _ = restartAgentUnlessPatching()
	if *calls != 0 || restarts.Load() != 1 {
		t.Errorf("updates %d, restarts %d, want 0 and 1", *calls, restarts.Load())
	}
	patchUpdateMu.Lock()
	deferred := agentUpdateDeferred
	patchUpdateMu.Unlock()
	if deferred {
		t.Error("update recorded behind a restart that ends the process")
	}
}

// A waiting restart or update refuses new patch runs, so overlapping runs drain and
// cannot hold it back forever.
func TestDeferredWorkRefusesNewPatchRuns(t *testing.T) {
	for _, update := range []bool{false, true} {
		t.Run(fmt.Sprintf("update %v", update), func(t *testing.T) {
			calls := stubAgentUpdater(t)
			restarts := stubAgentRestarter(t)
			end, _ := beginPatchRun()
			if update {
				_, _ = updateAgentUnlessPatching()
			} else {
				_, _ = restartAgentUnlessPatching()
			}
			if _, ok := beginPatchRun(); ok {
				t.Fatal("a patch run started while deferred work waited")
			}
			want := msgAgentRestarting
			if update {
				want = msgAgentUpdating
			}
			if got := patchRefusalReason(); got != want {
				t.Errorf("refusal reason %q, want %q", got, want)
			}
			end()
			if *calls+int(restarts.Load()) != 1 {
				t.Errorf("updates %d, restarts %d, want one of them", *calls, restarts.Load())
			}
			if e, ok := beginPatchRun(); !ok {
				t.Fatal("patch run refused after the deferred work ran")
			} else {
				e()
			}
		})
	}
}

// apply_config ends with a restart, which waits for a running patch run.
func TestApplyConfigRestartWaitsForPatchRun(t *testing.T) {
	startupPingFixture(t, 0, http.StatusOK)
	stubAgentUpdater(t)
	restarts := stubAgentRestarter(t)
	end, _ := beginPatchRun()
	if err := applyConfig(map[string]interface{}{"docker": true}); err != nil {
		t.Fatal(err)
	}
	if !cfgManager.IsIntegrationEnabled("docker") || restarts.Load() != 0 {
		t.Fatalf("during run: docker saved %v, restarts %d", cfgManager.IsIntegrationEnabled("docker"), restarts.Load())
	}
	end()
	if restarts.Load() != 1 {
		t.Errorf("after run: restarts %d, want 1", restarts.Load())
	}
}

func TestAgentUpdateRunsWhenNoPatchRun(t *testing.T) {
	calls := stubAgentUpdater(t)
	deferred, err := updateAgentUnlessPatching()
	if err != nil || deferred || *calls != 1 {
		t.Fatalf("deferred=%v err=%v calls=%d", deferred, err, *calls)
	}
}

// A second request during an update returns at once rather than waiting, deferred to
// the running update, so it is neither reported as done nor as failed.
func TestAgentUpdateDeferredWhileInProgress(t *testing.T) {
	calls := stubAgentUpdater(t)
	release, started := make(chan struct{}), make(chan struct{})
	agentUpdater = func() error { *calls++; close(started); <-release; return nil }
	first := make(chan error, 1)
	go func() { _, err := updateAgentUnlessPatching(); first <- err }()
	<-started
	if deferred, err := updateAgentUnlessPatching(); !deferred || err != nil {
		t.Fatalf("second caller: deferred=%v err=%v, want deferred to the running update", deferred, err)
	}
	close(release)
	if err := <-first; err != nil {
		t.Fatalf("first caller: %v", err)
	}
	if *calls != 1 {
		t.Fatalf("updater ran %d times, want 1", *calls)
	}
}

func TestAgentUpdateDeferredUntilLastPatchRunEnds(t *testing.T) {
	calls := stubAgentUpdater(t)
	endA, _ := beginPatchRun()
	endB, _ := beginPatchRun()

	for range 2 {
		if deferred, err := updateAgentUnlessPatching(); err != nil || !deferred {
			t.Fatalf("update during a run: deferred=%v err=%v", deferred, err)
		}
	}
	if *calls != 0 {
		t.Fatalf("updated during a patch run (%d calls)", *calls)
	}
	endA()
	if *calls != 0 {
		t.Fatal("updated while another patch run was still active")
	}
	endB()
	if *calls != 1 {
		t.Fatalf("deferred update ran %d times after the last run, want 1", *calls)
	}
	end, _ := beginPatchRun()
	end()
	if *calls != 1 {
		t.Fatal("a later run with no deferred update must not update")
	}
}

func TestPatchRunRefusedWhileAgentUpdates(t *testing.T) {
	stubAgentUpdater(t)
	updating := make(chan struct{})
	release := make(chan error)
	agentUpdater = func() error {
		close(updating)
		return <-release
	}
	done := make(chan error)
	go func() {
		_, err := updateAgentUnlessPatching()
		done <- err
	}()
	<-updating
	if end, ok := beginPatchRun(); ok || end != nil {
		t.Fatal("a patch run started while the agent was updating, and the update would kill it")
	}
	release <- errors.New("download failed")
	if err := <-done; err == nil {
		t.Fatal("the update error was lost")
	}
	end, ok := beginPatchRun()
	if !ok {
		t.Fatal("patch runs must be allowed again after a failed update")
	}
	end()
}

func TestDeferredUpdateBlocksNewRunsUntilItReturns(t *testing.T) {
	stubAgentUpdater(t)
	end, _ := beginPatchRun()
	if deferred, _ := updateAgentUnlessPatching(); !deferred {
		t.Fatal("update not deferred")
	}
	var refused bool
	agentUpdater = func() error {
		_, ok := beginPatchRun()
		refused = !ok
		return errors.New("failed")
	}
	end()
	if !refused {
		t.Fatal("a patch run could start while the deferred update was running")
	}
	if e, ok := beginPatchRun(); !ok {
		t.Fatal("runs must be allowed after the deferred update failed")
	} else {
		e()
	}
}

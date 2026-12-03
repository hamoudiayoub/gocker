package shim

import (
	"errors"
	"os"
	"reflect"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/hamoudiayoub/gocker/internal/container"
	"github.com/hamoudiayoub/gocker/internal/types"
)

const (
	ctrPid  = 4242
	shimPid = 777
)

func TestReconcileShimAlive(t *testing.T) {
	h := newHarness(t)
	id := h.create(nil)
	h.setRunning(id, ctrPid, shimPid)
	h.setAlive(shimPid, true)
	st, err := Reconcile(id)
	if err != nil {
		t.Fatal(err)
	}
	if st.Status != types.StatusRunning || st.Pid != ctrPid {
		t.Errorf("state = %+v, want running", st)
	}
	if calls := h.cg.callList(); len(calls) != 0 {
		t.Errorf("cgroup calls = %q, want none", calls)
	}
	if sent := h.sentSignals(); len(sent) != 0 {
		t.Errorf("signals sent: %v", sent)
	}
}

func TestReconcileShimDead(t *testing.T) {
	for _, status := range []types.Status{types.StatusRunning, types.StatusPaused} {
		t.Run(string(status), func(t *testing.T) {
			h := newHarness(t)
			id := h.create(nil)
			h.setRunning(id, ctrPid, shimPid)
			h.update(id, func(st *types.ContainerState) { st.Status = status })
			h.cg.oomKills = 1
			h.setAlive(shimPid, false) // the shim was killed
			st, err := Reconcile(id)
			if err != nil {
				t.Fatal(err)
			}
			if st.Status != types.StatusStopped || st.ExitCode != nil || st.Error != ShimDiedError ||
				!st.OOMKilled || !st.FinishedAt.Equal(h.clock.Now()) || st.Pid != 0 || st.ShimPid != 0 {
				t.Errorf("returned state = %+v", st)
			}
			if saved := h.state(id); !reflect.DeepEqual(saved, st) {
				t.Errorf("saved state %+v differs from the returned %+v", saved, st)
			}
			want := []sentSignal{{ctrPid, startTimeOf(ctrPid), syscall.SIGKILL}}
			if got := h.sentSignals(); !reflect.DeepEqual(got, want) {
				t.Errorf("signals = %v, want %v", got, want)
			}
			if got, want := h.cg.callList(), []string{"kill", "stats", "destroy"}; !reflect.DeepEqual(got, want) {
				t.Errorf("cgroup calls = %q, want %q", got, want)
			}
		})
	}
}

func TestReconcileLeavesOtherStatesAlone(t *testing.T) {
	h := newHarness(t)
	created := h.create(nil)
	// A created container whose starter died stays created.
	h.update(created, func(st *types.ContainerState) { st.ShimPid, st.ShimStartTime = shimPid, startTimeOf(shimPid) })
	stopped := h.create(nil)
	h.markStoppedAs(stopped, 2)
	for _, id := range []string{created, stopped} {
		before := h.state(id)
		st, err := Reconcile(id)
		if err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(st, before) {
			t.Errorf("Reconcile changed %+v into %+v", before, st)
		}
	}
	if calls := h.cg.callList(); len(calls) != 0 {
		t.Errorf("cgroup calls = %q, want none", calls)
	}
}

func TestReconcileAutoRemove(t *testing.T) {
	h := newHarness(t)
	id := h.create(func(c *types.ContainerConfig) { c.AutoRemove = true })
	h.setRunning(id, ctrPid, shimPid)
	st, err := Reconcile(id)
	if err != nil {
		t.Fatal(err)
	}
	if st.Status != types.StatusStopped || st.Error != ShimDiedError {
		t.Errorf("returned state = %+v", st)
	}
	if _, err := h.store.LoadState(id); !errors.Is(err, container.ErrNotFound) {
		t.Errorf("container not removed: %v", err)
	}
}

func TestReconcileKillFailure(t *testing.T) {
	h := newHarness(t)
	id := h.create(nil)
	h.setRunning(id, ctrPid, shimPid)
	h.cg.killErr = errors.New("permission denied")
	if _, err := Reconcile(id); err == nil || !strings.Contains(err.Error(), "permission denied") {
		t.Fatalf("Reconcile = %v, want the kill error", err)
	}
	if st := h.state(id); st.Status != types.StatusRunning {
		t.Errorf("state = %+v, want still running", st)
	}
}

func TestReconcileCleanupFailure(t *testing.T) {
	h := newHarness(t)
	id := h.create(nil)
	h.setRunning(id, ctrPid, shimPid)
	h.cg.destroyErr = errors.New("device or resource busy")
	st, err := Reconcile(id)
	if err != nil {
		t.Fatal(err)
	}
	if st.Status != types.StatusStopped || !strings.HasPrefix(st.Error, ShimDiedError+" (") ||
		!strings.Contains(st.Error, "busy") {
		t.Errorf("state = %+v, want stopped, shim died with the cleanup error", st)
	}
}

func TestReconcileMissing(t *testing.T) {
	newHarness(t)
	if _, err := Reconcile(strings.Repeat("c", 64)); !errors.Is(err, container.ErrNotFound) {
		t.Errorf("Reconcile = %v, want ErrNotFound", err)
	}
}

func TestStopNotRunning(t *testing.T) {
	h := newHarness(t)
	created := h.create(nil)
	stopped := h.create(nil)
	h.markStoppedAs(stopped, 0)
	for _, id := range []string{created, stopped} {
		if err := Stop(id, 10*time.Second); err != nil {
			t.Errorf("Stop: %v", err)
		}
	}
	if sent := h.sentSignals(); len(sent) != 0 {
		t.Errorf("signals sent: %v", sent)
	}
	if calls := h.cg.callList(); len(calls) != 0 {
		t.Errorf("cgroup calls = %q", calls)
	}
}

func TestStopGraceful(t *testing.T) {
	h := newHarness(t)
	id := h.create(nil)
	h.setRunning(id, ctrPid, shimPid)
	h.setAlive(shimPid, true)
	h.onSignalProcess = func(pid int, sig os.Signal) error {
		if sig == syscall.SIGTERM {
			h.clock.Sleep(300 * time.Millisecond) // the program shuts down
			h.markStoppedAs(id, 0)
		}
		return nil
	}
	start := h.clock.Now()
	if err := Stop(id, 10*time.Second); err != nil {
		t.Fatal(err)
	}
	want := []sentSignal{{ctrPid, startTimeOf(ctrPid), syscall.SIGTERM}}
	if got := h.sentSignals(); !reflect.DeepEqual(got, want) {
		t.Errorf("signals = %v, want %v", got, want)
	}
	if calls := h.cg.callList(); len(calls) != 0 {
		t.Errorf("cgroup calls = %q, want none (no kill)", calls)
	}
	if d := h.clock.Now().Sub(start); d > time.Second {
		t.Errorf("Stop waited %v", d)
	}
	if st := h.state(id); codeString(st.ExitCode) != "0" {
		t.Errorf("exit code = %s", codeString(st.ExitCode))
	}
}

func TestStopTimeoutKills(t *testing.T) {
	h := newHarness(t)
	id := h.create(nil)
	h.setRunning(id, ctrPid, shimPid)
	h.setAlive(shimPid, true)
	// PID 1 ignores SIGTERM; the cgroup kill ends it and the shim records 137.
	h.cg.onKill = func(string) { h.markStoppedAs(id, 137) }
	start := h.clock.Now()
	if err := Stop(id, 2*time.Second); err != nil {
		t.Fatal(err)
	}
	if d := h.clock.Now().Sub(start); d < 2*time.Second || d > 2*time.Second+2*pollInterval {
		t.Errorf("killed after %v, want the 2s timeout", d)
	}
	var sigs []os.Signal
	for _, s := range h.sentSignals() {
		sigs = append(sigs, s.sig)
	}
	if want := []os.Signal{syscall.SIGTERM, syscall.SIGKILL}; !reflect.DeepEqual(sigs, want) {
		t.Errorf("signals = %v, want %v", sigs, want)
	}
	if got, want := h.cg.callList(), []string{"kill"}; !reflect.DeepEqual(got, want) {
		t.Errorf("cgroup calls = %q, want %q", got, want)
	}
	if st := h.state(id); st.Status != types.StatusStopped || codeString(st.ExitCode) != "137" {
		t.Errorf("state = %+v", st)
	}
}

func TestStopZeroTimeoutKillsAtOnce(t *testing.T) {
	h := newHarness(t)
	id := h.create(nil)
	h.setRunning(id, ctrPid, shimPid)
	h.setAlive(shimPid, true)
	h.cg.onKill = func(string) { h.markStoppedAs(id, 137) }
	start := h.clock.Now()
	if err := Stop(id, 0); err != nil {
		t.Fatal(err)
	}
	for _, s := range h.sentSignals() {
		if s.sig == syscall.SIGTERM {
			t.Errorf("SIGTERM sent with timeout 0")
		}
	}
	if got, want := h.cg.callList(), []string{"kill"}; !reflect.DeepEqual(got, want) {
		t.Errorf("cgroup calls = %q, want %q", got, want)
	}
	if d := h.clock.Now().Sub(start); d != 0 {
		t.Errorf("Stop waited %v before killing", d)
	}
}

func TestStopContainerRemovedWhileWaiting(t *testing.T) {
	h := newHarness(t)
	id := h.create(func(c *types.ContainerConfig) { c.AutoRemove = true })
	h.setRunning(id, ctrPid, shimPid)
	h.setAlive(shimPid, true)
	h.onSignalProcess = func(pid int, sig os.Signal) error {
		if sig == syscall.SIGTERM {
			if err := h.store.Delete(id); err != nil {
				t.Error(err)
			}
		}
		return nil
	}
	if err := Stop(id, 10*time.Second); err != nil {
		t.Fatal(err)
	}
}

func TestStopShimDiesWithoutRecording(t *testing.T) {
	h := newHarness(t)
	id := h.create(nil)
	h.setRunning(id, ctrPid, shimPid)
	h.setAlive(shimPid, true)
	h.cg.onKill = func(string) { h.setAlive(shimPid, false) }
	if err := Stop(id, time.Second); err != nil {
		t.Fatal(err)
	}
	if st := h.state(id); st.Status != types.StatusStopped || st.Error != ShimDiedError || st.ExitCode != nil {
		t.Errorf("state = %+v, want stopped by Reconcile", st)
	}
}

func TestStopShimAlreadyDead(t *testing.T) {
	h := newHarness(t)
	id := h.create(nil)
	h.setRunning(id, ctrPid, shimPid)
	if err := Stop(id, 10*time.Second); err != nil {
		t.Fatal(err)
	}
	for _, s := range h.sentSignals() {
		if s.sig == syscall.SIGTERM {
			t.Errorf("SIGTERM sent to a container whose shim is dead")
		}
	}
	if st := h.state(id); st.Status != types.StatusStopped || st.Error != ShimDiedError {
		t.Errorf("state = %+v", st)
	}
}

func TestStopStillRunningAfterKill(t *testing.T) {
	h := newHarness(t)
	id := h.create(nil)
	h.setRunning(id, ctrPid, shimPid)
	h.setAlive(shimPid, true)
	start := h.clock.Now()
	err := Stop(id, time.Second)
	if err == nil || !strings.Contains(err.Error(), "still running") {
		t.Fatalf("Stop = %v, want a 'still running' error", err)
	}
	if d := h.clock.Now().Sub(start); d < time.Second+killWait {
		t.Errorf("gave up after %v, want timeout + %v", d, killWait)
	}
	if st := h.state(id); st.Status != types.StatusRunning {
		t.Errorf("state = %+v", st)
	}
}

func TestStopSignalError(t *testing.T) {
	h := newHarness(t)
	id := h.create(nil)
	h.setRunning(id, ctrPid, shimPid)
	h.setAlive(shimPid, true)
	h.onSignalProcess = func(int, os.Signal) error { return container.ErrProcessGone }
	h.cg.onKill = func(string) { h.markStoppedAs(id, 0) }
	// A PID 1 that is already gone is fine: the wait and kill still happen.
	if err := Stop(id, time.Second); err != nil {
		t.Fatalf("Stop with ErrProcessGone = %v", err)
	}

	id2 := h.create(nil)
	h.setRunning(id2, ctrPid, shimPid)
	h.onSignalProcess = func(int, os.Signal) error { return errors.New("operation not permitted") }
	if err := Stop(id2, time.Second); err == nil || !strings.Contains(err.Error(), "not permitted") {
		t.Errorf("Stop = %v, want the signal error", err)
	}
}

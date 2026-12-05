package shim

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/hamoudiayoub/gocker/internal/container"
	"github.com/hamoudiayoub/gocker/internal/types"
)

// ShimDiedError is the Error recorded by Reconcile for a container whose
// supervisor died.
const ShimDiedError = "shim died"

// errUnchanged aborts an UpdateState whose re-check found nothing to do.
var errUnchanged = errors.New("state unchanged")

// Stop sends the container's stop signal (ContainerConfig.StopSignal, from
// the image config; SIGTERM when empty or invalid) to its PID 1, waits up to
// timeout for it to exit, then kills the whole cgroup, and returns once the
// container is recorded as stopped. A container that is not running is not
// an error.
//
// A timeout of 0 (or less) kills at once. The exit code and the stopped
// state are recorded by the shim; if the shim turns out to be dead,
// Reconcile records the container as stopped instead.
func Stop(id string, timeout time.Duration) error {
	st, err := Reconcile(id)
	if err != nil {
		return err
	}
	if !isUp(st) {
		return nil
	}
	if timeout > 0 {
		// PID 1 of a PID namespace only gets the signal if it handles it.
		err := signalProcess(st.Pid, st.PidStartTime, stopSignalOf(id))
		if err != nil && !errors.Is(err, container.ErrProcessGone) {
			return fmt.Errorf("stop container %s: %w", short(id), err)
		}
		if done, err := waitStopped(id, timeout, false); err != nil || done {
			return err
		}
	}
	if err := newCgroups().Kill(id); err != nil {
		return fmt.Errorf("stop container %s: kill cgroup: %w", short(id), err)
	}
	// Killing PID 1 kills its whole PID namespace, even without a cgroup.
	signalProcess(st.Pid, st.PidStartTime, syscall.SIGKILL)
	done, err := waitStopped(id, killWait, true)
	if err != nil || done {
		return err
	}
	st, err = Reconcile(id)
	if err != nil {
		return err
	}
	if isUp(st) {
		return fmt.Errorf("container %s still running %v after SIGKILL", short(id), killWait)
	}
	return nil
}

// waitStopped polls the state of id until it is no longer up (or the
// container was removed) or d elapses. With checkShim, a dead shim ends the
// wait at once through Reconcile.
func waitStopped(id string, d time.Duration, checkShim bool) (bool, error) {
	store := newStore()
	deadline := now().Add(d)
	for {
		st, err := store.LoadState(id)
		if errors.Is(err, container.ErrNotFound) {
			return true, nil // removed (AutoRemove): stopped for good
		}
		if err != nil {
			return false, err
		}
		if !isUp(st) {
			return true, nil
		}
		if checkShim && !processAlive(st.ShimPid, st.ShimStartTime) {
			st, err := Reconcile(id)
			if errors.Is(err, container.ErrNotFound) {
				return true, nil
			}
			if err != nil {
				return false, err
			}
			return !isUp(st), nil
		}
		if !now().Before(deadline) {
			return false, nil
		}
		sleep(pollInterval)
	}
}

// Reconcile repairs a container whose supervisor died. If the state says
// running but the shim (ShimPid + ShimStartTime) is gone, it kills what is
// left of the container, runs Cleanup and records stopped with ExitCode nil
// and Error "shim died". It returns the current state.
//
// Paused counts as running. Created and stopped containers are returned
// as is. The check is repeated under the state lock, so concurrent calls
// repair a container once. A failure to kill leaves the state unchanged
// and is returned; a Cleanup failure is appended to Error ("shim died
// (cleanup: ...)"), since a later Cleanup (rm) retries it. With AutoRemove
// the repaired container is deleted and its final (stopped) state returned.
func Reconcile(id string) (*types.ContainerState, error) {
	store := newStore()
	st, err := store.LoadState(id)
	if err != nil {
		return nil, err
	}
	if !isUp(st) || processAlive(st.ShimPid, st.ShimStartTime) {
		return st, nil
	}
	repaired, err := store.UpdateState(id, func(s *types.ContainerState) error {
		if !isUp(s) || processAlive(s.ShimPid, s.ShimStartTime) {
			return errUnchanged
		}
		cg := newCgroups()
		err := signalProcess(s.Pid, s.PidStartTime, syscall.SIGKILL)
		if err != nil && !errors.Is(err, container.ErrProcessGone) {
			return fmt.Errorf("kill container: %w", err)
		}
		if err := cg.Kill(id); err != nil {
			return fmt.Errorf("kill cgroup: %w", err)
		}
		oom := false
		if stats, err := cg.Stats(id); err == nil && stats != nil && stats.OOMKills > 0 {
			oom = true
		}
		msg := ShimDiedError
		if err := Cleanup(id); err != nil {
			msg += " (" + err.Error() + ")"
		}
		s.Status = types.StatusStopped
		s.ExitCode = nil
		s.OOMKilled = oom
		s.Error = msg
		s.FinishedAt = now().UTC()
		clearProcesses(s)
		return nil
	})
	if errors.Is(err, errUnchanged) {
		return store.LoadState(id)
	}
	if err != nil {
		if errors.Is(err, container.ErrNotFound) {
			return nil, err
		}
		return nil, fmt.Errorf("reconcile container %s: %w", short(id), err)
	}
	if cfg, err := store.LoadConfig(id); err == nil && cfg.AutoRemove {
		Remove(id) // a failure leaves the stopped container for `gocker rm`
	}
	return repaired, nil
}

// stopSignalOf returns the stop signal of container id: its config's
// StopSignal, or SIGTERM when it is empty, invalid or unreadable.
func stopSignalOf(id string) syscall.Signal {
	cfg, err := newStore().LoadConfig(id)
	if err != nil {
		return syscall.SIGTERM
	}
	return parseStopSignal(cfg.StopSignal)
}

// maxSignal is the highest Linux signal number (SIGRTMAX).
const maxSignal = 64

// parseStopSignal parses a stop signal like Docker: a name with or without
// the SIG prefix, in any case ("SIGQUIT", "quit"), or a number ("3"). An
// empty or invalid value gives SIGTERM.
func parseStopSignal(s string) syscall.Signal {
	s = strings.TrimSpace(s)
	if s == "" {
		return syscall.SIGTERM
	}
	if n, err := strconv.Atoi(s); err == nil {
		if n < 1 || n > maxSignal {
			return syscall.SIGTERM
		}
		return syscall.Signal(n)
	}
	name := strings.ToUpper(s)
	if !strings.HasPrefix(name, "SIG") {
		name = "SIG" + name
	}
	if sig := signalNum(name); sig != 0 {
		return sig
	}
	return syscall.SIGTERM
}

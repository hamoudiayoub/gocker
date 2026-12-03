// Package shim supervises one container from start to finish (design §2
// and §4): it creates the cgroup, starts the container through
// internal/runtime, records the state, copies stdout/stderr into
// container.log, waits for the exit, records the exit code and OOM kill,
// and releases host resources.
//
// In the background (`run -d`) the CLI calls Spawn, which starts a detached
// "gocker shim <id>" process (Main) and waits for its start report. In the
// foreground the CLI calls Run itself and plays the shim's role.
//
// Run's sequence: claim the created container (ShimPid = this process),
// cgroups Setup/Create/Open, open container.log, runtime.Start (child born
// in its cgroup, blocked), state running, Resume, Started(nil), forward
// signals while waiting, read the OOM counter, close the log, Cleanup, state
// stopped, delete when AutoRemove. Any start failure ends the same way, with
// the *runtime.InitError exit code (125 for other errors), before Started
// reports it: once the caller hears about a failure, the state is final.
//
// Start report (Spawn ↔ Main): the shim writes one JSON object on one line
// to its fd 3, then closes it:
//
//	{"ok":true}
//	{"exitCode":127,"message":"exec: \"nope\": executable file not found in $PATH"}
//
// EOF without a line means the shim died before reporting.
//
// Stop, Reconcile and Cleanup may be called by any process (CLI commands):
// they coordinate through state.json (flock) and the shim's PID + start time.
//
// PHASE 2 CONTRACT — owned by the "shim" track. internal/cli and
// cmd/gocker/main.go rely on the exported API below; keep these signatures.
package shim

import (
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/hamoudiayoub/gocker/internal/cgroups"
	"github.com/hamoudiayoub/gocker/internal/container"
	"github.com/hamoudiayoub/gocker/internal/logs"
	"github.com/hamoudiayoub/gocker/internal/paths"
	"github.com/hamoudiayoub/gocker/internal/runtime"
	"github.com/hamoudiayoub/gocker/internal/types"
)

// Options of Run.
type Options struct {
	// ID of a container already created in the store (status created).
	ID string
	// Stdin is the container's stdin; nil means /dev/null.
	Stdin io.Reader
	// Stdout and Stderr, when non-nil, also receive the container output
	// (foreground: the terminal). container.log always receives it.
	Stdout io.Writer
	Stderr io.Writer
	// Signals received on this channel are forwarded to the container's
	// PID 1 until it exits. Nil means none.
	Signals <-chan os.Signal
	// Started, if non-nil, is called exactly once: with nil once the
	// container program has been exec'd and the state says running, or
	// with the error that prevented the start.
	Started func(err error)
}

// process is the part of *runtime.Process used by the shim.
type process interface {
	Pid() int
	Resume() error
	Abort() error
	Signal(os.Signal) error
	Wait() (int, error)
}

// cgroupManager is the part of *cgroups.Manager used by the shim.
type cgroupManager interface {
	Setup() error
	Create(id string, r types.Resources) error
	Open(id string) (*os.File, error)
	Stats(id string) (*types.Stats, error)
	Kill(id string) error
	Destroy(id string) error
}

// logSink is the part of *logs.Writer used by the shim.
type logSink interface {
	Stream(stream string) io.Writer
	Close() error
}

// Hooks replaced by unit tests, which must not create namespaces, cgroups
// or real shims.
var (
	startProcess = func(opts runtime.StartOptions) (process, error) {
		p, err := runtime.Start(opts)
		if err != nil {
			return nil, err
		}
		return p, nil
	}
	newCgroups = func() cgroupManager { return cgroups.Default() }
	openLog    = func(path string) (logSink, error) {
		w, err := logs.Open(path)
		if err != nil {
			return nil, err
		}
		return w, nil
	}
	processAlive     = container.ProcessAlive
	processStartTime = container.ProcessStartTime
	signalProcess    = container.SignalProcess
	getpid           = os.Getpid
	now              = time.Now
	sleep            = time.Sleep

	// pollInterval is how often Stop re-reads state.json.
	pollInterval = 100 * time.Millisecond
	// killWait bounds how long Stop waits for the stopped state after
	// killing the cgroup.
	killWait = 10 * time.Second
	// spawnTimeout bounds how long Spawn waits for the shim's report.
	spawnTimeout = 30 * time.Second
)

func newStore() *container.Store { return container.NewStore(paths.ContainersDir()) }

// short returns the 12-character form of a container ID.
func short(id string) string {
	if len(id) > 12 {
		return id[:12]
	}
	return id
}

// isUp reports whether a state says the container's processes may exist.
func isUp(st *types.ContainerState) bool {
	return st.Status == types.StatusRunning || st.Status == types.StatusPaused
}

// exitCodeOf returns the exit code carried by a start error: the
// *runtime.InitError code, 125 otherwise.
func exitCodeOf(err error) int {
	var ie *runtime.InitError
	if errors.As(err, &ie) && ie.ExitCode >= 1 && ie.ExitCode <= 255 {
		return ie.ExitCode
	}
	return runtime.ExitSetupFailed
}

// clearProcesses forgets the PIDs of a container that is no longer up.
func clearProcesses(st *types.ContainerState) {
	st.Pid, st.PidStartTime = 0, 0
	st.ShimPid, st.ShimStartTime = 0, 0
}

// Run runs container opts.ID to completion and returns its exit code
// (128+N when killed by signal N). Start failures are returned as errors;
// a *runtime.InitError keeps its exit code (126, 127, 125). Whatever
// happens, the state ends as stopped, Cleanup has run, and the container is
// deleted when its config has AutoRemove.
//
// Exceptions: a container that cannot be loaded or is not in the created
// state (or is already being started by another live process) is left
// untouched; Run returns 125 and the error. After a successful start,
// problems (log write errors, cleanup failures) are recorded in the state's
// Error and Run returns the exit code with a nil error, unless the exit
// status itself could not be collected.
func Run(opts Options) (int, error) {
	s := &supervisor{opts: opts, id: opts.ID, store: newStore()}
	return s.run()
}

// supervisor is one execution of Run.
type supervisor struct {
	opts     Options
	id       string
	store    *container.Store
	cfg      *types.ContainerConfig
	reported bool
}

// started calls opts.Started at most once.
func (s *supervisor) started(err error) {
	if s.reported {
		return
	}
	s.reported = true
	if s.opts.Started != nil {
		s.opts.Started(err)
	}
}

func (s *supervisor) run() (int, error) {
	cfg, err := s.store.LoadConfig(s.id)
	if err != nil {
		return s.refuse(fmt.Errorf("load container %s: %w", short(s.id), err))
	}
	s.cfg = cfg
	if err := s.claim(); err != nil {
		return s.refuse(err)
	}

	cg := newCgroups()
	if err := cg.Setup(); err != nil {
		return s.failStart(fmt.Errorf("set up cgroups: %w", err))
	}
	if err := cg.Create(s.id, cfg.Resources); err != nil {
		return s.failStart(fmt.Errorf("create the cgroup of container %s: %w", short(s.id), err))
	}
	cgDir, err := cg.Open(s.id)
	if err != nil {
		return s.failStart(fmt.Errorf("open the cgroup of container %s: %w", short(s.id), err))
	}
	logw, err := openLog(paths.ContainerLog(s.id))
	if err != nil {
		cgDir.Close()
		return s.failStart(fmt.Errorf("open the log of container %s: %w", short(s.id), err))
	}
	stdout := &teeWriter{log: logw.Stream(logs.Stdout), extra: s.opts.Stdout}
	stderr := &teeWriter{log: logw.Stream(logs.Stderr), extra: s.opts.Stderr}

	proc, err := startProcess(runtime.StartOptions{
		Config:    cfg,
		CgroupDir: cgDir,
		Stdin:     s.opts.Stdin,
		Stdout:    stdout,
		Stderr:    stderr,
	})
	cgDir.Close() // the child is born in the cgroup: the handle is no longer needed
	if err != nil {
		logw.Close()
		return s.failStart(fmt.Errorf("start container: %w", err))
	}
	if err := s.markRunning(proc.Pid()); err != nil {
		proc.Abort()
		logw.Close()
		return s.failStart(fmt.Errorf("record container %s as running: %w", short(s.id), err))
	}
	if err := proc.Resume(); err != nil {
		// Resume has already reaped the child.
		logw.Close()
		return s.failStart(err)
	}
	s.started(nil)

	code, werr := waitForwarding(proc, s.opts.Signals)
	var problems []string
	if werr != nil {
		problems = append(problems, fmt.Sprintf("wait for the container: %v", werr))
		if code < 0 {
			code = runtime.ExitSetupFailed
		}
	}
	// Read the OOM counter before Cleanup removes the cgroup. Best effort:
	// a missing counter only means OOMKilled stays false.
	oom := false
	if st, err := cg.Stats(s.id); err == nil && st != nil && st.OOMKills > 0 {
		oom = true
	}
	if err := logw.Close(); err != nil {
		problems = append(problems, fmt.Sprintf("close container.log: %v", err))
	}
	if err := firstErr(stdout.logError(), stderr.logError()); err != nil {
		problems = append(problems, fmt.Sprintf("write container.log: %v", err))
	}
	// Cleanup before "stopped": whoever sees the stopped state (Stop, then
	// rm) finds the host resources already released.
	if err := Cleanup(s.id); err != nil {
		problems = append(problems, err.Error())
	}
	s.markStopped(&code, oom, strings.Join(problems, "; "))
	if cfg.AutoRemove {
		s.remove()
	}
	if werr != nil {
		return code, fmt.Errorf("wait for container %s: %w", short(s.id), werr)
	}
	return code, nil
}

// refuse reports a failure that leaves the container untouched.
func (s *supervisor) refuse(err error) (int, error) {
	s.started(err)
	return runtime.ExitSetupFailed, err
}

// failStart ends a start that went wrong: Cleanup, state stopped with the
// error's exit code, removal when AutoRemove, then Started(err).
func (s *supervisor) failStart(err error) (int, error) {
	code := exitCodeOf(err)
	msg := err.Error()
	if cerr := Cleanup(s.id); cerr != nil {
		msg += "; " + cerr.Error()
	}
	s.markStopped(&code, false, msg)
	if s.cfg.AutoRemove {
		s.remove()
	}
	s.started(err)
	return code, err
}

// claim checks that the container is created and records this process as
// its shim, so that a second Run of the same container is refused before it
// touches anything.
func (s *supervisor) claim() error {
	self := getpid()
	selfStart, _ := processStartTime(self)
	_, err := s.store.UpdateState(s.id, func(st *types.ContainerState) error {
		if st.Status != types.StatusCreated {
			return fmt.Errorf("container %s is %s: only a created container can be started", short(s.id), st.Status)
		}
		if st.ShimPid != 0 && st.ShimPid != self && processAlive(st.ShimPid, st.ShimStartTime) {
			return fmt.Errorf("container %s is already being started by process %d", short(s.id), st.ShimPid)
		}
		st.ShimPid, st.ShimStartTime = self, selfStart
		return nil
	})
	return err
}

// markRunning records the container as running with its PID 1.
func (s *supervisor) markRunning(pid int) error {
	pidStart, _ := processStartTime(pid)
	self := getpid()
	selfStart, _ := processStartTime(self)
	_, err := s.store.UpdateState(s.id, func(st *types.ContainerState) error {
		if st.Status != types.StatusCreated {
			return fmt.Errorf("status changed to %s while starting", st.Status)
		}
		st.Status = types.StatusRunning
		st.Pid, st.PidStartTime = pid, pidStart
		st.ShimPid, st.ShimStartTime = self, selfStart
		st.StartedAt = now().UTC()
		st.FinishedAt = time.Time{}
		st.ExitCode = nil
		st.OOMKilled = false
		st.Error = ""
		return nil
	})
	return err
}

// markStopped records the end of the container. Errors are ignored: the
// container may have been removed meanwhile (rm -f), and nobody is left to
// tell otherwise.
func (s *supervisor) markStopped(code *int, oom bool, msg string) {
	s.store.UpdateState(s.id, func(st *types.ContainerState) error {
		st.Status = types.StatusStopped
		st.ExitCode = code
		st.OOMKilled = oom
		st.Error = msg
		st.FinishedAt = now().UTC()
		clearProcesses(st)
		return nil
	})
}

// remove deletes the container (AutoRemove). Already gone is fine.
func (s *supervisor) remove() {
	s.store.Delete(s.id)
}

// waitForwarding waits for the container to exit while forwarding the
// signals received on sigs. Errors of Signal are irrelevant: the container
// may already be gone.
func waitForwarding(proc process, sigs <-chan os.Signal) (int, error) {
	type result struct {
		code int
		err  error
	}
	done := make(chan result, 1)
	go func() {
		code, err := proc.Wait()
		done <- result{code, err}
	}()
	for {
		select {
		case r := <-done:
			return r.code, r.err
		case sig, ok := <-sigs:
			if !ok {
				sigs = nil // closed: stop selecting on it
				continue
			}
			proc.Signal(sig)
		}
	}
}

// teeWriter sends the container output to container.log and, best effort,
// to an extra writer (the foreground terminal). It never fails: a terminal
// that went away or a full disk must not make the container's writes fail
// (EPIPE) or stop the log copy. The first log error is kept for the state;
// the extra writer is dropped after its first error.
type teeWriter struct {
	log   io.Writer
	extra io.Writer

	mu          sync.Mutex
	logErr      error
	extraFailed bool
}

func (t *teeWriter) Write(p []byte) (int, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if _, err := t.log.Write(p); err != nil && t.logErr == nil {
		t.logErr = err
	}
	if t.extra != nil && !t.extraFailed {
		if _, err := t.extra.Write(p); err != nil {
			t.extraFailed = true
		}
	}
	return len(p), nil
}

// logError returns the first error writing to the log.
func (t *teeWriter) logError() error {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.logErr
}

func firstErr(errs ...error) error {
	for _, err := range errs {
		if err != nil {
			return err
		}
	}
	return nil
}

// Cleanup releases what container id holds on the host: its cgroup today,
// its network and root filesystem in later phases. Idempotent; safe to call
// after a crash, for a container that never started, or twice.
func Cleanup(id string) error {
	if !container.ValidID(id) {
		return fmt.Errorf("cleanup: invalid container ID %q", id)
	}
	if err := newCgroups().Destroy(id); err != nil {
		return fmt.Errorf("cleanup container %s: remove cgroup: %w", short(id), err)
	}
	return nil
}

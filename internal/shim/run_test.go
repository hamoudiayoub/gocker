package shim

import (
	"bytes"
	"errors"
	"os"
	"reflect"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/hamoudiayoub/gocker/internal/container"
	"github.com/hamoudiayoub/gocker/internal/logs"
	"github.com/hamoudiayoub/gocker/internal/paths"
	"github.com/hamoudiayoub/gocker/internal/runtime"
	"github.com/hamoudiayoub/gocker/internal/types"
)

func TestRunSuccess(t *testing.T) {
	h := newHarness(t)
	res := types.Resources{MemoryBytes: 64 << 20, NanoCPUs: 500000000, PidsLimit: 10}
	id := h.create(func(c *types.ContainerConfig) { c.Resources = res })
	h.onStart = func(opts runtime.StartOptions) {
		opts.Stdout.Write([]byte("hello\n"))
		opts.Stderr.Write([]byte("oops\n"))
	}
	stdin := strings.NewReader("input")
	var term, termErr bytes.Buffer
	var startedErrs []error
	var atStart *types.ContainerState
	code, err := Run(Options{
		ID: id, Stdin: stdin, Stdout: &term, Stderr: &termErr,
		Started: func(err error) {
			startedErrs = append(startedErrs, err)
			atStart = h.state(id)
			h.proc.finish(3)
		},
	})
	if code != 3 || err != nil {
		t.Fatalf("Run = %d, %v; want 3, nil", code, err)
	}
	if len(startedErrs) != 1 || startedErrs[0] != nil {
		t.Fatalf("Started calls = %v, want exactly one with nil", startedErrs)
	}

	// When Started(nil) is called, the state says running.
	start := h.clock.Now()
	if atStart.Status != types.StatusRunning || atStart.Pid != 4242 || atStart.PidStartTime != startTimeOf(4242) ||
		atStart.ShimPid != selfPid || atStart.ShimStartTime != startTimeOf(selfPid) ||
		!atStart.StartedAt.Equal(start) || atStart.ExitCode != nil {
		t.Errorf("state at Started = %+v", atStart)
	}

	st := h.state(id)
	if st.Status != types.StatusStopped || codeString(st.ExitCode) != "3" || st.OOMKilled || st.Error != "" ||
		st.Pid != 0 || st.PidStartTime != 0 || st.ShimPid != 0 || st.ShimStartTime != 0 ||
		!st.FinishedAt.Equal(start) || !st.StartedAt.Equal(start) {
		t.Errorf("final state = %+v (exit %s)", st, codeString(st.ExitCode))
	}

	if got, want := h.cg.callList(), []string{"setup", "create", "open", "stats", "destroy"}; !reflect.DeepEqual(got, want) {
		t.Errorf("cgroup calls = %q, want %q", got, want)
	}
	if !reflect.DeepEqual(h.cg.ids, map[string]bool{id: true}) {
		t.Errorf("cgroup calls for IDs %v, want only %s", h.cg.ids, id)
	}
	if h.cg.resources != res {
		t.Errorf("Create got resources %+v, want %+v", h.cg.resources, res)
	}
	if len(h.cg.opened) != 1 {
		t.Fatalf("Open called %d times", len(h.cg.opened))
	}
	if err := h.cg.opened[0].Close(); !errors.Is(err, os.ErrClosed) {
		t.Errorf("the cgroup handle was not closed (Close again: %v)", err)
	}

	opts := h.startOpts
	if opts == nil || opts.Config == nil || opts.Config.ID != id {
		t.Fatalf("StartOptions = %+v, want the config of %s", opts, id)
	}
	if opts.CgroupDir != h.cg.opened[0] {
		t.Errorf("StartOptions.CgroupDir is not the opened cgroup")
	}
	if opts.Stdin != stdin {
		t.Errorf("StartOptions.Stdin is not Options.Stdin")
	}

	if h.logPath != paths.ContainerLog(id) {
		t.Errorf("log opened at %s, want %s", h.logPath, paths.ContainerLog(id))
	}
	if got := h.log.text(logs.Stdout); got != "hello\n" {
		t.Errorf("log stdout = %q", got)
	}
	if got := h.log.text(logs.Stderr); got != "oops\n" {
		t.Errorf("log stderr = %q", got)
	}
	if n := h.log.closeCount(); n != 1 {
		t.Errorf("log closed %d times, want 1", n)
	}
	if term.String() != "hello\n" || termErr.String() != "oops\n" {
		t.Errorf("terminal got stdout %q, stderr %q", term.String(), termErr.String())
	}
}

func TestRunWithoutTerminalOrCallback(t *testing.T) {
	h := newHarness(t)
	id := h.create(nil)
	h.onStart = func(opts runtime.StartOptions) {
		if opts.Stdin != nil {
			t.Errorf("Stdin = %v, want nil (/dev/null)", opts.Stdin)
		}
		opts.Stdout.Write([]byte("detached\n"))
	}
	h.proc.onResume = func(p *fakeProcess) { p.finish(0) }
	if code, err := Run(Options{ID: id}); code != 0 || err != nil {
		t.Fatalf("Run = %d, %v", code, err)
	}
	if got := h.log.text(logs.Stdout); got != "detached\n" {
		t.Errorf("log stdout = %q", got)
	}
}

func TestRunOOMKilled(t *testing.T) {
	h := newHarness(t)
	id := h.create(nil)
	h.cg.oomKills = 1
	h.proc.onResume = func(p *fakeProcess) { p.finish(137) }
	code, err := Run(Options{ID: id})
	if code != 137 || err != nil {
		t.Fatalf("Run = %d, %v; want 137, nil", code, err)
	}
	if st := h.state(id); !st.OOMKilled || codeString(st.ExitCode) != "137" || st.Status != types.StatusStopped {
		t.Errorf("state = %+v, want stopped, exit 137, OOMKilled", st)
	}
}

func TestRunInitError(t *testing.T) {
	h := newHarness(t)
	id := h.create(nil)
	msg := `exec: "nope": executable file not found in $PATH`
	h.proc.resumeErr = &runtime.InitError{ExitCode: 127, Message: msg}
	var startedErrs []error
	var atStarted *types.ContainerState
	code, err := Run(Options{ID: id, Started: func(err error) {
		startedErrs = append(startedErrs, err)
		atStarted = h.state(id)
	}})
	var ie *runtime.InitError
	if code != 127 || !errors.As(err, &ie) || ie.ExitCode != 127 {
		t.Fatalf("Run = %d, %v; want 127 and an InitError", code, err)
	}
	if len(startedErrs) != 1 || !errors.As(startedErrs[0], &ie) {
		t.Fatalf("Started calls = %v, want one with the InitError", startedErrs)
	}
	// The failure is reported once the state is final.
	if atStarted.Status != types.StatusStopped || codeString(atStarted.ExitCode) != "127" {
		t.Errorf("state when Started was called = %+v, want stopped 127", atStarted)
	}
	st := h.state(id)
	if st.Status != types.StatusStopped || codeString(st.ExitCode) != "127" || st.Error != msg ||
		st.Pid != 0 || st.ShimPid != 0 || st.FinishedAt.IsZero() {
		t.Errorf("state = %+v", st)
	}
	if got, want := h.cg.callList(), []string{"setup", "create", "open", "destroy"}; !reflect.DeepEqual(got, want) {
		t.Errorf("cgroup calls = %q, want %q", got, want)
	}
	if n := h.log.closeCount(); n != 1 {
		t.Errorf("log closed %d times, want 1", n)
	}
}

func TestRunStartError(t *testing.T) {
	h := newHarness(t)
	id := h.create(nil)
	h.startErr = errors.New("clone3: operation not permitted")
	var startedErrs []error
	code, err := Run(Options{ID: id, Started: func(err error) { startedErrs = append(startedErrs, err) }})
	if code != 125 || err == nil || !strings.Contains(err.Error(), "clone3") {
		t.Fatalf("Run = %d, %v; want 125 and the start error", code, err)
	}
	if len(startedErrs) != 1 || startedErrs[0] == nil {
		t.Fatalf("Started calls = %v", startedErrs)
	}
	st := h.state(id)
	if st.Status != types.StatusStopped || codeString(st.ExitCode) != "125" || !strings.Contains(st.Error, "clone3") {
		t.Errorf("state = %+v", st)
	}
	if got := h.cg.callList(); got[len(got)-1] != "destroy" {
		t.Errorf("cgroup calls = %q, want Cleanup last", got)
	}
	if n := h.log.closeCount(); n != 1 {
		t.Errorf("log closed %d times, want 1", n)
	}
}

func TestRunCgroupError(t *testing.T) {
	h := newHarness(t)
	id := h.create(nil)
	h.cg.createErr = errors.New("memory controller not available")
	code, err := Run(Options{ID: id})
	if code != 125 || err == nil {
		t.Fatalf("Run = %d, %v; want 125 and an error", code, err)
	}
	if h.startCalls != 0 || h.logPath != "" {
		t.Errorf("container started (%d) or log opened (%q) after a cgroup failure", h.startCalls, h.logPath)
	}
	if got, want := h.cg.callList(), []string{"setup", "create", "destroy"}; !reflect.DeepEqual(got, want) {
		t.Errorf("cgroup calls = %q, want %q", got, want)
	}
	if st := h.state(id); st.Status != types.StatusStopped || codeString(st.ExitCode) != "125" ||
		!strings.Contains(st.Error, "memory controller not available") {
		t.Errorf("state = %+v", st)
	}
}

func TestRunLogOpenError(t *testing.T) {
	h := newHarness(t)
	id := h.create(nil)
	h.openLogErr = errors.New("read-only file system")
	code, err := Run(Options{ID: id})
	if code != 125 || err == nil || h.startCalls != 0 {
		t.Fatalf("Run = %d, %v (starts %d); want 125 without starting", code, err, h.startCalls)
	}
	if err := h.cg.opened[0].Close(); !errors.Is(err, os.ErrClosed) {
		t.Errorf("the cgroup handle was not closed")
	}
}

func TestRunAutoRemove(t *testing.T) {
	for _, tc := range []struct {
		name      string
		resumeErr error
	}{
		{"exit", nil},
		{"start failure", &runtime.InitError{ExitCode: 126, Message: "permission denied"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t)
			id := h.create(func(c *types.ContainerConfig) { c.AutoRemove = true })
			h.proc.resumeErr = tc.resumeErr
			h.proc.onResume = func(p *fakeProcess) { p.finish(0) }
			Run(Options{ID: id})
			if _, err := h.store.LoadState(id); !errors.Is(err, container.ErrNotFound) {
				t.Errorf("container still exists after Run with AutoRemove (LoadState: %v)", err)
			}
			if got := h.cg.callList(); got[len(got)-1] != "destroy" {
				t.Errorf("cgroup calls = %q, want Cleanup", got)
			}
		})
	}
}

func TestRunRefusesContainerNotCreated(t *testing.T) {
	h := newHarness(t)
	id := h.create(nil)
	h.markStoppedAs(id, 0)
	var startedErrs []error
	code, err := Run(Options{ID: id, Started: func(err error) { startedErrs = append(startedErrs, err) }})
	if code != 125 || err == nil || !strings.Contains(err.Error(), "stopped") {
		t.Fatalf("Run = %d, %v; want 125 and a 'stopped' error", code, err)
	}
	if len(startedErrs) != 1 || startedErrs[0] == nil {
		t.Errorf("Started calls = %v", startedErrs)
	}
	if calls := h.cg.callList(); len(calls) != 0 {
		t.Errorf("cgroup calls = %q, want none", calls)
	}
	if st := h.state(id); st.Status != types.StatusStopped || codeString(st.ExitCode) != "0" || st.Error != "" {
		t.Errorf("state changed: %+v", st)
	}
}

func TestRunRefusesContainerClaimedByLiveProcess(t *testing.T) {
	h := newHarness(t)
	id := h.create(nil)
	h.update(id, func(st *types.ContainerState) { st.ShimPid, st.ShimStartTime = 777, startTimeOf(777) })
	h.setAlive(777, true)
	if code, err := Run(Options{ID: id}); code != 125 || err == nil {
		t.Fatalf("Run = %d, %v; want a refusal", code, err)
	}
	if st := h.state(id); st.Status != types.StatusCreated || st.ShimPid != 777 {
		t.Errorf("state changed: %+v", st)
	}

	// Once that process is dead, the container can be started.
	h.setAlive(777, false)
	h.proc.onResume = func(p *fakeProcess) { p.finish(0) }
	if code, err := Run(Options{ID: id}); code != 0 || err != nil {
		t.Fatalf("Run after the claimant died = %d, %v", code, err)
	}
}

func TestRunMissingContainer(t *testing.T) {
	h := newHarness(t)
	var startedErrs []error
	code, err := Run(Options{ID: strings.Repeat("a", 64), Started: func(err error) { startedErrs = append(startedErrs, err) }})
	if code != 125 || !errors.Is(err, container.ErrNotFound) || len(startedErrs) != 1 {
		t.Fatalf("Run = %d, %v (Started %v); want 125 and ErrNotFound", code, err, startedErrs)
	}
	if calls := h.cg.callList(); len(calls) != 0 {
		t.Errorf("cgroup calls = %q, want none", calls)
	}
}

func TestRunForwardsSignals(t *testing.T) {
	h := newHarness(t)
	id := h.create(nil)
	// Signals queued before the start are forwarded once the program runs.
	sigs := make(chan os.Signal, 4)
	sigs <- syscall.SIGHUP
	sigs <- syscall.SIGTERM
	h.proc.onSignal = func(p *fakeProcess, sig os.Signal) {
		if sig == syscall.SIGTERM {
			p.finish(143)
		}
	}
	code, err := Run(Options{ID: id, Signals: sigs})
	if code != 143 || err != nil {
		t.Fatalf("Run = %d, %v; want 143, nil", code, err)
	}
	if got, want := h.proc.gotSignals(), []os.Signal{syscall.SIGHUP, syscall.SIGTERM}; !reflect.DeepEqual(got, want) {
		t.Errorf("forwarded %v, want %v", got, want)
	}
	if h.proc.signalsBeforeResume != 0 {
		t.Errorf("%d signals forwarded before Resume", h.proc.signalsBeforeResume)
	}
	if st := h.state(id); codeString(st.ExitCode) != "143" {
		t.Errorf("exit code = %s, want 143", codeString(st.ExitCode))
	}
}

func TestRunClosedSignalChannel(t *testing.T) {
	h := newHarness(t)
	id := h.create(nil)
	sigs := make(chan os.Signal)
	close(sigs)
	h.proc.onResume = func(p *fakeProcess) {
		go func() {
			time.Sleep(20 * time.Millisecond)
			p.finish(5)
		}()
	}
	if code, err := Run(Options{ID: id, Signals: sigs}); code != 5 || err != nil {
		t.Fatalf("Run = %d, %v; want 5, nil", code, err)
	}
}

func TestRunRecordsLogErrors(t *testing.T) {
	h := newHarness(t)
	id := h.create(nil)
	h.log.writeErr = errors.New("no space left on device")
	h.onStart = func(opts runtime.StartOptions) {
		if n, err := opts.Stdout.Write([]byte("lost\n")); n != 5 || err != nil {
			t.Errorf("container write = %d, %v; want 5, nil despite the log error", n, err)
		}
	}
	h.proc.onResume = func(p *fakeProcess) { p.finish(0) }
	code, err := Run(Options{ID: id})
	if code != 0 || err != nil {
		t.Fatalf("Run = %d, %v; want 0, nil", code, err)
	}
	if st := h.state(id); !strings.Contains(st.Error, "no space left on device") || codeString(st.ExitCode) != "0" {
		t.Errorf("state = %+v, want exit 0 and the log error", st)
	}
}

func TestRunRecordsCleanupError(t *testing.T) {
	h := newHarness(t)
	id := h.create(nil)
	h.cg.destroyErr = errors.New("device or resource busy")
	h.proc.onResume = func(p *fakeProcess) { p.finish(0) }
	if code, err := Run(Options{ID: id}); code != 0 || err != nil {
		t.Fatalf("Run = %d, %v; want 0, nil", code, err)
	}
	if st := h.state(id); st.Status != types.StatusStopped || !strings.Contains(st.Error, "device or resource busy") {
		t.Errorf("state = %+v, want stopped with the cleanup error", st)
	}
}

type failingWriter struct{ n int }

func (w *failingWriter) Write(p []byte) (int, error) {
	w.n++
	return 0, errors.New("broken pipe")
}

func TestTeeWriter(t *testing.T) {
	var log bytes.Buffer
	term := &failingWriter{}
	tw := &teeWriter{log: &log, extra: term}
	for _, s := range []string{"a\n", "b\n", "c\n"} {
		if n, err := tw.Write([]byte(s)); n != len(s) || err != nil {
			t.Fatalf("Write = %d, %v", n, err)
		}
	}
	if log.String() != "a\nb\nc\n" {
		t.Errorf("log = %q, want every write", log.String())
	}
	if term.n != 1 {
		t.Errorf("failing terminal written %d times, want 1 (dropped after its first error)", term.n)
	}
	if tw.logError() != nil {
		t.Errorf("logError = %v", tw.logError())
	}

	bad := &teeWriter{log: &failingWriter{}}
	bad.Write([]byte("x"))
	if bad.logError() == nil {
		t.Error("log error not recorded")
	}
}

func TestCleanup(t *testing.T) {
	h := newHarness(t)
	id := strings.Repeat("b", 64)
	if err := Cleanup(id); err != nil {
		t.Fatal(err)
	}
	if err := Cleanup("../../etc"); err == nil {
		t.Error("Cleanup of an invalid ID succeeded")
	}
	if got, want := h.cg.callList(), []string{"destroy"}; !reflect.DeepEqual(got, want) {
		t.Errorf("cgroup calls = %q, want %q", got, want)
	}
	h.cg.destroyErr = errors.New("busy")
	if err := Cleanup(id); err == nil || !strings.Contains(err.Error(), "busy") {
		t.Errorf("Cleanup = %v, want the Destroy error", err)
	}
}

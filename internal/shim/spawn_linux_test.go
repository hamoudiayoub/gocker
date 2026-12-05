//go:build linux

package shim

import (
	"bufio"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/hamoudiayoub/gocker/internal/paths"
	"github.com/hamoudiayoub/gocker/internal/runtime"
	"github.com/hamoudiayoub/gocker/internal/types"
)

// Spawn re-executes /proc/self/exe as "shim <id>": in these tests that is
// the test binary itself, which TestMain turns into a fake shim. The fake
// runs the real Main with fake cgroups, log and container process, so the
// guard, fd 3, the session, the report and the state transitions are real,
// while no namespace or cgroup is ever touched.
func TestMain(m *testing.M) {
	if len(os.Args) > 1 && os.Args[1] == "shim" {
		fakeShimMain(os.Args[2:]) // never returns
	}
	os.Exit(m.Run())
}

// Environment of the fake shim.
const (
	// fakeModeEnv selects the fake: "" runs Main; "crash", "garbage" and
	// "hang" misbehave before reporting.
	fakeModeEnv = "GOCKER_SHIM_TEST_MODE"
	// fakeResumeEnv, when set, is the exit code of an InitError from Resume.
	fakeResumeEnv = "GOCKER_SHIM_TEST_RESUME"
	// fakeExitEnv is the exit code of the fake container program.
	fakeExitEnv = "GOCKER_SHIM_TEST_EXIT"
	// fakeLifetime is how long the fake container program runs.
	fakeLifetime = 1500 * time.Millisecond
)

// observations are what the fake shim sees of its own process.
type observations struct {
	Pid, Sid      int
	Cwd           string
	GuardSet      bool
	Stdin, Stdout string
	ReportCloexec bool
	SigIgn        uint64
}

func observationsPath() string { return filepath.Join(paths.Root(), "observed.json") }

func fakeShimMain(args []string) {
	switch os.Getenv(fakeModeEnv) {
	case "crash":
		if len(args) == 1 {
			newStore().UpdateState(args[0], func(st *types.ContainerState) error {
				st.Error = "boom"
				return nil
			})
		}
		os.Exit(3)
	case "garbage":
		os.NewFile(reportFD, "report").Write([]byte("garbage\n"))
		os.Exit(0)
	case "hang":
		time.Sleep(time.Minute)
		os.Exit(0)
	}
	newCgroups = func() cgroupManager { return &fakeCgroups{} }
	newStorage = func() rootfsStore { return &fakeStorage{} }
	installNetworkFakes()
	openLog = func(string) (logSink, error) { return &fakeLog{}, nil }
	startProcess = func(opts runtime.StartOptions) (process, error) {
		writeObservations()
		p := newFakeProcess(os.Getpid())
		if c := os.Getenv(fakeResumeEnv); c != "" {
			n, _ := strconv.Atoi(c)
			p.resumeErr = &runtime.InitError{ExitCode: n, Message: "fake init failure"}
		}
		code, _ := strconv.Atoi(os.Getenv(fakeExitEnv))
		p.onResume = func(p *fakeProcess) {
			go func() {
				time.Sleep(fakeLifetime)
				p.finish(code)
			}()
		}
		return p, nil
	}
	Main(args)
}

func writeObservations() {
	var o observations
	o.Pid = os.Getpid()
	o.Sid, _ = unix.Getsid(0)
	o.Cwd, _ = os.Getwd()
	_, o.GuardSet = os.LookupEnv(ShimEnv)
	o.Stdin, _ = os.Readlink("/proc/self/fd/0")
	o.Stdout, _ = os.Readlink("/proc/self/fd/1")
	flags, err := unix.FcntlInt(reportFD, unix.F_GETFD, 0)
	o.ReportCloexec = err == nil && flags&unix.FD_CLOEXEC != 0
	if f, err := os.Open("/proc/self/status"); err == nil {
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			if v, ok := strings.CutPrefix(sc.Text(), "SigIgn:"); ok {
				o.SigIgn, _ = strconv.ParseUint(strings.TrimSpace(v), 16, 64)
			}
		}
		f.Close()
	}
	data, _ := json.Marshal(o)
	os.WriteFile(observationsPath(), data, 0o600)
}

// newSpawnHarness is newHarness for tests that start a fake shim: the
// parent keeps its fakes (used by Reconcile), but real time.
func newSpawnHarness(t *testing.T) *harness {
	t.Helper()
	h := newHarness(t)
	now, sleep = time.Now, time.Sleep
	for _, k := range []string{fakeModeEnv, fakeResumeEnv, fakeExitEnv} {
		t.Setenv(k, "")
	}
	return h
}

// waitStoppedReal polls the real state until it is stopped.
func (h *harness) waitStoppedReal(id string, timeout time.Duration) *types.ContainerState {
	h.t.Helper()
	deadline := time.Now().Add(timeout)
	for {
		st := h.state(id)
		if st.Status == types.StatusStopped {
			return st
		}
		if time.Now().After(deadline) {
			h.t.Fatalf("container still %s after %v: %+v", st.Status, timeout, st)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func TestSpawnRunsDetachedShim(t *testing.T) {
	h := newSpawnHarness(t)
	t.Setenv(fakeExitEnv, "7")
	id := h.create(nil)
	if err := Spawn(id); err != nil {
		t.Fatalf("Spawn: %v", err)
	}

	data, err := os.ReadFile(observationsPath())
	if err != nil {
		t.Fatal(err)
	}
	var o observations
	if err := json.Unmarshal(data, &o); err != nil {
		t.Fatal(err)
	}
	// Spawn returns once the state says running.
	st := h.state(id)
	if st.Status != types.StatusRunning || st.ShimPid != o.Pid || st.ShimStartTime == 0 {
		t.Errorf("state after Spawn = %+v, want running under shim %d", st, o.Pid)
	}

	if o.Sid != o.Pid {
		t.Errorf("shim session %d, want its own (pid %d)", o.Sid, o.Pid)
	}
	if o.Cwd != "/" {
		t.Errorf("shim working directory %q, want /", o.Cwd)
	}
	if o.GuardSet {
		t.Errorf("%s still set when the container starts", ShimEnv)
	}
	if o.Stdin != os.DevNull || o.Stdout != os.DevNull {
		t.Errorf("shim stdin %q, stdout %q, want %s", o.Stdin, o.Stdout, os.DevNull)
	}
	if !o.ReportCloexec {
		t.Error("fd 3 is not close-on-exec in the shim")
	}
	for _, sig := range []syscall.Signal{syscall.SIGHUP, syscall.SIGINT, syscall.SIGPIPE} {
		if o.SigIgn&(1<<(uint(sig)-1)) != 0 {
			t.Errorf("%v is SIG_IGN in the shim: the container would inherit it", sig)
		}
	}

	st = h.waitStoppedReal(id, 10*time.Second)
	if codeString(st.ExitCode) != "7" || st.Error != "" || st.ShimPid != 0 {
		t.Errorf("final state = %+v (exit %s)", st, codeString(st.ExitCode))
	}
}

func TestSpawnReportsInitError(t *testing.T) {
	h := newSpawnHarness(t)
	t.Setenv(fakeResumeEnv, "127")
	id := h.create(nil)
	err := Spawn(id)
	var ie *runtime.InitError
	if !errors.As(err, &ie) || ie.ExitCode != 127 || ie.Message != "fake init failure" {
		t.Fatalf("Spawn = %#v, want InitError 127", err)
	}
	// The state is final when the failure is reported.
	if st := h.state(id); st.Status != types.StatusStopped || codeString(st.ExitCode) != "127" {
		t.Errorf("state = %+v", st)
	}
}

func TestSpawnShimDiesBeforeReport(t *testing.T) {
	h := newSpawnHarness(t)
	t.Setenv(fakeModeEnv, "crash")
	id := h.create(nil)
	err := Spawn(id)
	if err == nil || err.Error() != "shim exited before reporting: boom" {
		t.Fatalf("Spawn = %v, want the state's error", err)
	}
}

func TestSpawnMalformedReport(t *testing.T) {
	h := newSpawnHarness(t)
	t.Setenv(fakeModeEnv, "garbage")
	id := h.create(nil)
	if err := Spawn(id); err == nil || !strings.Contains(err.Error(), "malformed") {
		t.Fatalf("Spawn = %v, want a malformed report error", err)
	}
}

func TestSpawnTimeout(t *testing.T) {
	h := newSpawnHarness(t)
	t.Setenv(fakeModeEnv, "hang")
	spawnTimeout = 300 * time.Millisecond
	id := h.create(nil)
	start := time.Now()
	err := Spawn(id)
	if err == nil || !strings.Contains(err.Error(), "did not report") {
		t.Fatalf("Spawn = %v, want a timeout error", err)
	}
	if d := time.Since(start); d > 10*time.Second {
		t.Errorf("Spawn took %v", d)
	}
	if st := h.state(id); st.Status != types.StatusCreated {
		t.Errorf("state = %+v, want still created", st)
	}
}

func TestSpawnInvalidID(t *testing.T) {
	newSpawnHarness(t)
	if err := Spawn("nope"); err == nil {
		t.Error("Spawn of an invalid ID succeeded")
	}
}

func TestMainRefusesManualRun(t *testing.T) {
	newSpawnHarness(t)
	id := strings.Repeat("e", 64)
	var env []string
	for _, kv := range os.Environ() {
		if !strings.HasPrefix(kv, ShimEnv+"=") {
			env = append(env, kv)
		}
	}
	for _, tc := range []struct {
		env  []string
		args []string
		want string
	}{
		{env, []string{"shim", id}, "internal command"},
		{append(env, ShimEnv+"=1"), []string{"shim", "nope"}, "usage"},
		{append(env, ShimEnv+"=1"), []string{"shim", id, id}, "usage"},
	} {
		cmd := exec.Command(selfExe, tc.args...)
		cmd.Env = tc.env
		out, err := cmd.CombinedOutput()
		var exitErr *exec.ExitError
		if !errors.As(err, &exitErr) || exitErr.ExitCode() != 1 || !strings.Contains(string(out), tc.want) {
			t.Errorf("shim %q: err %v, output %q; want exit 1 and %q", tc.args[1:], err, out, tc.want)
		}
	}
}

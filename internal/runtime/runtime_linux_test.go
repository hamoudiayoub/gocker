package runtime

// These tests exercise Start/Resume/Abort/Signal/Wait for real with the
// helper-process pattern: start(..., namespaces=false) re-executes this
// test binary as "/proc/self/exe init <scenario>" WITHOUT any namespace,
// and TestMain turns it into a fake init that speaks the pipe protocol.
// Nothing here needs root or touches mounts, hostname or network.

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	goruntime "runtime"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/hamoudiayoub/gocker/internal/types"
)

// targetEnv selects what the program exec'd by the fake init does.
const targetEnv = "GOCKER_RUNTIME_TEST_TARGET"

func TestMain(m *testing.M) {
	if os.Getenv(InitEnv) == "1" && len(os.Args) == 3 && os.Args[1] == "init" {
		os.Exit(fakeInit(os.Args[2]))
	}
	if mode := os.Getenv(targetEnv); mode != "" {
		os.Exit(fakeTarget(mode))
	}
	os.Exit(m.Run())
}

// fakeInit is the child side of the protocol, like initproc but without
// any setup. scenario is the "container ID":
//
//	exit-early-N  exit N without reading the sync pipe
//	fail          report a 127 error after the go signal
//	check-child   exec target exit-0 if GOCKER_ROOT survived and the child
//	              leads its own session, else report
//	exec-MODE     exec the target in MODE after the go signal
func fakeInit(scenario string) int {
	if n, ok := strings.CutPrefix(scenario, "exit-early-"); ok {
		code, _ := strconv.Atoi(n)
		return code
	}
	unix.CloseOnExec(SyncFD)
	unix.CloseOnExec(ErrorFD)
	syncR := os.NewFile(SyncFD, "sync")
	errW := os.NewFile(ErrorFD, "errors")
	defer goruntime.KeepAlive(errW) // no finalizer may close it before exec

	if err := ReceiveGo(syncR); err != nil {
		if errors.Is(err, ErrAborted) {
			return 1
		}
		WriteInitError(errW, ExitSetupFailed, err.Error())
		return ExitSetupFailed
	}
	syncR.Close()

	mode := ""
	switch {
	case scenario == "fail":
		WriteInitError(errW, ExitNotFound, `exec: "nope": executable file not found in $PATH`)
		return ExitNotFound
	case scenario == "check-child":
		if got := os.Getenv("GOCKER_ROOT"); got != testRoot {
			WriteInitError(errW, ExitSetupFailed, fmt.Sprintf("GOCKER_ROOT = %q in the child, want %q", got, testRoot))
			return ExitSetupFailed
		}
		if sid, err := unix.Getsid(0); err != nil || sid != os.Getpid() {
			WriteInitError(errW, ExitSetupFailed, fmt.Sprintf("child is not a session leader: sid %d, pid %d, %v", sid, os.Getpid(), err))
			return ExitSetupFailed
		}
		mode = "exit-0"
	case strings.HasPrefix(scenario, "exec-"):
		mode = strings.TrimPrefix(scenario, "exec-")
	default:
		WriteInitError(errW, ExitSetupFailed, "unknown scenario "+scenario)
		return ExitSetupFailed
	}
	err := unix.Exec("/proc/self/exe", []string{"target"}, []string{targetEnv + "=" + mode})
	WriteInitError(errW, ExitSetupFailed, err.Error())
	return ExitSetupFailed
}

// fakeTarget plays the container program.
func fakeTarget(mode string) int {
	switch {
	case mode == "sleep":
		time.Sleep(time.Hour)
		return 0
	case strings.HasPrefix(mode, "exit-"):
		code, _ := strconv.Atoi(strings.TrimPrefix(mode, "exit-"))
		fmt.Println("target-out")
		return code
	}
	return 99
}

const testRoot = "/gocker-runtime-test-root" // never created: only compared

const timeout = 20 * time.Second

func startFake(t *testing.T, scenario string, opts StartOptions) *Process {
	t.Helper()
	opts.Config = &types.ContainerConfig{ID: scenario}
	if opts.Stderr == nil {
		opts.Stderr = os.Stderr
	}
	p, err := start(opts, false)
	if err != nil {
		t.Fatalf("start: %v", err)
	}
	if p.Pid() <= 0 {
		t.Fatalf("Pid() = %d", p.Pid())
	}
	t.Cleanup(func() {
		p.kill()
		p.Wait()
	})
	return p
}

// within runs fn and fails the test if it blocks: a protocol bug (an end
// of a pipe left open) shows up as a hang.
func within(t *testing.T, p *Process, what string, fn func()) {
	t.Helper()
	done := make(chan struct{})
	go func() {
		defer close(done)
		fn()
	}()
	select {
	case <-done:
	case <-time.After(timeout):
		p.kill()
		t.Fatalf("%s did not return within %v", what, timeout)
	}
}

func resume(t *testing.T, p *Process) (err error) {
	t.Helper()
	within(t, p, "Resume", func() { err = p.Resume() })
	return err
}

func wait(t *testing.T, p *Process) (code int, err error) {
	t.Helper()
	within(t, p, "Wait", func() { code, err = p.Wait() })
	return code, err
}

func wantExit(t *testing.T, p *Process, want int) {
	t.Helper()
	for i := 0; i < 2; i++ { // the second Wait returns the cached result
		code, err := wait(t, p)
		if err != nil || code != want {
			t.Fatalf("Wait #%d = %d, %v; want %d, nil", i+1, code, err, want)
		}
	}
}

func TestResumeExec(t *testing.T) {
	var out bytes.Buffer
	p := startFake(t, "exec-exit-3", StartOptions{Stdout: &out})
	if err := resume(t, p); err != nil {
		t.Fatalf("Resume = %v, want nil", err)
	}
	wantExit(t, p, 3)
	if got := out.String(); got != "target-out\n" {
		t.Errorf("container stdout = %q, want %q", got, "target-out\n")
	}
}

// The child keeps the caller's environment and leads a new session.
func TestChildEnvAndSession(t *testing.T) {
	t.Setenv("GOCKER_ROOT", testRoot)
	p := startFake(t, "check-child", StartOptions{})
	if err := resume(t, p); err != nil {
		t.Fatalf("Resume = %v, want nil", err)
	}
	wantExit(t, p, 0)
}

func TestResumeReportsInitError(t *testing.T) {
	p := startFake(t, "fail", StartOptions{})
	err := resume(t, p)
	var ie *InitError
	if !errors.As(err, &ie) {
		t.Fatalf("Resume = %v (%T), want *InitError", err, err)
	}
	if ie.ExitCode != ExitNotFound || !strings.Contains(ie.Message, "executable file not found") {
		t.Errorf("InitError = %+v", ie)
	}
	if p.cmd.ProcessState == nil {
		t.Error("child not reaped after a failed Resume (zombie)")
	}
	wantExit(t, p, ExitNotFound)
}

func TestResumeChildDiedBeforeGo(t *testing.T) {
	p := startFake(t, "exit-early-5", StartOptions{})
	waitZombie(t, p.Pid())
	err := resume(t, p)
	var ie *InitError
	if !errors.As(err, &ie) || ie.ExitCode != ExitSetupFailed {
		t.Fatalf("Resume = %v, want *InitError with code 125", err)
	}
	wantExit(t, p, 5)
}

func TestResumeAfterChildReaped(t *testing.T) {
	p := startFake(t, "exit-early-5", StartOptions{})
	wantExit(t, p, 5)
	err := resume(t, p)
	var ie *InitError
	if !errors.As(err, &ie) || ie.ExitCode != ExitSetupFailed || !strings.Contains(ie.Message, "before it was resumed") {
		t.Fatalf("Resume = %v, want *InitError 125 'exited before it was resumed'", err)
	}
}

func TestResumeTwice(t *testing.T) {
	p := startFake(t, "exec-exit-0", StartOptions{})
	if err := resume(t, p); err != nil {
		t.Fatalf("Resume = %v", err)
	}
	err := resume(t, p)
	var ie *InitError
	if err == nil || errors.As(err, &ie) {
		t.Errorf("second Resume = %v, want a plain error", err)
	}
	wantExit(t, p, 0)
}

func TestAbortBeforeResume(t *testing.T) {
	p := startFake(t, "exec-exit-3", StartOptions{})
	var err error
	within(t, p, "Abort", func() { err = p.Abort() })
	if err != nil {
		t.Fatalf("Abort = %v", err)
	}
	wantExit(t, p, 1) // the child saw EOF and left on its own, nothing ran
	if err := resume(t, p); err == nil {
		t.Error("Resume after Abort = nil, want an error")
	}
	within(t, p, "second Abort", func() { err = p.Abort() })
	if err != nil {
		t.Errorf("second Abort = %v", err)
	}
}

func TestAbortAfterResumeKills(t *testing.T) {
	p := startFake(t, "exec-sleep", StartOptions{})
	if err := resume(t, p); err != nil {
		t.Fatalf("Resume = %v", err)
	}
	var err error
	within(t, p, "Abort", func() { err = p.Abort() })
	if err != nil {
		t.Fatalf("Abort = %v", err)
	}
	wantExit(t, p, 128+int(syscall.SIGKILL))
}

func TestSignal(t *testing.T) {
	p := startFake(t, "exec-sleep", StartOptions{})
	if err := resume(t, p); err != nil {
		t.Fatalf("Resume = %v", err)
	}
	if err := p.Signal(syscall.SIGKILL); err != nil {
		t.Fatalf("Signal = %v", err)
	}
	wantExit(t, p, 137)
	if err := p.Signal(syscall.SIGTERM); !errors.Is(err, os.ErrProcessDone) {
		t.Errorf("Signal after Wait = %v, want os.ErrProcessDone", err)
	}
}

func TestStartValidation(t *testing.T) {
	if _, err := start(StartOptions{}, false); err == nil {
		t.Error("start without config succeeded")
	}
	if _, err := start(StartOptions{Config: &types.ContainerConfig{}}, false); err == nil {
		t.Error("start without ID succeeded")
	}
	var nilFile *os.File
	for _, stdin := range []io.Reader{nil, nilFile, &bytes.Buffer{}} {
		opts := StartOptions{Config: &types.ContainerConfig{ID: "exec-exit-0", TTY: true}, Stdin: stdin}
		p, err := start(opts, false)
		if err == nil {
			p.kill()
			p.Wait()
			t.Errorf("TTY start with Stdin %T succeeded, want an error", stdin)
		} else if !strings.Contains(err.Error(), "TTY mode") {
			t.Errorf("TTY start with Stdin %T = %v, want the pty validation error", stdin, err)
		}
	}
}

func TestCloneFlags(t *testing.T) {
	base := uintptr(unix.CLONE_NEWPID | unix.CLONE_NEWNS | unix.CLONE_NEWUTS | unix.CLONE_NEWIPC)
	tests := map[string]uintptr{
		types.NetworkHost:   base,
		types.NetworkNone:   base | unix.CLONE_NEWNET,
		types.NetworkBridge: base | unix.CLONE_NEWNET,
		"":                  base | unix.CLONE_NEWNET,
	}
	for mode, want := range tests {
		// Without a cgroup dir, clone creates the cgroup namespace (rooted
		// at the caller's cgroup, which is also the child's).
		if got := cloneFlags(mode, false); got != want|unix.CLONE_NEWCGROUP {
			t.Errorf("cloneFlags(%q, false) = %#x, want %#x", mode, got, want|unix.CLONE_NEWCGROUP)
		}
		// Born in its cgroup: init unshares the cgroup namespace itself.
		if got := cloneFlags(mode, true); got != want {
			t.Errorf("cloneFlags(%q, true) = %#x, want %#x (no CLONE_NEWCGROUP)", mode, got, want)
		}
	}
}

func TestChildEnv(t *testing.T) {
	environ := []string{
		"PATH=/usr/bin",
		InitEnv + "=0",            // stale copies must not shadow ours
		UnshareCgroupEnv + "=1",   // (the first KEY= entry wins)
		"GOCKER_ROOT=/var/lib/gk", // kept: the child reloads config.json
		InitEnv + "X=keep",        // only exact keys are dropped
	}
	want := []string{"PATH=/usr/bin", "GOCKER_ROOT=/var/lib/gk", InitEnv + "X=keep", InitEnv + "=1"}
	if got := childEnv(environ, false); !slices.Equal(got, want) {
		t.Errorf("childEnv(false) = %q, want %q", got, want)
	}
	want = append(want, UnshareCgroupEnv+"=1")
	if got := childEnv(environ, true); !slices.Equal(got, want) {
		t.Errorf("childEnv(true) = %q, want %q", got, want)
	}
	if got := childEnv(nil, false); !slices.Equal(got, []string{InitEnv + "=1"}) {
		t.Errorf("childEnv(nil) = %q", got)
	}
}

// Start passes UnshareCgroupEnv only when the child is created in its
// cgroup, i.e. never in these namespace-less tests.
func TestChildEnvOfStart(t *testing.T) {
	t.Setenv(UnshareCgroupEnv, "1")
	p := startFake(t, "exec-exit-0", StartOptions{})
	for _, kv := range p.cmd.Env {
		if strings.HasPrefix(kv, UnshareCgroupEnv+"=") {
			t.Errorf("child environment has %q without a cgroup dir", kv)
		}
	}
	if err := resume(t, p); err != nil {
		t.Fatalf("Resume = %v", err)
	}
	wantExit(t, p, 0)
}

func TestWaitStatusCode(t *testing.T) {
	tests := []struct {
		ws   syscall.WaitStatus
		want int
	}{
		{0, 0},
		{3 << 8, 3},
		{255 << 8, 255},
		{syscall.WaitStatus(syscall.SIGKILL), 137},
		{syscall.WaitStatus(syscall.SIGTERM), 143},
		{syscall.WaitStatus(syscall.SIGSEGV) | 0x80, 139},   // core dumped
		{0x7f | syscall.WaitStatus(syscall.SIGSTOP)<<8, -1}, // stopped, not exited
	}
	for _, tt := range tests {
		if got := WaitStatusCode(tt.ws); got != tt.want {
			t.Errorf("WaitStatusCode(%#x) = %d, want %d", uint32(tt.ws), got, tt.want)
		}
	}
}

// waitZombie waits until pid has exited but is not reaped yet.
func waitZombie(t *testing.T, pid int) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		data, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
		if err != nil {
			t.Fatalf("read stat of %d: %v", pid, err)
		}
		// Format: pid (comm) state ...; comm may contain spaces.
		if i := bytes.LastIndexByte(data, ')'); i >= 0 && i+2 < len(data) && data[i+2] == 'Z' {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("pid %d did not exit", pid)
}

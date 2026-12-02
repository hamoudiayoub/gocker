package cli

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/hamoudiayoub/gocker/internal/container"
	"github.com/hamoudiayoub/gocker/internal/runtime"
	"github.com/hamoudiayoub/gocker/internal/types"
)

func TestBuildEnv(t *testing.T) {
	host := map[string]string{"TERM": "xterm", "LANG": "C.UTF-8"}
	lookup := func(k string) (string, bool) { v, ok := host[k]; return v, ok }
	for _, tc := range []struct {
		name  string
		flags []string
		want  []string
	}{
		{"defaults", nil, []string{"PATH=" + defaultPath, "HOSTNAME=abc", "HOME=/root"}},
		{"user vars in order", []string{"B=2", "A=1"}, []string{"PATH=" + defaultPath, "HOSTNAME=abc", "B=2", "A=1", "HOME=/root"}},
		{"later wins, first position kept", []string{"A=1", "B=2", "A=3"}, []string{"PATH=" + defaultPath, "HOSTNAME=abc", "A=3", "B=2", "HOME=/root"}},
		{"value with =", []string{"OPTS=a=b=c"}, []string{"PATH=" + defaultPath, "HOSTNAME=abc", "OPTS=a=b=c", "HOME=/root"}},
		{"empty value", []string{"EMPTY="}, []string{"PATH=" + defaultPath, "HOSTNAME=abc", "EMPTY=", "HOME=/root"}},
		{"copy from host", []string{"TERM", "UNSET_VAR", "LANG"}, []string{"PATH=" + defaultPath, "HOSTNAME=abc", "TERM=xterm", "LANG=C.UTF-8", "HOME=/root"}},
		{"overrides", []string{"HOME=/home/me", "PATH=/bin", "HOSTNAME=custom"}, []string{"PATH=/bin", "HOSTNAME=custom", "HOME=/home/me"}},
	} {
		got, err := buildEnv(tc.flags, "abc", lookup)
		if err != nil {
			t.Errorf("%s: %v", tc.name, err)
			continue
		}
		if !reflect.DeepEqual(got, tc.want) {
			t.Errorf("%s: buildEnv(%q) =\n %q\nwant\n %q", tc.name, tc.flags, got, tc.want)
		}
	}
	for _, bad := range []string{"=x", "", "A=\x00"} {
		if _, err := buildEnv([]string{bad}, "abc", lookup); err == nil {
			t.Errorf("buildEnv(%q) succeeded, want error", bad)
		}
	}
}

func TestParseRunArgs(t *testing.T) {
	o, err := parseRunArgs([]string{"--rootfs", "/r", "--name", "web", "-e", "A=1", "-e", "B", "-i", "--rm",
		"-w", "/srv/../app/", "--hostname", "box", "--network", "host",
		"ls", "-la", "--name", "x", "-e", "C=3"})
	if err != nil {
		t.Fatal(err)
	}
	if o.rootfs != "/r" || o.name != "web" || o.hostname != "box" || o.network != "host" ||
		!o.interactive || !o.autoRemove || o.workdir != "/app" {
		t.Errorf("options = %+v", o)
	}
	if !reflect.DeepEqual(o.env, []string{"A=1", "B"}) {
		t.Errorf("env = %q", o.env)
	}
	if want := []string{"ls", "-la", "--name", "x", "-e", "C=3"}; !reflect.DeepEqual(o.args, want) {
		t.Errorf("args = %q, want %q (flags after the command belong to it)", o.args, want)
	}

	o, err = parseRunArgs([]string{"--rootfs", "/r", "--", "echo", "hi"})
	if err != nil || !reflect.DeepEqual(o.args, []string{"echo", "hi"}) {
		t.Errorf("-- separator: %+v, %v", o, err)
	}
	if o.network != types.NetworkNone {
		t.Errorf("default network = %q, want none", o.network)
	}

	for _, tc := range []struct {
		argv []string
		want string
	}{
		{[]string{"--rootfs", "/r"}, "requires a command"},
		{[]string{}, "requires --rootfs <dir> and a command"},
		{[]string{"alpine", "sh"}, "images arrive in phase 3; use --rootfs <dir>"},
		{[]string{"--name", "x", "alpine"}, "images arrive in phase 3"},
		{[]string{"--rootfs", "/r", "-d", "sh"}, "-d/--detach is not supported yet (phase 2)"},
		{[]string{"--rootfs", "/r", "-it", "sh"}, "-t/--tty is not supported yet (phase 5)"},
		{[]string{"--rootfs", "/r", "-m", "64m", "sh"}, "-m/--memory is not supported yet (phase 2)"},
		{[]string{"--rootfs", "/r", "--cpus", "0.5", "sh"}, "--cpus is not supported yet (phase 2)"},
		{[]string{"--rootfs", "/r", "-p", "8080:80", "sh"}, "-p/--publish is not supported yet (phase 4)"},
		{[]string{"--rootfs", "/r", "-v", "/a:/b", "sh"}, "-v/--volume is not supported yet (phase 5)"},
		{[]string{"--rootfs", "/r", "--network", "bridge", "sh"}, "not supported yet (phase 4)"},
		{[]string{"--rootfs", "/r", "--network", "weird", "sh"}, `invalid --network "weird"`},
		{[]string{"--rootfs", "/r", "-w", "rel/dir", "sh"}, "must be an absolute path"},
		{[]string{"--rootfs", "/r", "--name", "bad name", "sh"}, "invalid container name"},
		{[]string{"--rootfs", "/r", "--name", "-x", "sh"}, "invalid container name"},
		{[]string{"--rootfs", "/r", "--hostname", strings.Repeat("h", 65), "sh"}, "invalid hostname"},
		{[]string{"--rootfs", "/r", "--hostname", "a/b", "sh"}, "invalid hostname"},
		{[]string{"--rootfs", "/r", "", "x"}, "must not be empty"},
		{[]string{"--rootfs", "/r", "--bogus", "sh"}, "unknown flag: --bogus"},
	} {
		_, err := parseRunArgs(tc.argv)
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("parseRunArgs(%q) error = %v, want it to contain %q", tc.argv, err, tc.want)
		}
	}
}

func TestBuildConfig(t *testing.T) {
	o, err := parseRunArgs([]string{"--rootfs", "/r", "-e", "FOO=bar", "/bin/sh", "-c", "true"})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	cfg, err := o.buildConfig(now, func(string) (string, bool) { return "", false })
	if err != nil {
		t.Fatal(err)
	}
	if !container.ValidID(cfg.ID) || !container.ValidName(cfg.Name) {
		t.Errorf("ID %q / name %q invalid", cfg.ID, cfg.Name)
	}
	if cfg.Hostname != cfg.ID[:12] {
		t.Errorf("hostname = %q, want short ID %q", cfg.Hostname, cfg.ID[:12])
	}
	wantEnv := []string{"PATH=" + defaultPath, "HOSTNAME=" + cfg.ID[:12], "FOO=bar", "HOME=/root"}
	if !reflect.DeepEqual(cfg.Env, wantEnv) {
		t.Errorf("env = %q, want %q", cfg.Env, wantEnv)
	}
	if cfg.RootfsDir != "/r" || cfg.NetworkMode != "none" || cfg.Image != "" || cfg.TTY || cfg.Detach ||
		!reflect.DeepEqual(cfg.Args, []string{"/bin/sh", "-c", "true"}) || !cfg.CreatedAt.Equal(now) {
		t.Errorf("config = %+v", cfg)
	}
}

// fakeProcess stands in for *runtime.Process: no unit test may create namespaces.
type fakeProcess struct {
	mu        sync.Mutex
	pid       int
	resumeErr error
	onResume  func()
	exitCode  int
	waitErr   error
	release   chan struct{} // Wait blocks until closed, when non-nil
	signals   []os.Signal
	aborted   bool
}

func (p *fakeProcess) Pid() int { return p.pid }

func (p *fakeProcess) Resume() error {
	if p.onResume != nil {
		p.onResume()
	}
	return p.resumeErr
}

func (p *fakeProcess) Abort() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.aborted = true
	return nil
}

func (p *fakeProcess) Signal(sig os.Signal) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.signals = append(p.signals, sig)
	return nil
}

func (p *fakeProcess) Wait() (int, error) {
	if p.release != nil {
		<-p.release
	}
	return p.exitCode, p.waitErr
}

func (p *fakeProcess) received() []os.Signal {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]os.Signal(nil), p.signals...)
}

// fakeRuntime installs a fake startContainer and records the options it got.
func fakeRuntime(t *testing.T, proc *fakeProcess, startErr error) *runtime.StartOptions {
	t.Helper()
	var got runtime.StartOptions
	old := startContainer
	startContainer = func(opts runtime.StartOptions) (containerProcess, error) {
		got = opts
		if startErr != nil {
			return nil, startErr
		}
		return proc, nil
	}
	oldEuid := geteuid
	geteuid = func() int { return 0 }
	t.Cleanup(func() { startContainer, geteuid = old, oldEuid })
	return &got
}

func setRoot(t *testing.T) *container.Store {
	t.Helper()
	t.Setenv("GOCKER_ROOT", t.TempDir())
	return newStore()
}

func runCLI(args ...string) (code int, stdout, stderr string) {
	var out, errb bytes.Buffer
	code = execute(args, streams{in: strings.NewReader(""), out: &out, err: &errb})
	return code, out.String(), errb.String()
}

func onlyContainer(t *testing.T, store *container.Store) container.Container {
	t.Helper()
	list, err := store.List()
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 1 {
		t.Fatalf("%d containers in store, want 1", len(list))
	}
	return list[0]
}

func TestRunFlowSuccess(t *testing.T) {
	store := setRoot(t)
	rootfs := t.TempDir()
	var during *types.ContainerState
	proc := &fakeProcess{pid: os.Getpid(), exitCode: 3}
	opts := fakeRuntime(t, proc, nil)
	proc.onResume = func() {
		// The state must be running, with PIDs, before the go signal.
		id := opts.Config.ID
		st, err := store.LoadState(id)
		if err != nil {
			t.Error(err)
			return
		}
		during = st
		io.WriteString(opts.Stdout, "hello from the container\n")
	}

	code, stdout, stderr := runCLI("run", "--rootfs", rootfs, "--name", "web", "-e", "A=1", "/bin/echo", "hi")
	if code != 3 {
		t.Fatalf("exit code = %d, want the container's 3 (stderr %q)", code, stderr)
	}
	if stdout != "hello from the container\n" || stderr != "" {
		t.Errorf("stdout %q, stderr %q: stdout must carry only the container output", stdout, stderr)
	}
	if opts.Stdin != nil {
		t.Error("stdin attached without -i")
	}
	cfg := opts.Config
	if cfg.Name != "web" || cfg.RootfsDir != rootfs || cfg.Hostname != cfg.ID[:12] ||
		!reflect.DeepEqual(cfg.Args, []string{"/bin/echo", "hi"}) {
		t.Errorf("config = %+v", cfg)
	}
	if during == nil || during.Status != types.StatusRunning || during.Pid != os.Getpid() ||
		during.PidStartTime == 0 || during.ShimPid != os.Getpid() || during.ShimStartTime == 0 || during.StartedAt.IsZero() {
		t.Errorf("state during run = %+v", during)
	}
	c := onlyContainer(t, store)
	st := c.State
	if st.Status != types.StatusStopped || st.ExitCode == nil || *st.ExitCode != 3 || st.Error != "" ||
		st.Pid != 0 || st.ShimPid != 0 || st.FinishedAt.IsZero() {
		t.Errorf("final state = %+v", st)
	}
	// config.json is what the init child reloads.
	loaded, err := store.LoadConfig(cfg.ID)
	if err != nil || !reflect.DeepEqual(loaded.Env, cfg.Env) {
		t.Errorf("stored config = %+v, %v", loaded, err)
	}
}

func TestRunFlowInteractiveAndRm(t *testing.T) {
	store := setRoot(t)
	proc := &fakeProcess{pid: os.Getpid()}
	opts := fakeRuntime(t, proc, nil)
	code, _, stderr := runCLI("run", "--rootfs", t.TempDir(), "-i", "--rm", "cat")
	if code != 0 {
		t.Fatalf("exit code = %d (stderr %q)", code, stderr)
	}
	if opts.Stdin == nil {
		t.Error("stdin not attached with -i")
	}
	if list, _ := store.List(); len(list) != 0 {
		t.Errorf("--rm left %d containers", len(list))
	}
}

func TestRunFlowInitError(t *testing.T) {
	store := setRoot(t)
	proc := &fakeProcess{pid: os.Getpid(), resumeErr: &runtime.InitError{ExitCode: 127, Message: `exec "nope": executable file not found in $PATH`}}
	fakeRuntime(t, proc, nil)
	code, stdout, stderr := runCLI("run", "--rootfs", t.TempDir(), "nope")
	if code != 127 {
		t.Fatalf("exit code = %d, want 127", code)
	}
	if stdout != "" || stderr != "gocker: exec \"nope\": executable file not found in $PATH\n" {
		t.Errorf("stdout %q, stderr %q", stdout, stderr)
	}
	st := onlyContainer(t, store).State
	if st.Status != types.StatusStopped || st.ExitCode == nil || *st.ExitCode != 127 || !strings.Contains(st.Error, "executable file not found") {
		t.Errorf("state = %+v", st)
	}

	proc.resumeErr = &runtime.InitError{ExitCode: 126, Message: "permission denied"}
	if code, _, _ := runCLI("run", "--rootfs", t.TempDir(), "--rm", "/etc"); code != 126 {
		t.Errorf("exit code = %d, want 126", code)
	}
	proc.resumeErr = errors.New("sync pipe broken")
	if code, _, _ := runCLI("run", "--rootfs", t.TempDir(), "--rm", "x"); code != 125 {
		t.Errorf("exit code = %d, want 125", code)
	}
}

func TestRunFlowStartError(t *testing.T) {
	store := setRoot(t)
	fakeRuntime(t, nil, errors.New("clone: operation not permitted"))
	code, stdout, stderr := runCLI("run", "--rootfs", t.TempDir(), "true")
	if code != 125 || stdout != "" || !strings.Contains(stderr, "gocker: start container: clone: operation not permitted") {
		t.Fatalf("code %d, stdout %q, stderr %q", code, stdout, stderr)
	}
	st := onlyContainer(t, store).State
	if st.Status != types.StatusStopped || st.ExitCode == nil || *st.ExitCode != 125 || st.Error == "" {
		t.Errorf("state = %+v", st)
	}
}

func TestRunFlowWaitError(t *testing.T) {
	store := setRoot(t)
	fakeRuntime(t, &fakeProcess{pid: os.Getpid(), exitCode: -1, waitErr: errors.New("wait4: ECHILD")}, nil)
	code, _, stderr := runCLI("run", "--rootfs", t.TempDir(), "true")
	if code != 125 || !strings.Contains(stderr, "wait for container") {
		t.Fatalf("code %d, stderr %q", code, stderr)
	}
	if st := onlyContainer(t, store).State; st.Status != types.StatusStopped || st.Error == "" {
		t.Errorf("state = %+v", st)
	}
}

func TestRunNameInUse(t *testing.T) {
	setRoot(t)
	fakeRuntime(t, &fakeProcess{pid: os.Getpid()}, nil)
	if code, _, stderr := runCLI("run", "--rootfs", t.TempDir(), "--name", "web", "true"); code != 0 {
		t.Fatalf("first run: %d %s", code, stderr)
	}
	code, _, stderr := runCLI("run", "--rootfs", t.TempDir(), "--name", "web", "true")
	if code != 125 || !strings.Contains(stderr, "already in use") {
		t.Fatalf("code %d, stderr %q", code, stderr)
	}
}

func TestRunValidationErrors(t *testing.T) {
	setRoot(t)
	started := false
	old, oldEuid := startContainer, geteuid
	startContainer = func(runtime.StartOptions) (containerProcess, error) {
		started = true
		return nil, errors.New("must not be called")
	}
	geteuid = func() int { return 0 }
	defer func() { startContainer, geteuid = old, oldEuid }()

	file := filepath.Join(t.TempDir(), "file")
	os.WriteFile(file, nil, 0o600)
	for _, tc := range []struct {
		args []string
		want string
	}{
		{[]string{"run", "alpine"}, "gocker: images arrive in phase 3; use --rootfs <dir>\nSee 'gocker run --help'.\n"},
		{[]string{"run", "--rootfs", "/does/not/exist", "ls"}, "invalid --rootfs"},
		{[]string{"run", "--rootfs", file, "ls"}, "is not a directory"},
		{[]string{"run", "--bogus"}, "gocker: unknown flag: --bogus\nSee 'gocker run --help'.\n"},
		{[]string{"run", "--rootfs", t.TempDir()}, "requires a command"},
		{[]string{"frobnicate"}, `unknown command "frobnicate"`},
		{[]string{"ps", "extra"}, "See 'gocker ps --help'."},
		{[]string{"rm"}, "requires at least 1 arg"},
	} {
		code, stdout, stderr := runCLI(tc.args...)
		if code != 125 || stdout != "" || !strings.Contains(stderr, tc.want) {
			t.Errorf("%q: code %d, stdout %q, stderr %q; want 125 and %q", tc.args, code, stdout, stderr, tc.want)
		}
	}

	geteuid = func() int { return 1000 }
	code, _, stderr := runCLI("run", "--rootfs", t.TempDir(), "ls")
	if code != 125 || !strings.Contains(stderr, "requires root") {
		t.Errorf("non-root: code %d, stderr %q", code, stderr)
	}
	if started {
		t.Error("runtime started despite invalid arguments")
	}
	if list, _ := newStore().List(); len(list) != 0 {
		t.Errorf("%d containers created by invalid runs", len(list))
	}
}

func TestHelpExitsZero(t *testing.T) {
	for _, args := range [][]string{{}, {"--help"}, {"run", "--help"}, {"ps", "-h"}} {
		if code, _, stderr := runCLI(args...); code != 0 {
			t.Errorf("%q: code %d, stderr %q", args, code, stderr)
		}
	}
}

func TestWaitForwarding(t *testing.T) {
	proc := &fakeProcess{release: make(chan struct{}), exitCode: 130}
	sigCh := make(chan os.Signal, 8)
	var errb bytes.Buffer
	type result struct {
		code int
		err  error
	}
	done := make(chan result, 1)
	go func() {
		code, err := waitForwarding(proc, sigCh, &errb)
		done <- result{code, err}
	}()

	sigCh <- syscall.SIGTERM
	sigCh <- syscall.SIGUSR1
	sigCh <- os.Interrupt
	sigCh <- os.Interrupt
	sigCh <- os.Interrupt // third interrupt: SIGKILL instead
	waitFor(t, func() bool { return len(proc.received()) == 5 })
	want := []os.Signal{syscall.SIGTERM, syscall.SIGUSR1, os.Interrupt, os.Interrupt, syscall.SIGKILL}
	if got := proc.received(); !reflect.DeepEqual(got, want) {
		t.Errorf("forwarded %v, want %v", got, want)
	}
	if !strings.Contains(errb.String(), "killing the container") {
		t.Errorf("stderr %q", errb.String())
	}
	close(proc.release)
	select {
	case r := <-done:
		if r.code != 130 || r.err != nil {
			t.Errorf("waitForwarding = %d, %v", r.code, r.err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("waitForwarding did not return after exit")
	}
}

func waitFor(t *testing.T, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatal("condition not met in time")
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestExitStatus(t *testing.T) {
	for _, tc := range []struct {
		err   error
		code  int
		print bool
	}{
		{errors.New("x"), 125, true},
		{&exitError{code: 7}, 7, false},
		{&exitError{code: 1, err: errors.New("x")}, 1, true},
		{&runtime.InitError{ExitCode: 127, Message: "nf"}, 127, true},
		{&runtime.InitError{ExitCode: 0, Message: "bad"}, 125, true},
		{errors.Join(errors.New("ctx"), &runtime.InitError{ExitCode: 126, Message: "ne"}), 126, true},
	} {
		code, msg := exitStatus(tc.err)
		if code != tc.code || (msg != nil) != tc.print {
			t.Errorf("exitStatus(%v) = %d, %v", tc.err, code, msg)
		}
	}
}

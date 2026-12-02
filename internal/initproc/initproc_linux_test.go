package initproc

// The full child flow (run) is tested with the helper-process pattern: the
// test re-executes this test binary with the two pipes on fd 3 and 4, and
// TestMain runs run() with FAKE privileged steps (config loader, hostname,
// lo, rootfs). Only the parts that are harmless without namespaces are
// real: fd flags, the pipe protocol, chdir, PATH lookup and execve.

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/hamoudiayoub/gocker/internal/runtime"
	"github.com/hamoudiayoub/gocker/internal/types"
)

const (
	helperEnv = "GOCKER_INITPROC_TEST_HELPER" // "1": this process is a fake init
	configEnv = "GOCKER_INITPROC_TEST_CONFIG" // config.json served by the fake loader
	logEnv    = "GOCKER_INITPROC_TEST_LOG"    // file where fake steps log their calls
	targetEnv = "GOCKER_INITPROC_TEST_TARGET" // set in cfg.Env: this process is the exec'd program
)

func TestMain(m *testing.M) {
	switch {
	case os.Getenv(targetEnv) != "":
		os.Exit(checkTarget())
	case os.Getenv(helperEnv) == "1":
		os.Exit(run(os.Args[1:], fakeSystem(os.Getenv(configEnv), os.Getenv(logEnv))))
	}
	os.Exit(m.Run())
}

// fakeSystem never touches the host: each step only logs its call.
func fakeSystem(configPath, logPath string) system {
	logf := func(format string, a ...any) {
		f, err := os.OpenFile(logPath, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o644)
		if err != nil {
			return
		}
		fmt.Fprintf(f, format+"\n", a...)
		f.Close()
	}
	return system{
		loadConfig: func(id string) (*types.ContainerConfig, error) {
			logf("load %s", id)
			data, err := os.ReadFile(configPath)
			if err != nil {
				return nil, err
			}
			var cfg types.ContainerConfig
			if err := json.Unmarshal(data, &cfg); err != nil {
				return nil, err
			}
			return &cfg, nil
		},
		sethostname: func(name string) error {
			logf("hostname %s", name)
			return nil
		},
		loopbackUp: func() error {
			logf("lo up")
			return nil
		},
		setupRootfs: func(cfg *types.ContainerConfig, path string) error {
			logf("rootfs %s", path)
			switch filepath.Base(path) {
			case "fail":
				return errors.New("fake rootfs failure")
			case "panic":
				panic("fake rootfs panic")
			}
			return nil
		},
	}
}

// checkTarget is the "container program": it checks what execve gave it,
// then blocks on stdin so that the parent can observe the error pipe EOF
// while it is still alive (proof that fd 4 was closed by execve, not by
// the program's exit).
func checkTarget() int {
	var problems []string
	if len(os.Args) != 2 {
		problems = append(problems, fmt.Sprintf("argv = %q", os.Args))
	} else {
		wd, _ := os.Getwd()
		want, _ := filepath.EvalSymlinks(os.Args[1])
		if got, _ := filepath.EvalSymlinks(wd); got != want {
			problems = append(problems, fmt.Sprintf("cwd = %q, want %q", wd, want))
		}
	}
	if os.Getenv(runtime.InitEnv) != "" || os.Getenv(helperEnv) != "" {
		problems = append(problems, "host environment leaked into the container")
	}
	if os.Getenv("FOO") != "bar" || len(os.Environ()) != 3 {
		problems = append(problems, fmt.Sprintf("env = %q, want exactly cfg.Env", os.Environ()))
	}
	entries, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		problems = append(problems, err.Error())
	}
	for _, e := range entries {
		fd, _ := strconv.Atoi(e.Name())
		if fd < 3 {
			continue
		}
		if link, _ := os.Readlink("/proc/self/fd/" + e.Name()); strings.HasPrefix(link, "pipe:") {
			problems = append(problems, fmt.Sprintf("fd %d (%s) survived execve", fd, link))
		}
	}
	io.Copy(io.Discard, os.Stdin)
	if len(problems) > 0 {
		fmt.Fprintln(os.Stderr, strings.Join(problems, "\n"))
		return 3
	}
	return 0
}

// helper is a fake init started by the test, with the pipes held by the parent.
type helper struct {
	t       *testing.T
	cmd     *exec.Cmd
	syncW   *os.File
	errR    *os.File
	stdinW  *os.File
	stderr  bytes.Buffer
	root    string // GOCKER_ROOT of the helper
	logPath string
	waited  bool
}

const timeout = 20 * time.Second

func startHelper(t *testing.T, cfg *types.ContainerConfig) *helper {
	t.Helper()
	dir := t.TempDir()
	h := &helper{t: t, root: filepath.Join(dir, "root"), logPath: filepath.Join(dir, "calls.log")}
	configPath := filepath.Join(dir, "config.json")
	data, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(configPath, data, 0o644); err != nil {
		t.Fatal(err)
	}

	syncR, syncW := pipe(t)
	errR, errW := pipe(t)
	stdinR, stdinW := pipe(t)
	h.syncW, h.errR, h.stdinW = syncW, errR, stdinW

	h.cmd = exec.Command("/proc/self/exe", "test-id")
	h.cmd.Env = append(os.Environ(),
		runtime.InitEnv+"=1",
		helperEnv+"=1",
		configEnv+"="+configPath,
		logEnv+"="+h.logPath,
		"GOCKER_ROOT="+h.root,
	)
	h.cmd.Stdin = stdinR
	h.cmd.Stderr = &h.stderr
	h.cmd.ExtraFiles = []*os.File{syncR, errW}
	err = h.cmd.Start()
	syncR.Close()
	errW.Close()
	stdinR.Close()
	if err != nil {
		t.Fatalf("start helper: %v", err)
	}
	t.Cleanup(func() {
		h.syncW.Close()
		h.errR.Close()
		h.stdinW.Close()
		if !h.waited {
			h.cmd.Process.Kill()
			h.cmd.Wait()
		}
	})
	return h
}

func pipe(t *testing.T) (*os.File, *os.File) {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	return r, w
}

func (h *helper) within(what string, fn func()) {
	h.t.Helper()
	done := make(chan struct{})
	go func() {
		defer close(done)
		fn()
	}()
	select {
	case <-done:
	case <-time.After(timeout):
		h.cmd.Process.Kill()
		h.t.Fatalf("%s did not return within %v; helper stderr:\n%s", what, timeout, h.stderr.String())
	}
}

func (h *helper) sendGo() {
	h.t.Helper()
	if err := runtime.SendGo(h.syncW); err != nil {
		h.t.Fatal(err)
	}
	h.syncW.Close()
}

// report reads the error pipe to EOF, without closing the target's stdin.
func (h *helper) report() *runtime.InitError {
	h.t.Helper()
	var ie *runtime.InitError
	var err error
	h.within("reading the error pipe", func() { ie, err = runtime.ReadInitError(h.errR) })
	if err != nil {
		h.t.Fatal(err)
	}
	return ie
}

// wait releases the target's stdin and returns the helper's exit code.
func (h *helper) wait() int {
	h.t.Helper()
	h.stdinW.Close()
	h.within("waiting for the helper", func() { h.cmd.Wait() })
	h.waited = true
	return h.cmd.ProcessState.ExitCode()
}

func (h *helper) calls() string {
	data, _ := os.ReadFile(h.logPath)
	return string(data)
}

func TestInitExecs(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	wd := filepath.Join(dir, "work")
	if err := os.Mkdir(wd, 0o755); err != nil {
		t.Fatal(err)
	}
	h := startHelper(t, &types.ContainerConfig{
		ID:          "test-id",
		Args:        []string{exe, wd},
		Env:         []string{targetEnv + "=check", "FOO=bar", "PATH=/nonexistent"},
		WorkingDir:  wd,
		Hostname:    "box",
		NetworkMode: types.NetworkNone,
		RootfsDir:   filepath.Join(dir, "rootfs"),
	})
	h.sendGo()
	if ie := h.report(); ie != nil {
		t.Fatalf("error report %+v, want EOF (execve succeeded)", ie)
	}
	if code := h.wait(); code != 0 {
		t.Fatalf("container program exited %d:\n%s", code, h.stderr.String())
	}
	want := "load test-id\nhostname box\nlo up\nrootfs " + filepath.Join(dir, "rootfs") + "\n"
	if got := h.calls(); got != want {
		t.Errorf("setup calls:\n%s\nwant:\n%s", got, want)
	}
}

func TestInitAbort(t *testing.T) {
	h := startHelper(t, &types.ContainerConfig{ID: "test-id", Args: []string{"/bin/true"}})
	h.syncW.Close() // no go signal
	if ie := h.report(); ie != nil {
		t.Errorf("error report %+v after abort, want nothing", ie)
	}
	if code := h.wait(); code != 1 {
		t.Errorf("exit code %d after abort, want 1; stderr:\n%s", code, h.stderr.String())
	}
	if got := h.calls(); got != "" {
		t.Errorf("setup steps ran after abort:\n%s", got)
	}
}

func TestInitBadSyncByte(t *testing.T) {
	h := startHelper(t, &types.ContainerConfig{ID: "test-id", Args: []string{"/bin/true"}})
	h.syncW.Write([]byte("x"))
	h.syncW.Close()
	ie := h.report()
	if ie == nil || ie.ExitCode != runtime.ExitSetupFailed || !strings.Contains(ie.Message, "unexpected byte") {
		t.Errorf("error report = %+v, want 125 unexpected byte", ie)
	}
	if code := h.wait(); code != runtime.ExitSetupFailed {
		t.Errorf("exit code %d, want 125", code)
	}
	if got := h.calls(); got != "" {
		t.Errorf("setup steps ran:\n%s", got)
	}
}

func TestInitFailures(t *testing.T) {
	dir := t.TempDir()
	empty := filepath.Join(dir, "empty")
	plain := filepath.Join(dir, "plain")
	for _, d := range []string{empty, plain} {
		if err := os.Mkdir(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	notExec := filepath.Join(plain, "script")
	if err := os.WriteFile(notExec, []byte("#!/bin/sh\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name     string
		cfg      types.ContainerConfig
		wantCode int
		wantMsg  string
		wantLog  []string // line prefixes of the setup calls; $ROOT = GOCKER_ROOT
		notLog   []string
	}{
		{
			name:     "command not in PATH",
			cfg:      types.ContainerConfig{Args: []string{"no-such-command"}, Env: []string{"PATH=" + empty}},
			wantCode: 127, wantMsg: "executable file not found",
			wantLog: []string{"lo up", "rootfs "},
		},
		{
			name:     "only a non-executable match in PATH",
			cfg:      types.ContainerConfig{Args: []string{"script"}, Env: []string{"PATH=" + empty + ":" + plain}},
			wantCode: 126, wantMsg: "permission denied",
		},
		{
			name:     "absolute path missing",
			cfg:      types.ContainerConfig{Args: []string{"/no/such/program"}},
			wantCode: 127, wantMsg: "exec /no/such/program",
		},
		{
			name:     "absolute path not executable",
			cfg:      types.ContainerConfig{Args: []string{notExec}},
			wantCode: 126, wantMsg: "permission denied",
		},
		{
			name:     "no command",
			cfg:      types.ContainerConfig{},
			wantCode: 125, wantMsg: "no command",
			notLog: []string{"hostname", "lo up", "rootfs"},
		},
		{
			name:     "rootfs failure",
			cfg:      types.ContainerConfig{Args: []string{"/bin/true"}, RootfsDir: filepath.Join(dir, "fail")},
			wantCode: 125, wantMsg: "fake rootfs failure",
		},
		{
			name:     "panic during setup",
			cfg:      types.ContainerConfig{Args: []string{"/bin/true"}, RootfsDir: filepath.Join(dir, "panic")},
			wantCode: 125, wantMsg: "panic: fake rootfs panic",
		},
		{
			name:     "missing working directory",
			cfg:      types.ContainerConfig{Args: []string{"/bin/true"}, WorkingDir: filepath.Join(dir, "nope")},
			wantCode: 125, wantMsg: "chdir",
		},
		{
			name: "host network and default rootfs",
			cfg: types.ContainerConfig{Args: []string{"no-such-command"}, Env: []string{"PATH=" + empty},
				NetworkMode: types.NetworkHost},
			wantCode: 127,
			wantLog:  []string{"rootfs $ROOT/containers/test-id/merged"},
			notLog:   []string{"lo up", "hostname"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tt.cfg.ID = "test-id"
			h := startHelper(t, &tt.cfg)
			h.sendGo()
			ie := h.report()
			if ie == nil {
				t.Fatalf("no error report, want code %d", tt.wantCode)
			}
			if ie.ExitCode != tt.wantCode || !strings.Contains(ie.Message, tt.wantMsg) {
				t.Errorf("report = %+v, want code %d and %q", ie, tt.wantCode, tt.wantMsg)
			}
			if code := h.wait(); code != tt.wantCode {
				t.Errorf("exit code %d, want %d; stderr:\n%s", code, tt.wantCode, h.stderr.String())
			}
			calls := h.calls()
			hasLine := func(prefix string) bool {
				prefix = strings.ReplaceAll(prefix, "$ROOT", h.root)
				for _, line := range strings.Split(calls, "\n") {
					if strings.HasPrefix(line, prefix) {
						return true
					}
				}
				return false
			}
			for _, s := range tt.wantLog {
				if !hasLine(s) {
					t.Errorf("setup calls lack a line starting with %q:\n%s", s, calls)
				}
			}
			for _, s := range tt.notLog {
				if hasLine(s) {
					t.Errorf("setup calls have a line starting with %q:\n%s", s, calls)
				}
			}
		})
	}
}

func TestRunRefusesManualInvocation(t *testing.T) {
	sys := system{
		loadConfig: func(string) (*types.ContainerConfig, error) {
			t.Fatal("setup ran")
			return nil, nil
		},
	}
	t.Setenv(runtime.InitEnv, "")
	if code := run([]string{"id"}, sys); code != 1 {
		t.Errorf("run without %s = %d, want 1", runtime.InitEnv, code)
	}
	t.Setenv(runtime.InitEnv, "1")
	for _, args := range [][]string{nil, {"id", "extra"}} {
		if code := run(args, sys); code != 1 {
			t.Errorf("run(%q) = %d, want 1", args, code)
		}
	}
}

package initproc

// The full child flow (run) is tested with the helper-process pattern: the
// test re-executes this test binary with the two pipes on fd 3 and 4, and
// TestMain runs run() with FAKE privileged steps (config loader, hostname,
// lo, rootfs, cgroup namespace). Only the parts that are harmless without
// namespaces are real: fd flags, the pipe protocol, chdir, PATH lookup and
// execve, and for --init the fork, the signal relay and the reaping (the
// fake init is a child subreaper, so orphans come to it as they would to
// PID 1). The program is this test binary again, in a target mode.
//
// With realSecurityEnv=1, the helper applies the REAL security.Finalize or
// security.FinalizeInit to itself (and the --init program switches user
// for real): capabilities, no_new_privs and seccomp only ever change that
// disposable helper and its program, never the test process.

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/hamoudiayoub/gocker/internal/runtime"
	"github.com/hamoudiayoub/gocker/internal/security"
	"github.com/hamoudiayoub/gocker/internal/testutil"
	"github.com/hamoudiayoub/gocker/internal/types"
	"github.com/hamoudiayoub/gocker/internal/user"
)

const (
	helperEnv = "GOCKER_INITPROC_TEST_HELPER" // "1": this process is a fake init
	configEnv = "GOCKER_INITPROC_TEST_CONFIG" // config.json served by the fake loader
	logEnv    = "GOCKER_INITPROC_TEST_LOG"    // file where fake steps log their calls
	targetEnv = "GOCKER_INITPROC_TEST_TARGET" // set in cfg.Env: this process is the exec'd program
	// realSecurityEnv "1": the helper's security steps are the real ones.
	realSecurityEnv = "GOCKER_INITPROC_TEST_REAL_SECURITY"
)

func TestMain(m *testing.M) {
	switch mode := os.Getenv(targetEnv); {
	case mode == "check":
		os.Exit(checkTarget())
	case mode != "":
		os.Exit(runTarget(mode))
	case os.Getenv(helperEnv) == "1":
		sys := fakeSystem(os.Getenv(configEnv), os.Getenv(logEnv))
		if os.Getenv(realSecurityEnv) == "1" {
			sys = withRealSecurity(sys, os.Getenv(logEnv))
		}
		os.Exit(run(os.Args[1:], sys))
	}
	// Tests run this binary as uid 1000: under `sudo go test` it must be
	// copied out of root's private build directory first.
	testutil.ReexecFromAccessibleCopy()
	os.Exit(m.Run())
}

// logTo returns a function appending a line to the call log at path.
func logTo(path string) func(format string, a ...any) {
	return func(format string, a ...any) {
		f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o644)
		if err != nil {
			return
		}
		fmt.Fprintf(f, format+"\n", a...)
		f.Close()
	}
}

// fakeSystem never touches the host: each step only logs its call.
func fakeSystem(configPath, logPath string) system {
	logf := logTo(logPath)
	// Without pivot_root, the user is looked up in the fake root itself.
	var rootfsPath string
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
		unshareCgroupNS: func() error {
			logf("unshare cgroupns")
			return nil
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
			rootfsPath = path
			return nil
		},
		lookupUser: func(spec string) (user.User, error) {
			logf("user %q", spec)
			return user.Resolve(spec, rootfsPath)
		},
		// The identity and confinement of the helper (root in WSL) and of
		// its children never change: the steps are only logged.
		finalize: func(cfg *types.ContainerConfig, u user.User) error {
			logf("finalize as %d:%d groups %v", u.UID, u.GID, u.Groups)
			return nil
		},
		confineInit: func(cfg *types.ContainerConfig) error {
			logf("confine init")
			return nil
		},
		startProgram: func(path string, cfg *types.ContainerConfig, u user.User) (int, error) {
			logf("start as %d:%d groups %v", u.UID, u.GID, u.Groups)
			return forkProgram(path, cfg, nil)
		},
	}
}

// withRealSecurity replaces the security steps of sys by the real ones,
// still logged: security.Finalize, security.FinalizeInit and a program
// started with the user's credentials.
func withRealSecurity(sys system, logPath string) system {
	logf := logTo(logPath)
	sys.finalize = func(cfg *types.ContainerConfig, u user.User) error {
		logf("finalize as %d:%d groups %v", u.UID, u.GID, u.Groups)
		return security.Finalize(cfg, u)
	}
	sys.confineInit = func(cfg *types.ContainerConfig) error {
		logf("confine init")
		return security.FinalizeInit(cfg)
	}
	sys.startProgram = func(path string, cfg *types.ContainerConfig, u user.User) (int, error) {
		logf("start as %d:%d groups %v", u.UID, u.GID, u.Groups)
		return forkProgram(path, cfg, credential(u))
	}
	return sys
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
	if os.Getenv("FOO") != "bar" || os.Getenv("HOME") != "/root" || len(os.Environ()) != 4 {
		problems = append(problems, fmt.Sprintf("env = %q, want exactly cfg.Env and HOME=/root", os.Environ()))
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

// runTarget plays the --init program (or one of its descendants) in mode:
//
//	exit-N         exit with status N
//	kill-self-N    kill itself with signal N
//	ids            print "pid <pid> ppid <ppid> pgid <pgid>"
//	env            print the environment, one variable per line, then "end"
//	trap           print "ready", then "got <n>" for each signal received;
//	               exit 0 after SIGTERM
//	sleep          print "ready" and sleep, with no signal handler
//	orphans        make 3 orphans that exit after 0.5 s, check that they are
//	               re-parented to init and then reaped, print "reaped 3"
//	orphan-parent  start 3 "nap" children, print their PIDs, exit at once
//	nap            sleep 0.5 s
//	caps           print "uid <uid>", then the CapInh, CapPrm, CapEff, CapBnd,
//	               CapAmb, NoNewPrivs and Seccomp lines of /proc/self/status
//	               as "<field> <value>", then "end"
func runTarget(mode string) int {
	if mode == "trap" || mode == "sleep" {
		// No PID namespace here: do not outlive a fake init killed by a
		// failing test.
		unix.Prctl(unix.PR_SET_PDEATHSIG, uintptr(syscall.SIGKILL), 0, 0, 0)
	}
	switch {
	case strings.HasPrefix(mode, "exit-"):
		code, _ := strconv.Atoi(strings.TrimPrefix(mode, "exit-"))
		return code
	case strings.HasPrefix(mode, "kill-self-"):
		n, _ := strconv.Atoi(strings.TrimPrefix(mode, "kill-self-"))
		syscall.Kill(os.Getpid(), syscall.Signal(n))
		time.Sleep(5 * time.Second)
		return 99
	case mode == "ids":
		fmt.Printf("pid %d ppid %d pgid %d\n", os.Getpid(), os.Getppid(), syscall.Getpgrp())
		return 0
	case mode == "env":
		for _, kv := range os.Environ() {
			fmt.Println(kv)
		}
		fmt.Println("end")
		return 0
	case mode == "trap":
		ch := make(chan os.Signal, 16)
		signal.Notify(ch, syscall.SIGUSR1, syscall.SIGUSR2, syscall.SIGHUP, syscall.SIGINT,
			syscall.SIGWINCH, syscall.SIGQUIT, syscall.SIGCONT, syscall.Signal(40), syscall.SIGTERM)
		fmt.Println("ready")
		for sig := range ch {
			fmt.Printf("got %d\n", sig.(syscall.Signal))
			if sig == syscall.SIGTERM {
				return 0
			}
		}
		return 99
	case mode == "sleep":
		fmt.Println("ready")
		time.Sleep(time.Hour)
		return 99
	case mode == "orphans":
		return makeOrphans()
	case mode == "orphan-parent":
		for i := 0; i < 3; i++ {
			c := exec.Command("/proc/self/exe")
			c.Env = []string{targetEnv + "=nap"}
			if err := c.Start(); err != nil {
				fmt.Fprintln(os.Stderr, err)
				return 1
			}
			fmt.Println(c.Process.Pid)
		}
		return 0
	case mode == "nap":
		time.Sleep(500 * time.Millisecond)
		return 0
	case mode == "caps":
		data, err := os.ReadFile("/proc/self/status")
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		fmt.Printf("uid %d\n", os.Getuid())
		for _, line := range strings.Split(string(data), "\n") {
			k, v, _ := strings.Cut(line, ":")
			switch k {
			case "CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb", "NoNewPrivs", "Seccomp":
				fmt.Println(k, strings.TrimSpace(v))
			}
		}
		fmt.Println("end")
		return 0
	}
	fmt.Fprintf(os.Stderr, "unknown target mode %q\n", mode)
	return 98
}

// makeOrphans is the "orphans" target: run as the --init program, so its
// parent is the (subreaper) fake init.
func makeOrphans() int {
	initPid := os.Getppid()
	parent := exec.Command("/proc/self/exe")
	parent.Env = []string{targetEnv + "=orphan-parent"}
	out, err := parent.Output()
	if err != nil {
		fmt.Fprintf(os.Stderr, "orphan-parent: %v\n", err)
		return 1
	}
	pids := strings.Fields(string(out))
	if len(pids) != 3 {
		fmt.Fprintf(os.Stderr, "orphan-parent printed %q, want 3 PIDs\n", out)
		return 1
	}
	var problems []string
	// Their parent has exited: they must belong to init now (they are
	// still napping, so they cannot have been reaped yet).
	for _, pid := range pids {
		ppid, _, err := procStat(pid)
		switch {
		case err != nil:
			problems = append(problems, fmt.Sprintf("orphan %s gone too early: %v", pid, err))
		case ppid != initPid:
			problems = append(problems, fmt.Sprintf("orphan %s has parent %d, want init %d", pid, ppid, initPid))
		}
	}
	// Once they exit, init must reap them: /proc/<pid> disappears.
	deadline := time.Now().Add(10 * time.Second)
	for _, pid := range pids {
		for {
			_, state, err := procStat(pid)
			if err != nil {
				break
			}
			if time.Now().After(deadline) {
				problems = append(problems, fmt.Sprintf("orphan %s not reaped (state %c)", pid, state))
				break
			}
			time.Sleep(20 * time.Millisecond)
		}
	}
	if len(problems) > 0 {
		fmt.Fprintln(os.Stderr, strings.Join(problems, "\n"))
		return 1
	}
	fmt.Printf("reaped %d\n", len(pids))
	return 0
}

// procStat returns the parent PID and the state of process pid.
func procStat(pid string) (ppid int, state byte, err error) {
	data, err := os.ReadFile("/proc/" + pid + "/stat")
	if err != nil {
		return 0, 0, err
	}
	// pid (comm) state ppid ...; comm may contain spaces and parentheses.
	s := string(data)
	i := strings.LastIndexByte(s, ')')
	if i < 0 {
		return 0, 0, fmt.Errorf("malformed stat %q", s)
	}
	f := strings.Fields(s[i+1:])
	if len(f) < 2 || f[0] == "" {
		return 0, 0, fmt.Errorf("malformed stat %q", s)
	}
	ppid, err = strconv.Atoi(f[1])
	return ppid, f[0][0], err
}

// helper is a fake init started by the test, with the pipes held by the parent.
type helper struct {
	t       *testing.T
	cmd     *exec.Cmd
	syncW   *os.File
	errR    *os.File
	stdinW  *os.File
	stdout  chan string // lines written by the helper and its program
	stderr  syncBuffer
	root    string // GOCKER_ROOT of the helper
	logPath string
	waited  bool
}

// syncBuffer is a bytes.Buffer safe for the copying goroutine of exec.Cmd
// and a test reading it after a timeout.
type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

const timeout = 20 * time.Second

// startHelper starts a fake init for cfg. extraEnv is added to the helper's
// own environment (not to the program's, which is cfg.Env).
func startHelper(t *testing.T, cfg *types.ContainerConfig, extraEnv ...string) *helper {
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
	stdoutR, stdoutW := pipe(t)
	h.syncW, h.errR, h.stdinW = syncW, errR, stdinW

	h.cmd = exec.Command("/proc/self/exe", "test-id")
	h.cmd.Env = append(os.Environ(),
		runtime.InitEnv+"=1",
		helperEnv+"=1",
		configEnv+"="+configPath,
		logEnv+"="+h.logPath,
		"GOCKER_ROOT="+h.root,
	)
	h.cmd.Env = append(h.cmd.Env, extraEnv...)
	h.cmd.Stdin = stdinR
	h.cmd.Stdout = stdoutW
	h.cmd.Stderr = &h.stderr
	h.cmd.WaitDelay = 5 * time.Second // a stray process holding stderr
	h.cmd.ExtraFiles = []*os.File{syncR, errW}
	err = h.cmd.Start()
	syncR.Close()
	errW.Close()
	stdinR.Close()
	stdoutW.Close()
	if err != nil {
		stdoutR.Close()
		t.Fatalf("start helper: %v", err)
	}
	h.stdout = make(chan string, 100)
	go func() {
		defer close(h.stdout)
		defer stdoutR.Close()
		sc := bufio.NewScanner(stdoutR)
		for sc.Scan() {
			h.stdout <- sc.Text()
		}
	}()
	t.Cleanup(func() {
		h.syncW.Close()
		h.errR.Close()
		h.stdinW.Close()
		if !h.waited {
			h.kill()
			h.cmd.Wait()
		}
	})
	return h
}

// kill kills the helper. A long-running --init program dies with it (it
// sets PR_SET_PDEATHSIG, see runTarget).
func (h *helper) kill() {
	h.cmd.Process.Kill()
}

// line returns the next line written on the helper's stdout.
func (h *helper) line() string {
	h.t.Helper()
	select {
	case l, ok := <-h.stdout:
		if !ok {
			h.t.Fatalf("helper stdout closed; stderr:\n%s", h.stderr.String())
		}
		return l
	case <-time.After(timeout):
		h.kill()
		h.t.Fatalf("no line on stdout within %v; stderr:\n%s", timeout, h.stderr.String())
	}
	return ""
}

// signal sends sig to the helper (the fake init).
func (h *helper) signal(sig syscall.Signal) {
	h.t.Helper()
	if err := h.cmd.Process.Signal(sig); err != nil {
		h.t.Fatalf("signal %v to the helper: %v", sig, err)
	}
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
		h.kill()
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

// The program gets cfg.Args, cfg.Env and the working directory, no pipe
// survives, and the error pipe reaches EOF while the program still runs:
// closed by execve, or explicitly by init with --init. With
// UnshareCgroupEnv, the cgroup namespace is unshared before anything else.
func TestInitExecs(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		name     string
		init     bool
		extraEnv []string
		unshare  bool
	}{
		{name: "exec"},
		{name: "exec with cgroupns", extraEnv: []string{runtime.UnshareCgroupEnv + "=1"}, unshare: true},
		{name: "init", init: true},
		{name: "init with cgroupns", init: true, extraEnv: []string{runtime.UnshareCgroupEnv + "=1"}, unshare: true},
		{name: "cgroupns env not 1", extraEnv: []string{runtime.UnshareCgroupEnv + "=0"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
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
				Init:        tt.init,
			}, tt.extraEnv...)
			h.sendGo()
			if ie := h.report(); ie != nil {
				t.Fatalf("error report %+v, want EOF (program started)", ie)
			}
			if code := h.wait(); code != 0 {
				t.Fatalf("container program exited %d:\n%s", code, h.stderr.String())
			}
			want := "load test-id\nhostname box\nlo up\nrootfs " + filepath.Join(dir, "rootfs") + "\n" + `user ""` + "\n"
			if tt.init {
				want += "confine init\nstart as 0:0 groups [0]\n"
			} else {
				want += "finalize as 0:0 groups [0]\n"
			}
			if tt.unshare {
				want = "unshare cgroupns\n" + want
			}
			if got := h.calls(); got != want {
				t.Errorf("setup calls:\n%s\nwant:\n%s", got, want)
			}
		})
	}
}

// The user is resolved in the container root (here the fake root itself,
// as there is no pivot_root), HOME is added unless the config has one, and
// the identity is switched (security.Finalize) right before execve or given
// to the --init program. The fake only logs the identity: the program runs
// as the test.
func TestInitUser(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	const (
		passwd = "root:x:0:0:root:/root:/bin/sh\nalice:x:1000:1000::/home/alice:/bin/sh\n"
		group  = "root:x:0:\nstaff:x:50:alice\n"
	)
	tests := []struct {
		name     string
		user     string
		env      []string
		init     bool
		wantHome string // HOME line seen by the program
		wantLast string // last setup call
	}{
		{name: "default root", wantHome: "HOME=/root", wantLast: "finalize as 0:0 groups [0]"},
		{name: "name", user: "alice", wantHome: "HOME=/home/alice", wantLast: "finalize as 1000:1000 groups [1000 50]"},
		{name: "uid of a name", user: "1000", wantHome: "HOME=/home/alice", wantLast: "finalize as 1000:1000 groups [1000 50]"},
		{name: "name and group", user: "alice:staff", wantHome: "HOME=/home/alice", wantLast: "finalize as 1000:50 groups [50]"},
		{name: "uid without entry", user: "4242", wantHome: "HOME=/", wantLast: "finalize as 4242:0 groups [0]"},
		{name: "explicit HOME kept", user: "alice", env: []string{"HOME=/x"}, wantHome: "HOME=/x", wantLast: "finalize as 1000:1000 groups [1000 50]"},
		{name: "empty HOME kept", user: "alice", env: []string{"HOME="}, wantHome: "HOME=", wantLast: "finalize as 1000:1000 groups [1000 50]"},
		{name: "--init name", user: "alice", init: true, wantHome: "HOME=/home/alice", wantLast: "start as 1000:1000 groups [1000 50]"},
		{name: "--init default root", init: true, wantHome: "HOME=/root", wantLast: "start as 0:0 groups [0]"},
		{name: "--init explicit HOME kept", user: "alice:staff", init: true, env: []string{"HOME=/x"}, wantHome: "HOME=/x", wantLast: "start as 1000:50 groups [50]"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			root := t.TempDir()
			mkdir(t, filepath.Join(root, "etc"))
			for name, content := range map[string]string{"passwd": passwd, "group": group} {
				if err := os.WriteFile(filepath.Join(root, "etc", name), []byte(content), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			h := startHelper(t, &types.ContainerConfig{
				ID:          "test-id",
				Args:        []string{exe},
				Env:         append([]string{targetEnv + "=env"}, tt.env...),
				User:        tt.user,
				NetworkMode: types.NetworkHost,
				RootfsDir:   root,
				Init:        tt.init,
			})
			h.sendGo()
			if ie := h.report(); ie != nil {
				t.Fatalf("error report %+v, want EOF (program started)", ie)
			}
			var homes []string
			for l := h.line(); l != "end"; l = h.line() {
				if strings.HasPrefix(l, "HOME=") {
					homes = append(homes, l)
				}
			}
			if len(homes) != 1 || homes[0] != tt.wantHome {
				t.Errorf("program's HOME = %q, want exactly %q", homes, tt.wantHome)
			}
			if code := h.wait(); code != 0 {
				t.Fatalf("exit code %d; stderr:\n%s", code, h.stderr.String())
			}
			calls := strings.Split(strings.TrimSpace(h.calls()), "\n")
			if want := fmt.Sprintf("user %q", tt.user); !slices.Contains(calls, want) {
				t.Errorf("setup calls lack %q:\n%s", want, h.calls())
			}
			if last := calls[len(calls)-1]; last != tt.wantLast {
				t.Errorf("last setup call = %q, want %q", last, tt.wantLast)
			}
		})
	}
}

// With --init, the program is a child of init, in its own process group.
func TestInitProgramIsChild(t *testing.T) {
	h := startInit(t, "ids")
	f := strings.Fields(h.line()) // pid <pid> ppid <ppid> pgid <pgid>
	if len(f) != 6 {
		t.Fatalf("unexpected output %q", f)
	}
	if want := strconv.Itoa(h.cmd.Process.Pid); f[3] != want {
		t.Errorf("program's parent = %s, want init %s", f[3], want)
	}
	if f[5] != f[1] {
		t.Errorf("program's process group = %s, want its own (%s)", f[5], f[1])
	}
	if code := h.wait(); code != 0 {
		t.Errorf("init exited %d, want 0; stderr:\n%s", code, h.stderr.String())
	}
}

// startInit starts a fake init in --init mode running this test binary as
// the program in target mode, sends the go signal and checks that the error
// pipe reached EOF.
func startInit(t *testing.T, mode string) *helper {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	h := startHelper(t, &types.ContainerConfig{
		ID:          "test-id",
		Args:        []string{exe},
		Env:         []string{targetEnv + "=" + mode},
		NetworkMode: types.NetworkHost,
		RootfsDir:   t.TempDir(),
		Init:        true,
	})
	h.sendGo()
	if ie := h.report(); ie != nil {
		t.Fatalf("error report %+v, want EOF (program started)", ie)
	}
	return h
}

func TestInitExitStatus(t *testing.T) {
	for _, tt := range []struct {
		mode string
		want int
	}{
		{"exit-0", 0},
		{"exit-7", 7},
		{"exit-255", 255},
		{"kill-self-9", 128 + 9},
		{"kill-self-15", 128 + 15},
	} {
		t.Run(tt.mode, func(t *testing.T) {
			h := startInit(t, tt.mode)
			if code := h.wait(); code != tt.want {
				t.Errorf("init exited %d, want %d; stderr:\n%s", code, tt.want, h.stderr.String())
			}
		})
	}
}

// Every catchable signal sent to init reaches the program; SIGTERM ends it.
func TestInitRelaysSignals(t *testing.T) {
	h := startInit(t, "trap")
	if got := h.line(); got != "ready" {
		t.Fatalf("program said %q, want ready", got)
	}
	for _, sig := range []syscall.Signal{
		syscall.SIGUSR1, syscall.SIGHUP, syscall.SIGINT, syscall.SIGWINCH,
		syscall.SIGUSR2, syscall.SIGQUIT, syscall.SIGCONT, syscall.Signal(40),
	} {
		h.signal(sig)
		if got, want := h.line(), fmt.Sprintf("got %d", sig); got != want {
			t.Errorf("after %v: program said %q, want %q", sig, got, want)
		}
	}
	h.signal(syscall.SIGTERM)
	if got, want := h.line(), fmt.Sprintf("got %d", syscall.SIGTERM); got != want {
		t.Errorf("after SIGTERM: program said %q, want %q", got, want)
	}
	if code := h.wait(); code != 0 {
		t.Errorf("init exited %d, want 0 (the program's code); stderr:\n%s", code, h.stderr.String())
	}
}

// A program without handlers dies of the relayed signal (it is not PID 1),
// and init exits with 128+N.
func TestInitRelayedSignalKills(t *testing.T) {
	h := startInit(t, "sleep")
	if got := h.line(); got != "ready" {
		t.Fatalf("program said %q, want ready", got)
	}
	h.signal(syscall.SIGTERM)
	if code := h.wait(); code != 128+int(syscall.SIGTERM) {
		t.Errorf("init exited %d, want %d; stderr:\n%s", code, 128+int(syscall.SIGTERM), h.stderr.String())
	}
}

// Orphans re-parented to init are reaped: none is left as a zombie.
func TestInitReapsOrphans(t *testing.T) {
	h := startInit(t, "orphans")
	if got := h.line(); got != "reaped 3" {
		t.Errorf("program said %q, want %q; stderr:\n%s", got, "reaped 3", h.stderr.String())
	}
	if code := h.wait(); code != 0 {
		t.Errorf("init exited %d, want 0; stderr:\n%s", code, h.stderr.String())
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
	// Executable by its owner (the test's uid) only.
	ownerOnly := mkdir(t, filepath.Join(dir, "owner-only"))
	writeFile(t, filepath.Join(ownerOnly, "mine"), 0o700)
	otherUID := strconv.Itoa(os.Getuid() + 4242)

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
			name:     "--init: command not in PATH",
			cfg:      types.ContainerConfig{Args: []string{"no-such-command"}, Env: []string{"PATH=" + empty}, Init: true},
			wantCode: 127, wantMsg: "executable file not found",
		},
		{
			name:     "--init: absolute path missing",
			cfg:      types.ContainerConfig{Args: []string{"/no/such/program"}, Init: true},
			wantCode: 127, wantMsg: "exec /no/such/program",
		},
		{
			name:     "--init: absolute path not executable",
			cfg:      types.ContainerConfig{Args: []string{notExec}, Init: true},
			wantCode: 126, wantMsg: "permission denied",
		},
		{
			name:     "unknown user",
			cfg:      types.ContainerConfig{Args: []string{"/bin/true"}, User: "nobody2"},
			wantCode: 125, wantMsg: "unable to find user nobody2: no matching entries in passwd file",
			wantLog: []string{`user "nobody2"`},
			notLog:  []string{"finalize as", "start as"},
		},
		{
			name:     "--init: unknown user",
			cfg:      types.ContainerConfig{Args: []string{"/bin/true"}, User: "nobody2", Init: true},
			wantCode: 125, wantMsg: "unable to find user nobody2: no matching entries in passwd file",
			notLog: []string{"finalize as", "start as", "confine init"},
		},
		{
			name:     "unknown group",
			cfg:      types.ContainerConfig{Args: []string{"/bin/true"}, User: "0:nogroup"},
			wantCode: 125, wantMsg: "unable to find group nogroup: no matching entries in group file",
			notLog: []string{"finalize as", "start as", "confine init"},
		},
		{
			name:     "uid out of range",
			cfg:      types.ContainerConfig{Args: []string{"/bin/true"}, User: "4294967295"},
			wantCode: 125, wantMsg: "uids and gids must be in range",
		},
		{
			// The user is looked up right after the rootfs, before chdir.
			name:     "unknown user and missing working directory",
			cfg:      types.ContainerConfig{Args: []string{"/bin/true"}, User: "nobody2", WorkingDir: filepath.Join(dir, "nope")},
			wantCode: 125, wantMsg: "unable to find user nobody2",
		},
		{
			name:     "only a match the user may not execute",
			cfg:      types.ContainerConfig{Args: []string{"mine"}, Env: []string{"PATH=" + ownerOnly}, User: otherUID},
			wantCode: 126, wantMsg: "permission denied",
			notLog: []string{"finalize as", "start as", "confine init"},
		},
		{
			name:     "--init: only a match the user may not execute",
			cfg:      types.ContainerConfig{Args: []string{"mine"}, Env: []string{"PATH=" + ownerOnly}, User: otherUID, Init: true},
			wantCode: 126, wantMsg: "permission denied",
			notLog: []string{"finalize as", "start as", "confine init"},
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

// capsReport reads the output of the "caps" target, up to "end".
func (h *helper) capsReport() map[string]string {
	h.t.Helper()
	out := map[string]string{}
	for l := h.line(); l != "end"; l = h.line() {
		k, v, _ := strings.Cut(l, " ")
		out[k] = v
	}
	return out
}

// startRealSecurity starts a fake init with the real security steps, for
// this test binary as the program in target mode.
func startRealSecurity(t *testing.T, mode string, init bool, userSpec string, capDrop []string) *helper {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	h := startHelper(t, &types.ContainerConfig{
		ID:          "test-id",
		Args:        []string{exe},
		Env:         []string{targetEnv + "=" + mode},
		User:        userSpec,
		CapDrop:     capDrop,
		NetworkMode: types.NetworkHost,
		RootfsDir:   t.TempDir(), // no /etc/passwd: uid 1000 gets gid 0
		Init:        init,
	}, realSecurityEnv+"=1")
	h.sendGo()
	if ie := h.report(); ie != nil {
		t.Fatalf("error report %+v, want EOF (program started); stderr:\n%s", ie, h.stderr.String())
	}
	return h
}

// With the real security steps (security.Finalize before execve, or
// security.FinalizeInit before the --init fork), the program has the same
// capabilities, no_new_privs and seccomp mode with and without --init, as
// root and as another user; --init still starts a non-root program when the
// container has no capability at all (init keeps CAP_SETUID and CAP_SETGID).
func TestInitRealSecurity(t *testing.T) {
	const (
		zero     = "0000000000000000"
		docker14 = "00000000a80425fb"
	)
	confined := func(uid, eff, bnd string) map[string]string {
		return map[string]string{
			"uid": uid, "CapInh": zero, "CapPrm": eff, "CapEff": eff, "CapBnd": bnd, "CapAmb": zero,
			"NoNewPrivs": "1", "Seccomp": "2",
		}
	}
	tests := []struct {
		name    string
		user    string
		capDrop []string
		want    map[string]string
	}{
		{name: "root", want: confined("0", docker14, docker14)},
		{name: "uid 1000", user: "1000", want: confined("1000", zero, docker14)},
		{name: "root without capabilities", capDrop: []string{"ALL"}, want: confined("0", zero, zero)},
		{name: "uid 1000 without capabilities", user: "1000", capDrop: []string{"ALL"}, want: confined("1000", zero, zero)},
	}
	for _, tt := range tests {
		for _, init := range []bool{false, true} {
			name := tt.name
			if init {
				name = "--init " + name
			}
			t.Run(name, func(t *testing.T) {
				h := startRealSecurity(t, "caps", init, tt.user, tt.capDrop)
				if got := h.capsReport(); !maps.Equal(got, tt.want) {
					t.Errorf("program's status:\n%v\nwant:\n%v", got, tt.want)
				}
				if code := h.wait(); code != 0 {
					t.Errorf("exit code %d; stderr:\n%s", code, h.stderr.String())
				}
			})
		}
	}
}

// Confined, init still relays signals to a program of another uid (it keeps
// CAP_KILL even when the container has no capability) and reaps orphans.
func TestInitRealSecuritySupervises(t *testing.T) {
	t.Run("relay to uid 1000", func(t *testing.T) {
		h := startRealSecurity(t, "trap", true, "1000", []string{"ALL"})
		if got := h.line(); got != "ready" {
			t.Fatalf("program said %q, want ready", got)
		}
		for _, sig := range []syscall.Signal{syscall.SIGUSR1, syscall.SIGTERM} {
			h.signal(sig)
			if got, want := h.line(), fmt.Sprintf("got %d", sig); got != want {
				t.Errorf("after %v: program said %q, want %q; stderr:\n%s", sig, got, want, h.stderr.String())
			}
		}
		if code := h.wait(); code != 0 {
			t.Errorf("init exited %d, want 0; stderr:\n%s", code, h.stderr.String())
		}
	})
	t.Run("reap orphans", func(t *testing.T) {
		h := startRealSecurity(t, "orphans", true, "", nil)
		if got := h.line(); got != "reaped 3" {
			t.Errorf("program said %q, want %q; stderr:\n%s", got, "reaped 3", h.stderr.String())
		}
		if code := h.wait(); code != 0 {
			t.Errorf("init exited %d, want 0; stderr:\n%s", code, h.stderr.String())
		}
	})
}

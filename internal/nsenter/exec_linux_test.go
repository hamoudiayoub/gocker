package nsenter

// The parent side is tested for real with the helper-process pattern: the
// "container" is this test process itself. runInTarget joins the test's
// own namespaces (setns into the namespaces one is already in is allowed
// and changes nothing), starts this test binary from its sealed copy as
// "exec-init" (TestMain turns it into the helper, with a fake
// security.Finalize), and the helper execs "/proc/self/exe" (the same
// sealed copy) as a probe that reports what it sees. That needs root
// (setns) but creates no namespace, mounts nothing and only touches
// processes started by the test.

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/hamoudiayoub/gocker/internal/container"
	"github.com/hamoudiayoub/gocker/internal/paths"
	"github.com/hamoudiayoub/gocker/internal/runtime"
	"github.com/hamoudiayoub/gocker/internal/tty"
	"github.com/hamoudiayoub/gocker/internal/types"
	"github.com/hamoudiayoub/gocker/internal/user"
)

const (
	// probeEnv selects what the exec'd test binary does (see probe).
	probeEnv = "NSENTER_TEST_PROBE"
	// probeExitEnv is the exit code of the "report" probe.
	probeExitEnv = "NSENTER_TEST_EXIT"
	// fakeFinalizeEnv, in the helper's environment, replaces
	// security.Finalize with fakeFinalize.
	fakeFinalizeEnv = "NSENTER_TEST_FAKE_FINALIZE"
)

func TestMain(m *testing.M) {
	if len(os.Args) > 1 && os.Args[1] == ChildCommand {
		if os.Getenv(fakeFinalizeEnv) == "1" {
			finalizeProcess = fakeFinalize
		}
		ChildMain(os.Args[2:]) // never returns
	}
	if mode := os.Getenv(probeEnv); mode != "" {
		os.Exit(probe(mode))
	}
	os.Exit(m.Run())
}

// fakeFinalize switches the whole process to u like security.Finalize,
// and sets no_new_privs on the calling thread only: the probe sees it only
// if the helper finalizes on the thread that execs.
func fakeFinalize(_ *types.ContainerConfig, u user.User) error {
	if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
		return err
	}
	if err := syscall.Setgroups(u.Groups); err != nil {
		return err
	}
	if err := syscall.Setgid(u.GID); err != nil {
		return err
	}
	return syscall.Setuid(u.UID)
}

// probeReport is what the "report" and "stdin" probes print, as JSON.
type probeReport struct {
	Pid, Ppid, Sid int
	UID, GID       int
	Groups         []int
	Cwd            string
	Env            []string
	Args           []string
	Stdin          string
	Cgroup         string
	NS             map[string]string
	NoNewPrivs     string
	OpenFDs        []int // above 2
	FDLinks        []string
}

// probe is the exec'd command. Modes:
//
//	report  print a probeReport, exit with $NSENTER_TEST_EXIT
//	stdin   the same, with Stdin read to EOF
//	signal  print "ready", wait for SIGUSR1, print "got SIGUSR1", exit 42
//	kill    SIGKILL itself
//	tty     print "tty <rows>x<cols> sid=<ok|no>" or "notty"
func probe(mode string) int {
	// The inherited fds: they survived execve, so they are not close-on-exec
	// (unlike those the Go runtime opens, e.g. cpu.max for GOMAXPROCS).
	var fds []int
	for fd := 3; fd < 256; fd++ {
		if flags, err := unix.FcntlInt(uintptr(fd), unix.F_GETFD, 0); err == nil && flags&unix.FD_CLOEXEC == 0 {
			fds = append(fds, fd)
		}
	}
	switch mode {
	case "report", "stdin":
		r := probeReport{
			Pid: os.Getpid(), Ppid: os.Getppid(), UID: os.Getuid(), GID: os.Getgid(),
			Env: os.Environ(), Args: os.Args, NS: map[string]string{}, OpenFDs: fds,
		}
		for _, fd := range fds {
			l, _ := os.Readlink("/proc/self/fd/" + strconv.Itoa(fd))
			r.FDLinks = append(r.FDLinks, l)
		}
		r.Sid, _ = unix.Getsid(0)
		r.Groups, _ = unix.Getgroups()
		r.Cwd, _ = unix.Getwd()
		if data, err := os.ReadFile("/proc/self/cgroup"); err == nil {
			r.Cgroup = string(data)
		}
		for _, name := range []string{"ipc", "uts", "net", "pid", "mnt", "cgroup"} {
			r.NS[name], _ = os.Readlink("/proc/self/ns/" + name)
		}
		if data, err := os.ReadFile("/proc/self/status"); err == nil {
			for _, line := range strings.Split(string(data), "\n") {
				if v, ok := strings.CutPrefix(line, "NoNewPrivs:"); ok {
					r.NoNewPrivs = strings.TrimSpace(v)
				}
			}
		}
		if mode == "stdin" {
			data, _ := io.ReadAll(os.Stdin)
			r.Stdin = string(data)
		}
		if err := json.NewEncoder(os.Stdout).Encode(r); err != nil {
			return 99
		}
		code, _ := strconv.Atoi(os.Getenv(probeExitEnv))
		return code
	case "signal":
		ch := make(chan os.Signal, 1)
		signal.Notify(ch, syscall.SIGUSR1)
		fmt.Println("ready")
		select {
		case <-ch:
			fmt.Println("got SIGUSR1")
			return 42
		case <-time.After(20 * time.Second):
			return 98
		}
	case "kill":
		syscall.Kill(os.Getpid(), syscall.SIGKILL)
		time.Sleep(10 * time.Second)
		return 97
	case "tty":
		ws, err := unix.IoctlGetWinsize(0, unix.TIOCGWINSZ)
		if err != nil {
			fmt.Println("notty")
			return 0
		}
		sid, _ := unix.Getsid(0)
		pgrp, err := unix.IoctlGetInt(0, unix.TIOCGPGRP) // needs a controlling terminal
		leader := "no"
		if sid == os.Getpid() && err == nil && pgrp == os.Getpid() {
			leader = "ok"
		}
		fmt.Printf("tty %dx%d sid=%s\n", ws.Row, ws.Col, leader)
		return 0
	}
	fmt.Fprintf(os.Stderr, "probe: unknown mode %q\n", mode)
	return 96
}

// needRoot skips tests that call setns.
func needRoot(t *testing.T) {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("setns needs root")
	}
}

// selfTarget is a target made of the test process's own namespaces and
// cgroup (when it can be opened).
func selfTarget(t *testing.T) *target {
	t.Helper()
	tg := &target{}
	t.Cleanup(tg.close)
	for _, ns := range threadNamespaces {
		f, err := os.Open("/proc/self/ns/" + ns.name)
		if err != nil {
			t.Fatal(err)
		}
		tg.namespaces = append(tg.namespaces, namespace{name: ns.name, flag: ns.flag, file: f})
	}
	f, err := os.Open("/proc/self/ns/cgroup")
	if err != nil {
		t.Fatal(err)
	}
	tg.cgroupNS = f
	if dir := ownCgroupDir(); dir != "" {
		if fd, err := unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0); err == nil {
			tg.cgroupDir = os.NewFile(uintptr(fd), dir)
		}
	}
	if tg.cgroupDir == nil {
		t.Log("own cgroup v2 directory not found: CLONE_INTO_CGROUP not exercised")
	}
	return tg
}

// ownCgroupDir returns the cgroup v2 directory of this process, or "".
func ownCgroupDir() string {
	data, err := os.ReadFile("/proc/self/cgroup")
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(data), "\n") {
		if rel, ok := strings.CutPrefix(line, "0::"); ok {
			var st unix.Statfs_t
			dir := filepath.Join("/sys/fs/cgroup", rel)
			if unix.Statfs(dir, &st) == nil && st.Type == unix.CGROUP2_SUPER_MAGIC {
				return dir
			}
		}
	}
	return ""
}

// lockedBuffer is an io.Writer safe for the copying goroutines.
type lockedBuffer struct {
	mu  sync.Mutex
	buf strings.Builder
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// selfContainer is the config of the fake container.
func selfContainer(env ...string) *types.ContainerConfig {
	return &types.ContainerConfig{
		ID:          strings.Repeat("5e", 32),
		Name:        "self",
		Args:        []string{"/bin/false"},
		Env:         append([]string{"PATH=/usr/bin:/bin", "FROM_CONTAINER=1"}, env...),
		NetworkMode: types.NetworkNone,
	}
}

// runSelf runs opts in the fake container cfg (the test process) with the
// fake Finalize.
func runSelf(t *testing.T, cfg *types.ContainerConfig, opts ExecOptions) (int, error) {
	t.Helper()
	old := extraChildEnv
	extraChildEnv = []string{fakeFinalizeEnv + "=1"}
	t.Cleanup(func() { extraChildEnv = old })
	opts.ID = cfg.ID
	if err := validateOptions(&opts); err != nil {
		t.Fatal(err)
	}
	return runInTarget(selfTarget(t), buildSpec(cfg, opts), opts)
}

func decodeReport(t *testing.T, out string) probeReport {
	t.Helper()
	var r probeReport
	if err := json.Unmarshal([]byte(out), &r); err != nil {
		t.Fatalf("probe output %q: %v", out, err)
	}
	return r
}

// worldDir returns a fresh directory any user may enter.
func worldDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	for d := dir; d != os.TempDir() && d != "/" && d != "."; d = filepath.Dir(d) {
		if err := os.Chmod(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func TestExecSelf(t *testing.T) {
	needRoot(t)
	wd := worldDir(t)
	var stdout, stderr lockedBuffer
	code, err := runSelf(t, selfContainer(probeEnv+"=report", probeExitEnv+"=7"), ExecOptions{
		Args:       []string{"/proc/self/exe", "arg 1"},
		Env:        []string{"FROM_EXEC=2", probeExitEnv + "=7"},
		WorkingDir: wd,
		Stdout:     &stdout,
		Stderr:     &stderr,
	})
	if err != nil || code != 7 {
		t.Fatalf("runInTarget = %d, %v (want 7, nil)\nstderr: %s", code, err, stderr.String())
	}
	r := decodeReport(t, stdout.String())

	if r.Ppid != os.Getpid() {
		t.Errorf("ppid = %d, want the test process %d (forked by it)", r.Ppid, os.Getpid())
	}
	if r.Sid != r.Pid {
		t.Errorf("sid = %d, want a session leader (pid %d)", r.Sid, r.Pid)
	}
	if r.Cwd != wd {
		t.Errorf("cwd = %q, want %q", r.Cwd, wd)
	}
	if !reflect.DeepEqual(r.Args, []string{"/proc/self/exe", "arg 1"}) {
		t.Errorf("args = %q", r.Args)
	}
	slices.Sort(r.Env)
	wantEnv := []string{"FROM_CONTAINER=1", "FROM_EXEC=2", "HOME=/root", probeExitEnv + "=7", probeEnv + "=report", "PATH=/usr/bin:/bin"}
	if !reflect.DeepEqual(r.Env, wantEnv) {
		t.Errorf("env = %q\nwant %q (nothing of the helper's or the test's environment)", r.Env, wantEnv)
	}
	if r.UID != 0 || r.GID != 0 {
		t.Errorf("uid/gid = %d/%d, want root", r.UID, r.GID)
	}
	if r.NoNewPrivs != "1" {
		t.Errorf("NoNewPrivs = %q: Finalize did not run on the thread that execs", r.NoNewPrivs)
	}
	if len(r.OpenFDs) != 0 {
		t.Errorf("fds %v (%q) leaked into the process (spec/error pipes, cgroup namespace, memfd?)", r.OpenFDs, r.FDLinks)
	}
	for name, link := range r.NS {
		if ours, _ := os.Readlink("/proc/self/ns/" + name); link != ours {
			t.Errorf("namespace %s = %q, want ours %q", name, link, ours)
		}
	}
	if ours, _ := os.ReadFile("/proc/self/cgroup"); r.Cgroup != string(ours) {
		t.Errorf("cgroup = %q, want ours %q", r.Cgroup, ours)
	}
}

func TestExecSelfUser(t *testing.T) {
	needRoot(t)
	wd := worldDir(t)
	var stdout, stderr lockedBuffer
	code, err := runSelf(t, selfContainer(probeEnv+"=report"), ExecOptions{
		Args:       []string{"/proc/self/exe"},
		User:       "54321:54320",
		WorkingDir: wd,
		Stdout:     &stdout,
		Stderr:     &stderr,
	})
	if err != nil || code != 0 {
		t.Fatalf("runInTarget = %d, %v\nstderr: %s", code, err, stderr.String())
	}
	r := decodeReport(t, stdout.String())
	if r.UID != 54321 || r.GID != 54320 || !reflect.DeepEqual(r.Groups, []int{54320}) {
		t.Errorf("identity = uid %d gid %d groups %v, want 54321 54320 [54320]", r.UID, r.GID, r.Groups)
	}
	if !slices.Contains(r.Env, "HOME=/") {
		t.Errorf("env = %q, want HOME=/ for a uid without passwd entry", r.Env)
	}
}

func TestExecSelfStdin(t *testing.T) {
	needRoot(t)
	var stdout lockedBuffer
	code, err := runSelf(t, selfContainer(probeEnv+"=stdin"), ExecOptions{
		Args:   []string{"/proc/self/exe"},
		Stdin:  strings.NewReader("hello\nworld"),
		Stdout: &stdout,
	})
	if err != nil || code != 0 {
		t.Fatalf("runInTarget = %d, %v", code, err)
	}
	if r := decodeReport(t, stdout.String()); r.Stdin != "hello\nworld" {
		t.Errorf("stdin = %q", r.Stdin)
	}

	// Without Stdin, the process reads /dev/null.
	stdout = lockedBuffer{}
	if code, err := runSelf(t, selfContainer(probeEnv+"=stdin"), ExecOptions{Args: []string{"/proc/self/exe"}, Stdout: &stdout}); err != nil || code != 0 {
		t.Fatalf("runInTarget = %d, %v", code, err)
	}
	if r := decodeReport(t, stdout.String()); r.Stdin != "" {
		t.Errorf("stdin without Stdin = %q, want empty", r.Stdin)
	}
}

func TestExecSelfNotFound(t *testing.T) {
	needRoot(t)
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "noexec"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		args []string
		code int
		msg  string
	}{
		{[]string{"nsenter-test-no-such-command"}, 127, `exec: "nsenter-test-no-such-command": executable file not found in $PATH`},
		{[]string{"noexec"}, 126, "permission denied"},
		{[]string{"/nonexistent/cmd"}, 127, "exec /nonexistent/cmd"},
	}
	for _, tt := range tests {
		t.Run(tt.args[0], func(t *testing.T) {
			var stderr lockedBuffer
			code, err := runSelf(t, selfContainer(), ExecOptions{
				Args: tt.args, Env: []string{"PATH=" + dir}, Stderr: &stderr,
			})
			var ie *runtime.InitError
			if !errors.As(err, &ie) || ie.ExitCode != tt.code || code != tt.code || !strings.Contains(ie.Message, tt.msg) {
				t.Errorf("runInTarget = %d, %v; want *InitError %d containing %q", code, err, tt.code, tt.msg)
			}
			if stderr.String() != "" {
				t.Errorf("the helper wrote to stderr: %q", stderr.String())
			}
		})
	}

	// An unknown user is a 125 InitError.
	code, err := runSelf(t, selfContainer(), ExecOptions{Args: []string{"/proc/self/exe"}, User: "nsenter-test-nobody"})
	var ie *runtime.InitError
	if !errors.As(err, &ie) || code != 125 || !strings.Contains(ie.Message, "unable to find user nsenter-test-nobody") {
		t.Errorf("unknown user: %d, %v", code, err)
	}
	// So is a missing working directory.
	code, err = runSelf(t, selfContainer(), ExecOptions{Args: []string{"/proc/self/exe"}, WorkingDir: "/nonexistent-nsenter"})
	if !errors.As(err, &ie) || code != 125 || !strings.Contains(ie.Message, `chdir to working directory "/nonexistent-nsenter"`) {
		t.Errorf("missing working directory: %d, %v", code, err)
	}
}

func TestExecSelfSignals(t *testing.T) {
	needRoot(t)
	pr, pw := io.Pipe()
	type result struct {
		code int
		err  error
	}
	done := make(chan result, 1)
	go func() {
		code, err := runSelf(t, selfContainer(probeEnv+"=signal"), ExecOptions{Args: []string{"/proc/self/exe"}, Stdout: pw})
		pw.Close()
		done <- result{code, err}
	}()
	sc := bufio.NewScanner(pr)
	if !sc.Scan() || sc.Text() != "ready" {
		t.Fatalf("probe: want ready, got %q (%v)", sc.Text(), sc.Err())
	}
	// Exec catches SIGUSR1 and forwards it (without a handler, the Go
	// runtime ignores SIGUSR1: the test process is safe either way).
	if err := syscall.Kill(os.Getpid(), syscall.SIGUSR1); err != nil {
		t.Fatal(err)
	}
	if !sc.Scan() || sc.Text() != "got SIGUSR1" {
		t.Errorf("probe: want got SIGUSR1, got %q", sc.Text())
	}
	go io.Copy(io.Discard, pr)
	select {
	case r := <-done:
		if r.err != nil || r.code != 42 {
			t.Errorf("runInTarget = %d, %v; want 42", r.code, r.err)
		}
	case <-time.After(30 * time.Second):
		t.Fatal("runInTarget did not return")
	}

	code, err := runSelf(t, selfContainer(probeEnv+"=kill"), ExecOptions{Args: []string{"/proc/self/exe"}})
	if err != nil || code != 128+int(syscall.SIGKILL) {
		t.Errorf("killed by SIGKILL: %d, %v; want 137", code, err)
	}
}

func TestExecSelfTTY(t *testing.T) {
	needRoot(t)
	if p, err := tty.Open(); err != nil {
		t.Skipf("tty.Open: %v", err)
	} else {
		p.Close()
	}
	var stdout lockedBuffer
	code, err := runSelf(t, selfContainer(probeEnv+"=tty"), ExecOptions{Args: []string{"/proc/self/exe"}, TTY: true, Stdout: &stdout})
	if err != nil || code != 0 {
		t.Fatalf("runInTarget = %d, %v", code, err)
	}
	// No user terminal: the pty keeps its default size.
	if out := stdout.String(); !strings.Contains(out, "tty 0x0 sid=ok") {
		t.Errorf("output %q: want the pty as stdin and controlling terminal of a session leader", out)
	}
}

func TestSealedCopy(t *testing.T) {
	f, err := sealedCopy(strings.NewReader("#!/bin/sh\necho hi\n"), "nsenter-test")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	seals, err := unix.FcntlInt(f.Fd(), unix.F_GET_SEALS, 0)
	if err != nil {
		t.Fatal(err)
	}
	if seals&sealedCopySeals != sealedCopySeals {
		t.Errorf("seals = %#x, want %#x", seals, sealedCopySeals)
	}
	if _, err := f.WriteAt([]byte("X"), 0); !errors.Is(err, unix.EPERM) {
		t.Errorf("write to the sealed copy: %v, want EPERM", err)
	}
	if err := f.Truncate(0); err == nil {
		t.Error("truncating the sealed copy succeeded")
	}
	data, err := os.ReadFile("/proc/self/fd/" + strconv.Itoa(int(f.Fd())))
	if err != nil || string(data) != "#!/bin/sh\necho hi\n" {
		t.Errorf("content = %q, %v", data, err)
	}
	if flags, err := unix.FcntlInt(f.Fd(), unix.F_GETFD, 0); err != nil || flags&unix.FD_CLOEXEC == 0 {
		t.Errorf("the copy is not close-on-exec (%v)", err)
	}
}

func TestOpenTargetRefusesOwnNamespaces(t *testing.T) {
	needRoot(t)
	start, err := container.ProcessStartTime(os.Getpid())
	if err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{types.NetworkNone, types.NetworkHost} {
		cfg := selfContainer()
		cfg.NetworkMode = mode
		tg, err := openTarget(cfg, os.Getpid(), start)
		if err == nil {
			tg.close()
			t.Fatalf("openTarget of the test process (--network %s) succeeded", mode)
		}
		if !strings.Contains(err.Error(), "in gocker's own ipc namespace: refusing") {
			t.Errorf("error = %v", err)
		}
	}
	// A PID whose start time changed is not the container's PID 1.
	if _, err := openTarget(selfContainer(), os.Getpid(), start+1); err == nil || !strings.Contains(err.Error(), "is not running") {
		t.Errorf("reused PID: %v", err)
	}
	if _, err := openTarget(selfContainer(), 1<<30, 0); err == nil || !strings.Contains(err.Error(), "is not running") {
		t.Errorf("missing PID: %v", err)
	}
}

func TestExecNotRunning(t *testing.T) {
	t.Setenv("GOCKER_ROOT", t.TempDir())
	store := container.NewStore(paths.ContainersDir())
	cfg := selfContainer()
	if _, err := store.Create(cfg); err != nil {
		t.Fatal(err)
	}
	exec := func() error {
		t.Helper()
		code, err := Exec(ExecOptions{ID: cfg.ID, Args: []string{"sh"}})
		if code != -1 {
			t.Errorf("code = %d, want -1", code)
		}
		return err
	}
	if err := exec(); err == nil || err.Error() != "container 5e5e5e5e5e5e is not running" {
		t.Errorf("created container: %v", err)
	}

	start, err := container.ProcessStartTime(os.Getpid())
	if err != nil {
		t.Fatal(err)
	}
	set := func(status types.Status, pid int, startTime uint64) {
		t.Helper()
		if _, err := store.UpdateState(cfg.ID, func(st *types.ContainerState) error {
			st.Status, st.Pid, st.PidStartTime = status, pid, startTime
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	}
	set(types.StatusRunning, os.Getpid(), start+1) // PID reused
	if err := exec(); err == nil || !strings.Contains(err.Error(), "is not running") {
		t.Errorf("reused PID: %v", err)
	}
	set(types.StatusStopped, 0, 0)
	if err := exec(); err == nil || !strings.Contains(err.Error(), "is not running") {
		t.Errorf("stopped container: %v", err)
	}
	set(types.StatusPaused, os.Getpid(), start)
	if err := exec(); err == nil || !strings.Contains(err.Error(), "is paused") {
		t.Errorf("paused container: %v", err)
	}
	if _, err := Exec(ExecOptions{ID: strings.Repeat("0", 64), Args: []string{"sh"}}); !errors.Is(err, container.ErrNotFound) {
		t.Errorf("unknown container: %v, want ErrNotFound", err)
	}
}

func TestForwardedSignals(t *testing.T) {
	if s := forwardedSignals(false); !slices.Contains(s, os.Signal(syscall.SIGWINCH)) || len(s) != 7 {
		t.Errorf("without TTY: %v", s)
	}
	if s := forwardedSignals(true); slices.Contains(s, os.Signal(syscall.SIGWINCH)) || len(s) != 6 {
		t.Errorf("with TTY (the pty resize signals the process): %v", s)
	}
}

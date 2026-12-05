//go:build integration && linux

package integration

import (
	"bufio"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// Phase 5: gocker exec, a new process in the namespaces, cgroup and
// security settings of a running container.

// exStart starts a detached `probe sleep 60` container with flags and
// returns its full ID (removed with rm -f when the test ends).
func exStart(e *env, flags ...string) string {
	e.t.Helper()
	return cli2Detach(e, flags, "sleep", "60")
}

// exExec runs `gocker exec <args...>`.
func (e *env) exExec(args ...string) result {
	e.t.Helper()
	return e.gocker("", append([]string{"exec"}, args...)...)
}

// exMustExec runs `gocker exec <args...>`, which must exit 0, and returns
// its stdout.
func (e *env) exMustExec(args ...string) string {
	e.t.Helper()
	return e.mustRun(append([]string{"exec"}, args...)...).stdout
}

// exCaps parses the output of `probe caps`.
func exCaps(out string) map[string]string {
	m := map[string]string{}
	for _, l := range lines(out) {
		k, v, _ := strings.Cut(l, " ")
		m[k] = v
	}
	return m
}

// exWaitRaw waits until gocker has put the test terminal in raw mode.
func exWaitRaw(t *testing.T, s *ttSession) {
	t.Helper()
	deadline := time.Now().Add(commandTimeout)
	for ttTermios(t, s.slave).Lflag&unix.ICANON != 0 {
		if time.Now().After(deadline) {
			t.Fatalf("the terminal is still in canonical mode after %v", commandTimeout)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func TestExecProcessView(t *testing.T) {
	e := newEnv(t)
	id := exStart(e, "--name", "exview", "--hostname", "exbox")

	pid, err := strconv.Atoi(strings.TrimSpace(e.exMustExec(id, "/probe", "pid")))
	if err != nil || pid <= 1 {
		t.Errorf("exec /probe pid = %d (%v): want a PID > 1 in the container's PID namespace", pid, err)
	}
	// By short ID and by name too. The container's PID namespace holds its
	// PID 1 and the exec'd process, nothing of the host and no helper left.
	ps := lines(e.exMustExec(id[:12], "/probe", "ps"))
	if len(ps) != 2 || ps[0] != "1" || ps[1] == "1" {
		t.Errorf("exec /probe ps = %q: want PID 1 and the exec'd process only", ps)
	}
	if h := strings.TrimSpace(e.exMustExec("exview", "/probe", "hostname")); h != "exbox" {
		t.Errorf("exec /probe hostname = %q, want the container's exbox", h)
	}
	// Nothing is left of the exec'd processes.
	if ps := lines(e.exMustExec(id, "/probe", "ps")); len(ps) != 2 {
		t.Errorf("after several execs, ps = %q: want PID 1 and the probe", ps)
	}
	if c := cli2Inspect(e, id); c.State.Status != "running" {
		t.Errorf("the container must still run after exec: %+v", c.State)
	}
}

func TestExecWithInit(t *testing.T) {
	e := newEnv(t)
	id := exStart(e, "--init")
	// PID 1 is gocker init, its child the probe, then the exec'd process.
	if ps := lines(e.exMustExec(id, "/probe", "ps")); len(ps) != 3 || ps[0] != "1" {
		t.Errorf("exec /probe ps with --init = %q: want init, the program and the exec'd process", ps)
	}
}

func TestExecSharesFilesystem(t *testing.T) {
	e := newEnv(t)
	id := exStart(e)
	e.exMustExec(id, "/probe", "write", "/exec-shared", "written by one exec")
	if out := e.exMustExec(id, "/probe", "cat", "/exec-shared"); out != "written by one exec" {
		t.Errorf("exec /probe cat = %q: want the file written by the previous exec", out)
	}
	// The file is in the container's root filesystem (here the --rootfs
	// directory), not anywhere on the host side of the exec.
	if data, err := os.ReadFile(filepath.Join(e.rootfs, "exec-shared")); err != nil || string(data) != "written by one exec" {
		t.Errorf("rootfs/exec-shared = %q, %v: want the file written by exec", data, err)
	}
	if out := lines(e.exMustExec(id, "/probe", "ls", "/")); !slices.Contains(out, "probe") || !slices.Contains(out, "proc") {
		t.Errorf("exec /probe ls / = %q: want the container's root", out)
	}
}

func TestExecEnvWorkdirUser(t *testing.T) {
	e := newEnv(t)
	if err := os.Mkdir(filepath.Join(e.rootfs, "work"), 0o755); err != nil {
		t.Fatal(err)
	}
	id := exStart(e, "-e", "A=1", "-e", "B=2", "-w", "/work", "--hostname", "exenv")

	env := lines(e.exMustExec(id, "/probe", "env"))
	for _, want := range []string{"A=1", "B=2", "HOSTNAME=exenv", "HOME=/root"} {
		if !slices.Contains(env, want) {
			t.Errorf("exec /probe env = %q: want %s from the container", env, want)
		}
	}
	for _, kv := range env {
		if strings.HasPrefix(kv, hostOnlyVar+"=") || strings.HasPrefix(kv, "GOCKER_ROOT=") || strings.HasPrefix(kv, "_GOCKER") {
			t.Errorf("exec /probe env: %s leaked from gocker's environment", kv)
		}
	}
	env = lines(e.exMustExec("-e", "B=3", "-e", "C=4", id, "/probe", "env"))
	for _, want := range []string{"A=1", "B=3", "C=4"} {
		if !slices.Contains(env, want) {
			t.Errorf("exec -e B=3 -e C=4 /probe env = %q: want %s", env, want)
		}
	}
	if slices.Contains(env, "B=2") {
		t.Errorf("exec -e B=3: the container's B=2 is still there: %q", env)
	}

	if wd := strings.TrimSpace(e.exMustExec(id, "/probe", "pwd")); wd != "/work" {
		t.Errorf("exec /probe pwd = %q, want the container's /work", wd)
	}
	if wd := strings.TrimSpace(e.exMustExec("-w", "/dev", id, "/probe", "pwd")); wd != "/dev" {
		t.Errorf("exec -w /dev /probe pwd = %q", wd)
	}
	if r := e.exExec("-w", "/no-such-dir", id, "/probe", "pwd"); r.code != 125 || !strings.Contains(r.stderr, "/no-such-dir") {
		t.Errorf("exec -w of a missing directory: want exit 125 and an error\n%s", r)
	}

	if out := strings.TrimSpace(e.exMustExec(id, "/probe", "id")); out != "uid=0 gid=0 groups=0" {
		t.Errorf("exec /probe id = %q, want root", out)
	}
	if out := strings.TrimSpace(e.exMustExec("-u", "1000", id, "/probe", "id")); out != "uid=1000 gid=0 groups=0" {
		t.Errorf("exec -u 1000 /probe id = %q", out)
	}
	if out := strings.TrimSpace(e.exMustExec("-u", "1000:1000", id, "/probe", "id")); out != "uid=1000 gid=1000 groups=1000" {
		t.Errorf("exec -u 1000:1000 /probe id = %q", out)
	}
	if env := lines(e.exMustExec("-u", "1000", id, "/probe", "env")); !slices.Contains(env, "HOME=/") {
		t.Errorf("exec -u 1000 /probe env = %q: want HOME=/ for a uid without passwd entry", env)
	}
	if r := e.exExec("-u", "exnobody", id, "/probe", "id"); r.code != 125 || !strings.Contains(r.stderr, "unable to find user exnobody") {
		t.Errorf("exec -u of an unknown user: want exit 125\n%s", r)
	}

	// The container's user is the default.
	id = exStart(e, "-u", "1000")
	if out := strings.TrimSpace(e.exMustExec(id, "/probe", "id")); out != "uid=1000 gid=0 groups=0" {
		t.Errorf("exec /probe id in a -u 1000 container = %q", out)
	}
	if out := strings.TrimSpace(e.exMustExec("-u", "0", id, "/probe", "id")); out != "uid=0 gid=0 groups=0" {
		t.Errorf("exec -u 0 /probe id = %q", out)
	}
}

func TestExecExitCodes(t *testing.T) {
	e := newEnv(t)
	if err := os.WriteFile(filepath.Join(e.rootfs, "notexec"), []byte("data"), 0o644); err != nil {
		t.Fatal(err)
	}
	id := exStart(e)
	if r := e.exExec(id, "/probe", "exit", "3"); r.code != 3 || r.stderr != "" {
		t.Errorf("exec /probe exit 3: want exit 3 and nothing on stderr\n%s", r)
	}
	for _, cmd := range []string{"/no-such-command", "no-such-command"} {
		if r := e.exExec(id, cmd); r.code != 127 || !strings.Contains(r.stderr, "no-such-command") {
			t.Errorf("exec %s: want exit 127 and an error\n%s", cmd, r)
		}
	}
	if r := e.exExec(id, "/notexec"); r.code != 126 {
		t.Errorf("exec of a non-executable file: want exit 126\n%s", r)
	}
	if c := cli2Inspect(e, id); c.State.Status != "running" {
		t.Errorf("failed execs must not affect the container: %+v", c.State)
	}
}

func TestExecNotRunning(t *testing.T) {
	e := newEnv(t)
	id := cli2Detach(e, []string{"--name", "exdone"}, "exit", "0")
	cli2WaitStatus(e, id, "stopped")
	if r := e.exExec("exdone", "/probe", "pid"); r.code != 125 || !strings.Contains(r.stderr, "is not running") || r.stdout != "" {
		t.Errorf("exec in a stopped container: want exit 125 and \"is not running\"\n%s", r)
	}
	if r := e.exExec("exnosuch", "/probe", "pid"); r.code != 125 || !strings.Contains(r.stderr, "no such container") {
		t.Errorf("exec in an unknown container: want exit 125\n%s", r)
	}
	if r := e.exExec(id); r.code != 125 || !strings.Contains(r.stderr, "requires at least 2 arg") {
		t.Errorf("exec without a command: want a usage error\n%s", r)
	}
}

func TestExecCgroup(t *testing.T) {
	cgRequireV2(t)
	e := newEnv(t)
	id := exStart(e)
	// The container's cgroup namespace, rooted at its cgroup.
	if out := e.exMustExec(id, "/probe", "cat", "/proc/self/cgroup"); out != "0::/\n" {
		t.Errorf("exec cat /proc/self/cgroup = %q, want \"0::/\\n\"", out)
	}
	// Born in the container's cgroup: seen from the host while it runs.
	cmd := exec.Command(gockerBin, "exec", id, "/probe", "sleep", "3")
	cmd.Env = append(hostEnv(), "GOCKER_ROOT="+e.root)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	waited := false
	defer func() {
		if !waited {
			cmd.Process.Kill()
			cmd.Wait()
		}
	}()
	deadline := time.Now().Add(10 * time.Second)
	for {
		procs := strings.Fields(cgReadControl(t, id, "cgroup.procs"))
		if len(procs) == 2 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("cgroup.procs of the container = %q: want PID 1 and the exec'd process", procs)
		}
		time.Sleep(50 * time.Millisecond)
	}
	waited = true
	if err := cmd.Wait(); err != nil {
		t.Errorf("exec /probe sleep 3: %v", err)
	}
}

func TestExecNetwork(t *testing.T) {
	e := newEnv(t)
	id := exStart(e, "--network", "none")
	if out := lines(e.exMustExec(id, "/probe", "ip")); !slices.Equal(out, []string{"lo 127.0.0.1/8"}) {
		t.Errorf("exec /probe ip with --network none = %q: want the container's lo only", out)
	}
	// --network host: the exec'd process sees the host's interfaces (the
	// network namespace is gocker's own: not joined).
	id = exStart(e, "--network", "host")
	host, err := exec.Command(probeBin, "ip").Output()
	if err != nil {
		t.Fatal(err)
	}
	if out := e.exMustExec(id, "/probe", "ip"); out != string(host) {
		t.Errorf("exec /probe ip with --network host = %q, want the host's %q", out, host)
	}
}

func TestExecSecurityLikeRun(t *testing.T) {
	e := newEnv(t)
	for _, flags := range [][]string{
		nil,
		{"-u", "1000"},
		{"--cap-drop", "CHOWN", "--cap-add", "NET_ADMIN"},
		{"--security-opt", "seccomp=unconfined", "--security-opt", "no-new-privileges=false"},
	} {
		want := seCaps(t, e, flags...) // `run` of the same flags
		id := exStart(e, flags...)
		if got := exCaps(e.exMustExec(id, "/probe", "caps")); !maps.Equal(got, want) {
			t.Errorf("flags %q: exec /probe caps:\n%v\nwant (run):\n%v", flags, got, want)
		}
	}
	// exec -u of a non-root user in a root container: like run -u.
	want := seCaps(t, e, "-u", "1000")
	id := exStart(e)
	if got := exCaps(e.exMustExec("-u", "1000", id, "/probe", "caps")); !maps.Equal(got, want) {
		t.Errorf("exec -u 1000 /probe caps:\n%v\nwant (run -u 1000):\n%v", got, want)
	}
	if got := exCaps(e.exMustExec(id, "/probe", "caps")); !maps.Equal(got, seConfined(seDocker14, seDocker14)) {
		t.Errorf("exec /probe caps: %v, want Docker's defaults, no_new_privs and seccomp", got)
	}
	if out := strings.TrimSpace(e.exMustExec(id, "/probe", "try", "mount")); out != "EPERM" {
		t.Errorf("exec /probe try mount = %q, want EPERM", out)
	}
}

func TestExecSignals(t *testing.T) {
	e := newEnv(t)
	id := exStart(e)
	cmd := exec.Command(gockerBin, "exec", id, "/probe", "trap")
	cmd.Env = append(hostEnv(), "GOCKER_ROOT="+e.root)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer cmd.Process.Kill()
	sc := bufio.NewScanner(stdout)
	ready := make(chan bool, 1)
	go func() { ready <- sc.Scan() && sc.Text() == "ready" }()
	select {
	case ok := <-ready:
		if !ok {
			t.Fatalf("exec /probe trap: want ready, got %q", sc.Text())
		}
	case <-time.After(commandTimeout):
		t.Fatal("exec /probe trap: no ready")
	}
	// gocker relays SIGTERM to the exec'd process (not PID 1: it would
	// die even without a handler).
	if err := cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	if !sc.Scan() || sc.Text() != "got SIGTERM" {
		t.Errorf("exec /probe trap: want got SIGTERM, got %q", sc.Text())
	}
	if err := cmd.Wait(); err != nil {
		t.Errorf("exec /probe trap after SIGTERM: want exit 0, got %v", err)
	}
	if c := cli2Inspect(e, id); c.State.Status != "running" {
		t.Errorf("the signal must reach the exec'd process only: %+v", c.State)
	}
}

func TestExecTTY(t *testing.T) {
	e := newEnv(t)
	id := exStart(e)

	s := e.ttStart(33, 101, "exec", "-it", id, "/probe", "tty")
	code, out, after := s.wait()
	if code != 0 || !strings.Contains(out, "tty 33x101\r\n") {
		t.Errorf("exec -it /probe tty: want exit 0 and \"tty 33x101\" on the terminal; got exit %d, %q", code, out)
	}
	ttCheckRestored(t, s, after)

	// -t alone: a pty sized like the terminal, which stays in cooked mode.
	s = e.ttStart(40, 120, "exec", "-t", id, "/probe", "tty")
	code, out, after = s.wait()
	if code != 0 || !strings.Contains(out, "tty 40x120") {
		t.Errorf("exec -t /probe tty: want exit 0 and \"tty 40x120\"; got exit %d, %q", code, out)
	}
	if after != s.before {
		t.Error("exec -t without -i changed the terminal mode")
	}

	// Without -t the process gets no terminal, even if gocker has one.
	s = e.ttStart(24, 80, "exec", id, "/probe", "tty")
	if code, out, _ := s.wait(); code != 0 || !strings.Contains(out, "notty") {
		t.Errorf("exec /probe tty on a terminal: want \"notty\"; got exit %d, %q", code, out)
	}
	if r := e.exExec("-it", id, "/probe", "tty"); r.code != 125 || !strings.Contains(r.stderr, "not a TTY") {
		t.Errorf("exec -it without a terminal: want exit 125\n%s", r)
	}
}

func TestExecTTYInteractiveInput(t *testing.T) {
	e := newEnv(t)
	id := exStart(e)
	s := e.ttStart(24, 80, "exec", "-it", id, "/probe", "cat", "/dev/stdin")
	exWaitRaw(t, s) // the process runs by then
	s.write("hello\r")
	s.waitOutput("hello") // echoed by the exec's pty
	s.write("\x04")       // ^D: EOF for cat
	code, out, after := s.wait()
	if code != 0 || strings.Count(out, "hello\r\n") < 2 {
		t.Errorf("exec -it /probe cat /dev/stdin: want exit 0, the echo and cat's output; got exit %d, %q", code, out)
	}
	ttCheckRestored(t, s, after)

	// A missing command on a terminal: 127, terminal restored.
	s = e.ttStart(24, 80, "exec", "-it", id, "/no-such-command")
	code, out, after = s.wait()
	if code != 127 || !strings.Contains(out, "no-such-command") {
		t.Errorf("exec -it of a missing command: want exit 127 and an error; got exit %d, %q", code, out)
	}
	ttCheckRestored(t, s, after)
}

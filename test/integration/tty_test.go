//go:build integration && linux

package integration

import (
	"bytes"
	"os"
	"os/exec"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/creack/pty"
	"golang.org/x/sys/unix"
)

// Phase 5: run -t and -it, with gocker attached to a pseudo-terminal
// created by the test, like a user's terminal.

// ttSession is one gocker process running on a test pseudo-terminal.
type ttSession struct {
	e      *env
	args   []string
	master *os.File
	// slave is the test's own descriptor of the terminal, kept open until
	// gocker has exited so that its termios can be read then; closing it
	// lets the master reach EIO once everything has been read.
	slave  *os.File
	cmd    *exec.Cmd
	before unix.Termios

	mu       sync.Mutex
	out      bytes.Buffer
	readDone chan struct{}
	waitDone chan struct{}
	code     int
}

// ttStart runs gocker with args on a new rows x cols pseudo-terminal: its
// stdin, stdout and stderr, and its controlling terminal.
func (e *env) ttStart(rows, cols uint16, args ...string) *ttSession {
	e.t.Helper()
	master, slave, err := pty.Open()
	if err != nil {
		e.t.Fatal(err)
	}
	if err := pty.Setsize(master, &pty.Winsize{Rows: rows, Cols: cols}); err != nil {
		e.t.Fatal(err)
	}
	s := &ttSession{e: e, args: args, master: master, slave: slave,
		readDone: make(chan struct{}), waitDone: make(chan struct{})}
	s.before = ttTermios(e.t, slave)
	s.cmd = exec.Command(gockerBin, args...)
	s.cmd.Env = append(hostEnv(), "GOCKER_ROOT="+e.root, hostOnlyVar+"=1")
	s.cmd.Stdin, s.cmd.Stdout, s.cmd.Stderr = slave, slave, slave
	s.cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true, Ctty: 0}
	if err := s.cmd.Start(); err != nil {
		master.Close()
		slave.Close()
		e.t.Fatalf("start gocker %s: %v", strings.Join(args, " "), err)
	}
	go func() {
		defer close(s.readDone)
		buf := make([]byte, 4096)
		for {
			n, err := master.Read(buf)
			s.mu.Lock()
			s.out.Write(buf[:n])
			s.mu.Unlock()
			if err != nil {
				return // EIO once every slave descriptor is closed
			}
		}
	}()
	go func() {
		defer close(s.waitDone)
		s.cmd.Wait()
		s.code = -1
		if st := s.cmd.ProcessState; st != nil {
			s.code = st.ExitCode() // -1 if killed by a signal
		}
	}()
	e.t.Cleanup(func() {
		s.cmd.Process.Kill()
		<-s.waitDone
		s.slave.Close()
		s.master.Close()
	})
	return s
}

// output returns what gocker has written to the terminal so far.
func (s *ttSession) output() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.out.String()
}

// write types data on the terminal.
func (s *ttSession) write(data string) {
	s.e.t.Helper()
	if _, err := s.master.Write([]byte(data)); err != nil {
		s.e.t.Fatalf("write %q to the terminal: %v", data, err)
	}
}

// waitOutput waits until the terminal output contains want.
func (s *ttSession) waitOutput(want string) {
	s.e.t.Helper()
	deadline := time.Now().Add(commandTimeout)
	for !strings.Contains(s.output(), want) {
		if time.Now().After(deadline) {
			s.e.t.Fatalf("gocker %s: no %q on the terminal after %v; got %q", strings.Join(s.args, " "), want, commandTimeout, s.output())
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// wait waits for gocker to exit and returns its exit code, everything it
// wrote to the terminal and the terminal's termios after the exit.
func (s *ttSession) wait() (code int, out string, after unix.Termios) {
	s.e.t.Helper()
	select {
	case <-s.waitDone:
	case <-time.After(commandTimeout):
		s.cmd.Process.Kill()
		<-s.waitDone
		s.e.t.Fatalf("gocker %s: timed out after %v; terminal output %q", strings.Join(s.args, " "), commandTimeout, s.output())
	}
	after = ttTermios(s.e.t, s.slave)
	s.slave.Close()
	select {
	case <-s.readDone:
	case <-time.After(10 * time.Second):
		s.e.t.Fatalf("gocker %s: the terminal is still held open after gocker exited (output %q)", strings.Join(s.args, " "), s.output())
	}
	out = s.output()
	s.e.t.Logf("gocker %s: exit %d\nterminal: %q", strings.Join(s.args, " "), s.code, out)
	return s.code, out, after
}

func ttTermios(t *testing.T, f *os.File) unix.Termios {
	t.Helper()
	tio, err := unix.IoctlGetTermios(int(f.Fd()), unix.TCGETS)
	if err != nil {
		t.Fatalf("TCGETS %s: %v", f.Name(), err)
	}
	return *tio
}

// ttWaitRunning waits until `gocker ps` lists one running container.
func (e *env) ttWaitRunning() {
	e.t.Helper()
	deadline := time.Now().Add(commandTimeout)
	for len(e.psIDs(false)) == 0 {
		if time.Now().After(deadline) {
			e.t.Fatalf("no running container after %v", commandTimeout)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// ttCheckRestored fails the test unless the terminal is back to its
// state before gocker ran (cooked mode).
func ttCheckRestored(t *testing.T, s *ttSession, after unix.Termios) {
	t.Helper()
	if after != s.before {
		t.Errorf("terminal not restored after gocker exited:\n got  %+v\n want %+v", after, s.before)
	}
	if after.Lflag&(unix.ICANON|unix.ECHO|unix.ISIG) != unix.ICANON|unix.ECHO|unix.ISIG {
		t.Errorf("terminal left without ICANON, ECHO or ISIG: lflag %#x", after.Lflag)
	}
}

func TestTTYSizeFollowsTerminal(t *testing.T) {
	e := newEnv(t)
	s := e.ttStart(30, 100, "run", "-it", "--rm", "--rootfs", e.rootfs, "/probe", "tty")
	code, out, after := s.wait()
	if code != 0 || !strings.Contains(out, "tty 30x100\r\n") {
		t.Errorf("run -it /probe tty: want exit 0 and \"tty 30x100\" on the terminal; got exit %d, %q", code, out)
	}
	ttCheckRestored(t, s, after)
	e.checkContainersDirEmpty()
}

func TestTTYNoTTYWithoutFlag(t *testing.T) {
	e := newEnv(t)
	// gocker itself runs on a terminal, the container does not get it.
	s := e.ttStart(30, 100, "run", "--rm", "--rootfs", e.rootfs, "/probe", "tty")
	code, out, after := s.wait()
	if code != 0 || !strings.Contains(out, "notty") || strings.Contains(out, "tty 30x100") {
		t.Errorf("run /probe tty on a terminal: want exit 0 and \"notty\"; got exit %d, %q", code, out)
	}
	if after != s.before {
		t.Errorf("terminal changed by a run without -t")
	}
	if r := e.runProbe([]string{"--rm"}, "tty"); r.code != 0 || r.stdout != "notty\n" {
		t.Errorf("run /probe tty without a terminal: want \"notty\"\n%s", r)
	}
}

func TestTTYStderrOnTerminal(t *testing.T) {
	e := newEnv(t)
	const msg = "tt-stderr-on-the-terminal"
	s := e.ttStart(24, 80, "run", "-t", "--name", "ttstderr", "--rootfs", e.rootfs, "/probe", "echo-stderr", msg)
	t.Cleanup(func() { e.gocker("", "rm", "-f", "ttstderr") })
	code, out, after := s.wait()
	if code != 0 || !strings.Contains(out, msg) {
		t.Errorf("run -t /probe echo-stderr: want exit 0 and %q on the terminal; got exit %d, %q", msg, code, out)
	}
	if after != s.before {
		t.Errorf("run -t without -i changed the terminal mode")
	}
	// One pty, one stream: the message is in the stdout stream of the logs.
	r := e.mustRun("logs", "ttstderr")
	if !strings.Contains(r.stdout, msg) || r.stderr != "" {
		t.Errorf("logs: want %q on stdout and nothing on stderr\n%s", msg, r)
	}
}

func TestTTYInteractiveInput(t *testing.T) {
	e := newEnv(t)
	s := e.ttStart(24, 80, "run", "-it", "--rm", "--rootfs", e.rootfs, "/probe", "cat", "/dev/stdin")
	e.ttWaitRunning() // gocker has put the terminal in raw mode by then
	s.write("hello\r")
	s.waitOutput("hello") // echoed by the container's pty
	s.write("\x04")       // ^D: EOF for cat
	code, out, after := s.wait()
	// The echo of the input, then cat's copy of it.
	if code != 0 || strings.Count(out, "hello\r\n") < 2 {
		t.Errorf("run -it /probe cat /dev/stdin: want exit 0, the echo and cat's output; got exit %d, %q", code, out)
	}
	ttCheckRestored(t, s, after)
	e.checkContainersDirEmpty()
}

func TestTTYRestoredAfterFailure(t *testing.T) {
	e := newEnv(t)
	s := e.ttStart(24, 80, "run", "-it", "--rm", "--rootfs", e.rootfs, "/no-such-program")
	code, out, after := s.wait()
	if code != 127 || !strings.Contains(out, "no-such-program") {
		t.Errorf("run -it of a missing program: want exit 127 and an error; got exit %d, %q", code, out)
	}
	ttCheckRestored(t, s, after)
}

func TestTTYDetachedLogs(t *testing.T) {
	e := newEnv(t)
	id := cli2Detach(e, []string{"-t"}, "ticker", "3", "50")
	cli2WaitStatus(e, id, "stopped")
	r := e.mustRun("logs", id)
	for _, want := range []string{"tick 1", "tick 2", "tick 3", "tock 3"} {
		if !strings.Contains(r.stdout, want) {
			t.Errorf("logs of run -dt: no %q on stdout\n%s", want, r)
		}
	}
	if r.stderr != "" {
		t.Errorf("logs of run -dt: stderr must be empty, the pty is one stream\n%s", r)
	}
}

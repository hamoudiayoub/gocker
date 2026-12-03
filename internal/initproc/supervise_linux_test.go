package initproc

// Unit tests of the --init supervision loop with fake wait4/kill. The real
// fork, signal relay and reaping are covered by the helper-process tests in
// initproc_linux_test.go (TestInitRelaysSignals, TestInitReapsOrphans...).

import (
	"os"
	"slices"
	"sync"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/hamoudiayoub/gocker/internal/runtime"
)

// fakeProcs scripts the children that wait4 reports as exited.
type fakeProcs struct {
	t       *testing.T
	program int

	mu     sync.Mutex
	exits  []fakeExit // reported in order by wait, then "none exited"
	reaped []int

	kills chan syscall.Signal
}

type fakeExit struct {
	pid int
	ws  syscall.WaitStatus
	err error
}

func newFakeProcs(t *testing.T, program int, exits ...fakeExit) *fakeProcs {
	return &fakeProcs{t: t, program: program, exits: exits, kills: make(chan syscall.Signal, 16)}
}

func (f *fakeProcs) push(exits ...fakeExit) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.exits = append(f.exits, exits...)
}

func (f *fakeProcs) ops() procOps {
	return procOps{
		wait: func() (int, syscall.WaitStatus, error) {
			f.mu.Lock()
			defer f.mu.Unlock()
			if len(f.exits) == 0 {
				return 0, 0, nil // children left, none exited
			}
			e := f.exits[0]
			f.exits = f.exits[1:]
			if e.err == nil {
				f.reaped = append(f.reaped, e.pid)
			}
			return e.pid, e.ws, e.err
		},
		kill: func(pid int, sig syscall.Signal) error {
			if pid != f.program {
				f.t.Errorf("kill(%d, %v): want only the program (%d)", pid, sig, f.program)
			}
			f.kills <- sig
			return nil
		},
	}
}

func (f *fakeProcs) reapedPIDs() []int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.reaped)
}

// runSupervise runs supervise in a goroutine; the returned channel yields
// its exit code.
func runSupervise(program int, fwd, chld chan os.Signal, f *fakeProcs) <-chan int {
	done := make(chan int, 1)
	go func() { done <- supervise(program, fwd, chld, f.ops()) }()
	return done
}

func waitCode(t *testing.T, done <-chan int) int {
	t.Helper()
	select {
	case code := <-done:
		return code
	case <-time.After(timeout):
		t.Fatal("supervise did not return")
		return 0
	}
}

func exited(code int) syscall.WaitStatus           { return syscall.WaitStatus(code << 8) }
func killedBy(s syscall.Signal) syscall.WaitStatus { return syscall.WaitStatus(s) }

func TestSuperviseReapsOrphansAndReturnsProgramCode(t *testing.T) {
	const program = 100
	// Two orphans already exited before the loop starts.
	f := newFakeProcs(t, program, fakeExit{pid: 101, ws: exited(0)}, fakeExit{pid: 102, ws: killedBy(syscall.SIGKILL)})
	fwd, chld := make(chan os.Signal, 4), make(chan os.Signal, 1)
	done := runSupervise(program, fwd, chld, f)

	// Another orphan, then the program, exit: one SIGCHLD for both.
	f.push(fakeExit{pid: 103, ws: exited(1)}, fakeExit{pid: program, ws: exited(7)})
	chld <- syscall.SIGCHLD
	if code := waitCode(t, done); code != 7 {
		t.Errorf("supervise = %d, want the program's exit code 7", code)
	}
	if got, want := f.reapedPIDs(), []int{101, 102, 103, program}; !slices.Equal(got, want) {
		t.Errorf("reaped %v, want %v", got, want)
	}
}

func TestSuperviseRelaysSignals(t *testing.T) {
	const program = 200
	f := newFakeProcs(t, program)
	fwd, chld := make(chan os.Signal, 4), make(chan os.Signal, 1)
	done := runSupervise(program, fwd, chld, f)

	for _, sig := range []syscall.Signal{syscall.SIGTERM, syscall.SIGUSR1, syscall.SIGWINCH, syscall.SIGHUP} {
		fwd <- sig
		select {
		case got := <-f.kills:
			if got != sig {
				t.Errorf("relayed %v, want %v", got, sig)
			}
		case <-time.After(timeout):
			t.Fatalf("%v was not relayed", sig)
		}
	}
	// The program dies of the signal: init exits 128+N.
	f.push(fakeExit{pid: program, ws: killedBy(syscall.SIGTERM)})
	chld <- syscall.SIGCHLD
	if code := waitCode(t, done); code != 143 {
		t.Errorf("supervise = %d, want 143", code)
	}
	select {
	case sig := <-f.kills:
		t.Errorf("unexpected relay of %v", sig)
	default:
	}
}

// A program that exited before the loop starts is reaped at once, with no
// SIGCHLD needed.
func TestSuperviseProgramAlreadyExited(t *testing.T) {
	f := newFakeProcs(t, 300, fakeExit{pid: 300, ws: exited(3)})
	if code := waitCode(t, runSupervise(300, make(chan os.Signal), make(chan os.Signal), f)); code != 3 {
		t.Errorf("supervise = %d, want 3", code)
	}
}

func TestSuperviseWaitErrors(t *testing.T) {
	// EINTR is retried.
	f := newFakeProcs(t, 400, fakeExit{err: syscall.EINTR}, fakeExit{pid: 400, ws: exited(9)})
	if code := waitCode(t, runSupervise(400, make(chan os.Signal), make(chan os.Signal), f)); code != 9 {
		t.Errorf("supervise after EINTR = %d, want 9", code)
	}
	// ECHILD (no child left, program never seen) ends the loop with 125
	// instead of spinning.
	f = newFakeProcs(t, 500, fakeExit{err: syscall.ECHILD})
	if code := waitCode(t, runSupervise(500, make(chan os.Signal), make(chan os.Signal), f)); code != runtime.ExitSetupFailed {
		t.Errorf("supervise after ECHILD = %d, want %d", code, runtime.ExitSetupFailed)
	}
}

func TestForwardedSignals(t *testing.T) {
	got := map[syscall.Signal]bool{}
	for _, s := range forwardedSignals() {
		sig, ok := s.(syscall.Signal)
		if !ok {
			t.Fatalf("%v is not a syscall.Signal", s)
		}
		if got[sig] {
			t.Errorf("%v listed twice", sig)
		}
		got[sig] = true
	}
	for _, s := range []syscall.Signal{
		unix.SIGHUP, unix.SIGINT, unix.SIGQUIT, unix.SIGTERM, unix.SIGUSR1, unix.SIGUSR2,
		unix.SIGWINCH, unix.SIGCONT, unix.SIGTSTP, unix.SIGALRM, unix.SIGABRT, unix.SIGPWR,
		unix.SIGXCPU, unix.SIGIO, 34, 40, 64,
	} {
		if !got[s] {
			t.Errorf("%v (%d) is not relayed", s, s)
		}
	}
	for _, s := range []syscall.Signal{
		unix.SIGKILL, unix.SIGSTOP, unix.SIGCHLD, unix.SIGPIPE, unix.SIGURG,
		unix.SIGPROF, unix.SIGTTIN, unix.SIGTTOU, 32, 33, 0, 65,
	} {
		if got[s] {
			t.Errorf("%v (%d) must not be relayed", s, s)
		}
	}
}

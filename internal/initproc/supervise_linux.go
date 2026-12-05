package initproc

// --init: gocker init stays PID 1 (like tini / docker --init), runs the
// program as its child, relays signals to it and reaps every process that
// ends up as its child, so that orphans never accumulate as zombies.

import (
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"

	"golang.org/x/sys/unix"

	"github.com/hamoudiayoub/gocker/internal/runtime"
	"github.com/hamoudiayoub/gocker/internal/types"
)

// runInit confines init (sys.confineInit), starts the program as a child of
// init, as the container user (sys.startProgram), and supervises it. init
// keeps uid 0. It returns init's exit code: the program's (128+N if killed
// by signal N), or the setup code reported on the error pipe if the program
// could not start.
//
// It runs on the main thread (see init()): the fork copies that thread's
// namespaces, the cgroup namespace unshared by setup included, and its
// security attributes (bounding set, no_new_privs, seccomp filter), set by
// confineInit on that same thread. Once confined, init still forks (clone
// without CLONE_NEW* flags), waits and kills: the filter allows them and it
// keeps CAP_KILL for a program of another uid.
func runInit(errPipe io.Writer, p *program, sys system) int {
	// Subscribe before the fork: a signal that arrives while the program
	// starts must be relayed, not handled by Go's default action (SIGTERM
	// would make init, hence the whole container, exit 2).
	fwd := make(chan os.Signal, 64)
	signal.Notify(fwd, forwardedSignals()...)
	// One pending SIGCHLD is enough: each one triggers a full reaping pass.
	chld := make(chan os.Signal, 1)
	signal.Notify(chld, unix.SIGCHLD)
	// SIGPIPE is caught (never read, never relayed) so that a write of init
	// on a broken stdout/stderr fails with EPIPE instead of killing PID 1.
	// signal.Ignore would be inherited by the program through execve.
	signal.Notify(make(chan os.Signal, 1), unix.SIGPIPE)

	if os.Getpid() != 1 {
		// Not the init of a PID namespace (unit tests): orphans would go
		// to the host's init. As a child subreaper they come to us, like
		// tini -s.
		if err := unix.Prctl(unix.PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0); err != nil {
			return report(errPipe, failf(runtime.ExitSetupFailed, "prctl(PR_SET_CHILD_SUBREAPER): %w", err))
		}
	}

	if err := sys.confineInit(p.cfg); err != nil {
		return report(errPipe, failf(runtime.ExitSetupFailed, "security setup of init: %w", err))
	}
	pid, err := sys.startProgram(p.path, p.cfg, p.user)
	if err != nil {
		// ForkExec returns the errno of the child's failed execve (or of
		// its setgroups/setgid/setuid, which do not fail: confineInit keeps
		// CAP_SETGID and CAP_SETUID).
		return report(errPipe, execError(p.path, err))
	}
	// init itself never execs, so the close-on-exec error pipe would stay
	// open: close it now, EOF tells Resume that the program is running.
	if err := unix.Close(runtime.ErrorFD); err != nil {
		fmt.Fprintf(os.Stderr, "gocker init: close error pipe: %v\n", err)
	}
	return supervise(pid, fwd, chld, hostProcOps())
}

// forkProgram forks and execs the program (path, cfg.Args, cfg.Env) with
// init's stdio and working directory, as cred (nil: init's identity).
// ForkExec forks from the calling thread (with clone, not clone3, which
// the seccomp filter refuses) and returns once execve has succeeded, or
// with its errno.
//
// Like tini, the child leads its own process group. With a TTY that group
// becomes the terminal's foreground group: keys like Ctrl-C then signal the
// program directly, and not init as well (which would relay them twice).
// The child does both before it drops root (setgroups, setgid, setuid),
// right before execve.
func forkProgram(path string, cfg *types.ContainerConfig, cred *syscall.Credential) (int, error) {
	sys := &syscall.SysProcAttr{Setpgid: true, Credential: cred}
	if cfg.TTY {
		sys.Foreground = true // tcsetpgrp on the controlling terminal
		sys.Ctty = 0          // init's stdin: the pty slave (runtime.Start)
	}
	return syscall.ForkExec(path, cfg.Args, &syscall.ProcAttr{
		Env:   cfg.Env, // nil: an empty environment, as with execve
		Files: []uintptr{0, 1, 2},
		Sys:   sys,
	})
}

// procOps are the process system calls of the supervision loop, replaced
// by fakes in unit tests.
type procOps struct {
	// wait reaps one exited child without blocking: wait4(-1, WNOHANG).
	// pid 0 means children remain but none has exited.
	wait func() (pid int, ws syscall.WaitStatus, err error)
	// kill sends sig to pid.
	kill func(pid int, sig syscall.Signal) error
}

func hostProcOps() procOps {
	return procOps{
		wait: func() (int, syscall.WaitStatus, error) {
			var ws syscall.WaitStatus
			pid, err := syscall.Wait4(-1, &ws, syscall.WNOHANG, nil)
			return pid, ws, err
		},
		kill: syscall.Kill,
	}
}

// supervise relays the signals received on fwd to the program (PID program),
// reaps every exited child after each SIGCHLD (on chld), and returns the
// program's exit code once it has been reaped. Other children that are
// still running are left to the kernel: when PID 1 exits, every process of
// its PID namespace is killed.
func supervise(program int, fwd, chld <-chan os.Signal, ops procOps) int {
	for {
		// SIGCHLDs coalesce: reap everything that has exited so far. A
		// child exiting after this pass sends a SIGCHLD that wakes us up.
		if code, done := reapChildren(program, ops); done {
			return code
		}
		select {
		case <-chld:
		case sig := <-fwd:
			s, ok := sig.(syscall.Signal)
			if !ok {
				continue
			}
			// The program cannot have been reaped yet (we return as soon as
			// it is), so its PID cannot have been reused: at worst it is a
			// zombie and the signal is a no-op.
			if err := ops.kill(program, s); err != nil && !errors.Is(err, syscall.ESRCH) {
				fmt.Fprintf(os.Stderr, "gocker init: relay %v to pid %d: %v\n", s, program, err)
			}
		}
	}
}

// reapChildren reaps every exited child. It returns (code, true) when the
// program was among them, with its shell-style exit code.
func reapChildren(program int, ops procOps) (int, bool) {
	for {
		pid, ws, err := ops.wait()
		switch {
		case errors.Is(err, syscall.EINTR):
			continue
		case err != nil:
			// ECHILD: no child left, yet the program was never reaped. Only
			// this loop waits, so this cannot happen; do not spin on it.
			fmt.Fprintf(os.Stderr, "gocker init: wait for pid %d: %v\n", program, err)
			return runtime.ExitSetupFailed, true
		case pid <= 0:
			return 0, false
		case pid == program:
			return runtime.WaitStatusCode(ws), true
		}
		// An orphan re-parented to init: reaped, nothing else to do.
	}
}

// forwardedSignals returns the signals init relays to the program: every
// catchable signal (1 to 64) except
//
//	SIGCHLD           used by init to reap
//	SIGPIPE           only raised by init's own writes (caught, see runInit)
//	SIGURG            Go's goroutine preemption signal
//	SIGPROF           kept by the Go runtime for profiling
//	SIGTTIN, SIGTTOU  job control of init's own terminal I/O
//	32, 33            reserved by the C library and the Go runtime
//
// SIGKILL and SIGSTOP cannot be caught. A fault signal sent with kill(2)
// (kill -SEGV) is relayed like the others; a real fault of init is a Go
// panic, never delivered to os/signal.
func forwardedSignals() []os.Signal {
	var sigs []os.Signal
	for s := syscall.Signal(1); s <= 64; s++ {
		switch s {
		case unix.SIGKILL, unix.SIGSTOP, unix.SIGCHLD, unix.SIGPIPE, unix.SIGURG,
			unix.SIGPROF, unix.SIGTTIN, unix.SIGTTOU, 32, 33:
			continue
		}
		sigs = append(sigs, s)
	}
	return sigs
}

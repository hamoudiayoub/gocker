// Package runtime creates container processes.
//
// Start re-executes /proc/self/exe as "init <id>" inside new namespaces
// (Cloneflags) and, when a cgroup is given, directly inside it (UseCgroupFD).
// The child blocks on fd 3 until Resume writes the go signal; fd 4 is a
// close-on-exec error pipe: EOF after Resume means execve succeeded (or,
// with --init, that init started the program and closed fd 4 itself).
//
// Cgroup namespace: clone(2) roots a new cgroup namespace at the cgroup of
// the *caller* (kernel/cgroup/namespace.c copy_cgroup_ns uses current's
// css_set, and copy_process calls copy_namespaces before cgroup_can_fork /
// cgroup_post_fork move the child into its CLONE_INTO_CGROUP target). So
// with a CgroupDir, CLONE_NEWCGROUP would make the container see paths like
// "0::/../gocker/<id>". Like runc, Start then leaves CLONE_NEWCGROUP out and
// sets UnshareCgroupEnv: init unshares the namespace itself once it runs in
// its cgroup, so the container sees "0::/".
//
// The normal sequence is Start, host-side setup (state.json, network...),
// then exactly one of Resume or Abort, then Wait:
//
//	p, err := runtime.Start(opts)
//	// ... on failure here: p.Abort()
//	if err := p.Resume(); err != nil {
//		var ie *runtime.InitError // errors.As(err, &ie): exit with ie.ExitCode
//	}
//	code, err := p.Wait()
//
// Both ends of the pipe protocol live in this package (see protocol.go):
// internal/initproc uses ReceiveGo and WriteInitError on the child side.
//
// PHASE 1 CONTRACT — owned by the "runtime" track. internal/cli (and the shim
// in phase 2) rely on the exported API below; keep these signatures.
package runtime

import (
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"sync"
	"time"

	"github.com/hamoudiayoub/gocker/internal/types"
)

// InitEnv is set to "1" in the environment of the re-executed init child so
// that initproc.Main refuses to run when invoked by hand.
const InitEnv = "_GOCKER_INIT"

// UnshareCgroupEnv is set to "1" in the environment of the init child when
// it was created directly in its cgroup (StartOptions.CgroupDir) without
// CLONE_NEWCGROUP: initproc must then unshare(CLONE_NEWCGROUP) itself, on
// the thread that later mounts cgroup2 and execs, so that the namespace is
// rooted at the container's cgroup. The container program never sees it.
const UnshareCgroupEnv = "_GOCKER_UNSHARE_CGROUPNS"

// selfExe is gocker's own binary. The init child runs a sealed memfd copy of
// it (see sealedSelf), never this path directly.
const selfExe = "/proc/self/exe"

// abortGrace is how long Abort waits for the child to notice the closed sync
// pipe and exit on its own before killing it.
var abortGrace = 5 * time.Second

// StartOptions describes the container process to create.
type StartOptions struct {
	// Config is the container to start. Config.ID is passed to the child,
	// which reloads the full config from config.json.
	Config *types.ContainerConfig
	// CgroupDir is an O_DIRECTORY handle on the container cgroup. Nil means
	// the child stays in the caller's cgroup (phase 1) and gets its cgroup
	// namespace from clone(CLONE_NEWCGROUP). Set, the child is born in it
	// (clone3 CLONE_INTO_CGROUP) and init unshares its cgroup namespace
	// itself (see the package comment).
	CgroupDir *os.File
	// Stdio of the container. When Config.TTY is true, all three must be the
	// pty slave (*os.File); the child becomes a session leader with it as
	// its controlling terminal.
	//
	// Prefer *os.File values: they are handed to the child as is. Any other
	// io.Reader/io.Writer goes through a pipe and a copying goroutine, and
	// Wait does not return before that copying is finished.
	Stdin  io.Reader
	Stdout io.Writer
	Stderr io.Writer
}

// InitError is returned by Resume when the init child failed before execve.
// The CLI exits with ExitCode, following the shell/Docker convention:
// 127 command not found, 126 command not executable, 125 any other failure.
type InitError struct {
	ExitCode int
	Message  string
}

func (e *InitError) Error() string { return e.Message }

// stage tracks where a Process is in the Start → Resume/Abort protocol.
type stage int

const (
	stageCreated stage = iota // started, blocked on the sync pipe
	stageResumed              // go signal sent (or attempted)
	stageAborted              // sync pipe closed without the go signal
	stageExited               // reaped before Resume or Abort was called
)

// Process is a container init that has been created but is blocked until Resume.
//
// Resume, Abort, Signal and Wait may be called from different goroutines.
type Process struct {
	pid int
	cmd *exec.Cmd

	// Parent ends of the pipes. The child ends (fd 3 and 4 in the child)
	// are closed in the parent right after the fork.
	syncW *os.File // sync pipe, write end: one byte = go
	errR  *os.File // error pipe, read end: EOF without data = execve done

	mu    sync.Mutex
	stage stage

	waitOnce sync.Once
	exitCode int
	waitErr  error
}

// Start creates the child in new PID, mount, UTS, IPC and cgroup namespaces
// (plus a network namespace unless NetworkMode is "host"). It returns once
// the child exists; the child waits for Resume before configuring itself.
// With a CgroupDir the cgroup namespace is created by the child after the
// go signal instead (see the package comment).
//
// The child is always the leader of a new session (setsid). Without TTY it
// has no controlling terminal: it is out of the caller's terminal job
// control, so a terminal Ctrl-C is not delivered to it directly (the
// foreground CLI forwards signals itself, which would otherwise reach the
// container twice) and reading the terminal with `run -i` never raises
// SIGTTIN. With TTY the pty slave (Stdin) becomes its controlling terminal.
//
// Start needs root (CAP_SYS_ADMIN) and only works on Linux.
func Start(opts StartOptions) (*Process, error) { return start(opts, true) }

// Pid returns the host PID of the container's init (later its PID 1).
func (p *Process) Pid() int { return p.pid }

// Resume sends the go signal and waits until the child has either exec'd
// the container program (nil) or reported a setup error (returned).
//
// Every setup failure is returned as an *InitError: either the one reported
// by the child (127, 126 or 125) or, when the child died without reporting
// or the pipes broke, ExitCode 125. After a failed Resume the child has
// already been reaped, so no zombie is left and Wait returns its real exit
// status at once. Resume may be called only once, and not after Abort.
//
// Resume blocks as long as the child is setting up. A child that dies of
// a fatal Go runtime error before reporting (no panic, which is reported)
// closes the pipe like a successful execve: Resume returns nil and Wait
// returns the child's status (2).
func (p *Process) Resume() error {
	p.mu.Lock()
	switch p.stage {
	case stageCreated:
		p.stage = stageResumed
	case stageExited:
		p.mu.Unlock()
		code, _ := p.Wait()
		return &InitError{
			ExitCode: ExitSetupFailed,
			Message:  fmt.Sprintf("container init exited before it was resumed (exit code %d)", code),
		}
	default:
		p.mu.Unlock()
		return errors.New("runtime: Resume called after Resume or Abort")
	}
	p.mu.Unlock()

	werr := SendGo(p.syncW)
	p.syncW.Close()
	if werr != nil {
		// The only reader of the sync pipe is the child: EPIPE means it is
		// already dead, before it could run anything.
		p.errR.Close()
		p.kill()
		code, _ := p.Wait()
		return &InitError{
			ExitCode: ExitSetupFailed,
			Message:  fmt.Sprintf("container init exited before setup (exit code %d): %v", code, werr),
		}
	}

	report, rerr := ReadInitError(p.errR)
	p.errR.Close()
	switch {
	case rerr != nil:
		p.kill()
		p.Wait()
		return &InitError{ExitCode: ExitSetupFailed, Message: rerr.Error()}
	case report != nil:
		// The child exits right after writing its report: reap it now so
		// that it never lingers as a zombie, whatever the caller does next.
		p.Wait()
		return report
	}
	return nil
}

// Abort closes the sync pipe without the go signal, so the child exits
// without running anything, and reaps it.
//
// If the child has not exited after a grace period it is killed. Called
// after Resume, Abort kills the container (SIGKILL) and reaps it. Calling
// Abort again is harmless. The returned error only reports a failure to
// reap; the exit status is available from Wait.
func (p *Process) Abort() error {
	p.mu.Lock()
	st := p.stage
	if st == stageCreated {
		p.stage = stageAborted
	}
	p.mu.Unlock()

	if st != stageCreated {
		p.kill()
		_, err := p.Wait()
		return err
	}

	p.syncW.Close() // the child reads EOF and exits 1
	p.errR.Close()
	done := make(chan struct{})
	go func() {
		p.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(abortGrace):
		p.kill()
		<-done
	}
	_, err := p.Wait()
	return err
}

// Signal sends sig to the container's init.
//
// From the host, a PID-namespace init only receives the signals it has a
// handler for, plus SIGKILL and SIGSTOP. Once the process has been reaped,
// Signal returns an error wrapping os.ErrProcessDone (the PID may already
// belong to another process; no signal is sent).
func (p *Process) Signal(sig os.Signal) error {
	if err := p.cmd.Process.Signal(sig); err != nil {
		return fmt.Errorf("runtime: signal %v to pid %d: %w", sig, p.pid, err)
	}
	return nil
}

// Wait waits for the container's init to exit and returns its exit code
// (128+N when killed by signal N).
//
// The process is reaped exactly once: Wait may be called several times, and
// from several goroutines, and every call returns the same result. The
// error is non-nil only when the status could not be collected (code -1) or
// when copying a non-*os.File stdio stream failed (code still valid); a
// non-zero exit code is not an error. Before Resume or Abort the child is
// blocked on the sync pipe, so Wait only returns if the child is killed.
func (p *Process) Wait() (int, error) {
	p.waitOnce.Do(p.reap)
	return p.exitCode, p.waitErr
}

// reap is the only place that waits for the child.
func (p *Process) reap() {
	err := p.cmd.Wait()

	// A child that died before Resume/Abort: release the pipes now, nobody
	// else will. Resume and Abort own them in every other stage.
	p.mu.Lock()
	if p.stage == stageCreated {
		p.stage = stageExited
		p.syncW.Close()
		p.errR.Close()
	}
	p.mu.Unlock()

	st := p.cmd.ProcessState
	if st == nil {
		p.exitCode = -1
		p.waitErr = fmt.Errorf("runtime: wait for pid %d: %w", p.pid, err)
		return
	}
	p.exitCode = statusCode(st)
	var exitErr *exec.ExitError
	if err != nil && !errors.As(err, &exitErr) {
		p.waitErr = fmt.Errorf("runtime: wait for pid %d: %w", p.pid, err)
	}
}

// kill sends SIGKILL to the child, ignoring "already finished".
func (p *Process) kill() {
	_ = p.cmd.Process.Kill()
}

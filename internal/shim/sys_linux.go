//go:build linux

package shim

import (
	"os"
	"os/exec"
	"os/signal"
	"syscall"

	"golang.org/x/sys/unix"
)

// selfExe is the binary re-executed as the shim.
const selfExe = "/proc/self/exe"

// shimCommand returns the command that starts the shim of id, with report
// as its fd 3. Its stdio stays nil, i.e. /dev/null: the shim must not hold
// the caller's terminal or pipes open.
func shimCommand(id string, report *os.File) (*exec.Cmd, error) {
	cmd := exec.Command(selfExe, "shim", id)
	cmd.Env = shimEnviron(os.Environ())
	cmd.Dir = "/"
	cmd.ExtraFiles = []*os.File{report} // fd 3 (reportFD)
	// Own session: no controlling terminal, out of the caller's job control.
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	return cmd, nil
}

// signalNum returns the signal named name ("SIGQUIT"), or 0 if unknown.
func signalNum(name string) syscall.Signal { return unix.SignalNum(name) }

// openReportFD returns fd 3 marked close-on-exec (the container must not
// inherit it), or nil when it is not open.
func openReportFD() *os.File {
	if _, err := unix.FcntlInt(reportFD, unix.F_GETFD, 0); err != nil {
		return nil
	}
	unix.CloseOnExec(reportFD)
	return os.NewFile(reportFD, "shim-report")
}

// shimSignals sets up the shim's signal handling and returns the channel of
// signals to forward to the container (SIGTERM).
//
// SIGHUP, SIGINT and SIGPIPE are caught and dropped rather than ignored with
// signal.Ignore: SIG_IGN survives fork and execve, so the container program
// would start with them ignored. A caught signal is reset to SIG_DFL in the
// child.
func shimSignals() <-chan os.Signal {
	drop := make(chan os.Signal, 8)
	signal.Notify(drop, syscall.SIGHUP, syscall.SIGINT, syscall.SIGPIPE)
	go func() {
		for range drop {
		}
	}()
	term := make(chan os.Signal, 8)
	signal.Notify(term, syscall.SIGTERM)
	return term
}

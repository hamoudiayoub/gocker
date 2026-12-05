//go:build !linux

package shim

import (
	"errors"
	"os"
	"os/exec"
	"syscall"
)

func shimCommand(id string, report *os.File) (*exec.Cmd, error) {
	return nil, errors.New("shim: containers are only supported on Linux")
}

func openReportFD() *os.File { return nil }

// signalNum knows no signal names outside Linux: stop signals fall back to SIGTERM.
func signalNum(name string) syscall.Signal { return 0 }

func shimSignals() <-chan os.Signal { return nil }

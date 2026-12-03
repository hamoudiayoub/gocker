//go:build !linux

package shim

import (
	"errors"
	"os"
	"os/exec"
)

func shimCommand(id string, report *os.File) (*exec.Cmd, error) {
	return nil, errors.New("shim: containers are only supported on Linux")
}

func openReportFD() *os.File { return nil }

func shimSignals() <-chan os.Signal { return nil }

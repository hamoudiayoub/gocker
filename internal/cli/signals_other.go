//go:build !linux

package cli

import (
	"os"
	"syscall"
)

// forwardedSignals are relayed by `run` to the container (Linux only).
var forwardedSignals = []os.Signal{syscall.SIGINT, syscall.SIGTERM}

// ttyForwardedSignals are relayed by `run -t` (Linux only).
var ttyForwardedSignals = forwardedSignals

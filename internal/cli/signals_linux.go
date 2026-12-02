package cli

import (
	"os"
	"syscall"
)

// forwardedSignals are relayed by `run` to the container while it runs.
var forwardedSignals = []os.Signal{
	syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP, syscall.SIGQUIT,
	syscall.SIGUSR1, syscall.SIGUSR2, syscall.SIGWINCH,
}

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

// ttyForwardedSignals are relayed by `run -t`: SIGWINCH is left out, since
// the pty follows the user's terminal size instead (internal/tty.Proxy)
// and the kernel then signals the program itself.
var ttyForwardedSignals = []os.Signal{
	syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP, syscall.SIGQUIT,
	syscall.SIGUSR1, syscall.SIGUSR2,
}

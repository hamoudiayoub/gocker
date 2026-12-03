//go:build !linux

package cli

import "io"

// isTerminal reports whether w is a terminal (Linux only).
func isTerminal(io.Writer) bool { return false }

//go:build !linux

package tty

import (
	"errors"
	"os"
)

func open() (*Pair, error) {
	return nil, errors.New("tty: pseudo-terminals are only supported on Linux")
}

func isTerminal(*os.File) bool { return false }

func makeRaw(*os.File) (func(), error) { return func() {}, nil }

func copySize(_, _ *os.File) error { return nil }

func watchResize(_, _ *os.File) func() { return func() {} }

func isEIO(error) bool { return false }

func eofChar(*os.File) byte { return 4 }

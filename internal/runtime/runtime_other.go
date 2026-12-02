//go:build !linux

package runtime

import (
	"errors"
	"os"
)

func start(opts StartOptions, namespaces bool) (*Process, error) {
	return nil, errors.New("runtime: containers are only supported on Linux")
}

func statusCode(st *os.ProcessState) int { return st.ExitCode() }

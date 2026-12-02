//go:build !linux

package lock

import "errors"

// Lock is an exclusive flock held on a file (Linux only).
type Lock struct{}

// Acquire is only supported on Linux.
func Acquire(path string) (*Lock, error) {
	return nil, errors.New("lock: only supported on Linux")
}

// Release is a no-op outside Linux.
func (l *Lock) Release() error { return nil }

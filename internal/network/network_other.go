//go:build !linux

package network

import (
	"errors"

	"github.com/hamoudiayoub/gocker/internal/types"
)

var errUnsupported = errors.New("network: only supported on Linux")

// Setup is only supported on Linux.
func (m *Manager) Setup() error { return errUnsupported }

// Attach is only supported on Linux.
func (m *Manager) Attach(id string, pid int) (*types.NetworkAttachment, error) {
	return nil, errUnsupported
}

// Detach is only supported on Linux.
func (m *Manager) Detach(id string) error { return errUnsupported }

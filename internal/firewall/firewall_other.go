//go:build !linux

package firewall

import (
	"errors"

	"github.com/hamoudiayoub/gocker/internal/types"
)

var errUnsupported = errors.New("firewall: only supported on Linux")

func (m *Manager) setup() error { return errUnsupported }

func (m *Manager) publish(id, containerIP string, ports []types.PortMapping) error {
	return errUnsupported
}

func (m *Manager) unpublish(id string) error { return errUnsupported }

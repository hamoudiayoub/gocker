//go:build !linux

package cgroups

import (
	"errors"
	"os"

	"github.com/hamoudiayoub/gocker/internal/types"
)

var errUnsupported = errors.New("cgroups: only supported on Linux")

func (m *Manager) setup() error                              { return errUnsupported }
func (m *Manager) create(id string, r types.Resources) error { return errUnsupported }
func (m *Manager) open(id string) (*os.File, error)          { return nil, errUnsupported }
func (m *Manager) stats(id string) (*types.Stats, error)     { return nil, errUnsupported }
func (m *Manager) killCgroup(id string) error                { return errUnsupported }
func (m *Manager) destroy(id string) error                   { return errUnsupported }

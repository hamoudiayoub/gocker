//go:build !linux

package security

import (
	"errors"

	"github.com/hamoudiayoub/gocker/internal/types"
	"github.com/hamoudiayoub/gocker/internal/user"
)

var errNotLinux = errors.New("security: containers are only supported on Linux")

func finalize(cfg *types.ContainerConfig, u user.User) error { return errNotLinux }

func finalizeInit(cfg *types.ContainerConfig) error { return errNotLinux }

// probeLastCap assumes every named capability.
func probeLastCap() int { return maxNamedCap }

//go:build !linux

package rootfs

import (
	"errors"

	"gocker/internal/types"
)

func setup(cfg *types.ContainerConfig, rootfsPath string) error {
	return errors.New("rootfs setup: only supported on Linux")
}

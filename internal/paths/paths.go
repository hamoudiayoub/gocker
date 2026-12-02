// Package paths centralises every location Gocker uses on the host.
//
// The state root defaults to /var/lib/gocker and can be moved with the
// GOCKER_ROOT environment variable (tests point it at a temp dir).
package paths

import (
	"os"
	"path/filepath"
)

const (
	// DefaultRoot is the state directory when GOCKER_ROOT is not set.
	DefaultRoot = "/var/lib/gocker"
	// CgroupRoot is the parent cgroup of every container (phase 2).
	CgroupRoot = "/sys/fs/cgroup/gocker"
	// BridgeName is the host bridge (phase 4).
	BridgeName = "gocker0"
	// Subnet and Gateway of the bridge network (phase 4).
	Subnet  = "10.88.0.0/16"
	Gateway = "10.88.0.1"
)

// Root returns the state directory.
func Root() string {
	if r := os.Getenv("GOCKER_ROOT"); r != "" {
		return r
	}
	return DefaultRoot
}

// ContainersDir is <root>/containers.
func ContainersDir() string { return filepath.Join(Root(), "containers") }

// ContainerDir is <root>/containers/<id>.
func ContainerDir(id string) string { return filepath.Join(ContainersDir(), id) }

// ContainerConfig is <root>/containers/<id>/config.json.
func ContainerConfig(id string) string { return filepath.Join(ContainerDir(id), "config.json") }

// ContainerState is <root>/containers/<id>/state.json.
func ContainerState(id string) string { return filepath.Join(ContainerDir(id), "state.json") }

// ContainerLock is <root>/containers/<id>/lock, the flock guarding state.json.
func ContainerLock(id string) string { return filepath.Join(ContainerDir(id), "lock") }

// ContainerLog is <root>/containers/<id>/container.log (phase 2).
func ContainerLog(id string) string { return filepath.Join(ContainerDir(id), "container.log") }

// ContainerMerged is the OverlayFS mount point of a container (phase 3).
func ContainerMerged(id string) string { return filepath.Join(ContainerDir(id), "merged") }

// ImagesDir is <root>/images (phase 3).
func ImagesDir() string { return filepath.Join(Root(), "images") }

// BlobsDir is <root>/blobs/sha256 (phase 3).
func BlobsDir() string { return filepath.Join(Root(), "blobs", "sha256") }

// LayersDir is <root>/layers/sha256 (phase 3).
func LayersDir() string { return filepath.Join(Root(), "layers", "sha256") }

// NetworkDir is <root>/network (phase 4).
func NetworkDir() string { return filepath.Join(Root(), "network") }

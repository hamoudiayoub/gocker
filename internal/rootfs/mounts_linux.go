package rootfs

import (
	"errors"

	"golang.org/x/sys/unix"
)

// mountSpec is one filesystem mounted inside the new root before pivot_root.
type mountSpec struct {
	source string
	dest   string // absolute path inside the container
	fstype string
	flags  uintptr
	data   string
}

// The standard container mounts (same flags and options as Docker/runc).
var (
	procMount = mountSpec{
		source: "proc",
		dest:   "/proc",
		fstype: "proc",
		flags:  unix.MS_NOSUID | unix.MS_NODEV | unix.MS_NOEXEC,
	}
	// /dev must allow device nodes: no MS_NODEV.
	devMount = mountSpec{
		source: "tmpfs",
		dest:   "/dev",
		fstype: "tmpfs",
		flags:  unix.MS_NOSUID | unix.MS_STRICTATIME,
		data:   mountData("mode=755", "size="+tmpfsSize),
	}
	devptsMount = mountSpec{
		source: "devpts",
		dest:   "/dev/pts",
		fstype: "devpts",
		flags:  unix.MS_NOSUID | unix.MS_NOEXEC,
		data:   mountData("newinstance", "ptmxmode=0666", "mode=0620", "gid=5"),
	}
	shmMount = mountSpec{
		source: "shm",
		dest:   "/dev/shm",
		fstype: "tmpfs",
		flags:  unix.MS_NOSUID | unix.MS_NODEV | unix.MS_NOEXEC,
		data:   mountData("mode=1777", "size="+tmpfsSize),
	}
	sysMount = mountSpec{
		source: "sysfs",
		dest:   "/sys",
		fstype: "sysfs",
		flags:  unix.MS_RDONLY | unix.MS_NOSUID | unix.MS_NODEV | unix.MS_NOEXEC,
	}
	// cgroupMount shows the container its own cgroup (memory.max, cpu.max,
	// pids.max...), read-only. The kernel roots a cgroup2 mount at the root
	// of the *mounting thread's* cgroup namespace (cgroup_init_fs_context
	// takes current->nsproxy->cgroup_ns), so it must be mounted from the
	// thread that owns the container's cgroup namespace.
	cgroupMount = mountSpec{
		source: "cgroup2",
		dest:   "/sys/fs/cgroup",
		fstype: "cgroup2",
		flags:  unix.MS_RDONLY | unix.MS_NOSUID | unix.MS_NODEV | unix.MS_NOEXEC,
	}
)

// roRemountFlags are applied to every mount of a read-only recursive bind
// (host /sys fallback). MS_REMOUNT|MS_BIND only changes per-mount flags, so
// the host's own mounts are not affected.
const roRemountFlags = unix.MS_BIND | unix.MS_REMOUNT | unix.MS_RDONLY |
	unix.MS_NOSUID | unix.MS_NODEV | unix.MS_NOEXEC

// isMknodDenied reports whether a mknod error means "not allowed to create
// device nodes here" (user namespace, device cgroup), in which case the host
// node is bind-mounted instead.
func isMknodDenied(err error) bool {
	return errors.Is(err, unix.EPERM)
}

package rootfs

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"

	"github.com/hamoudiayoub/gocker/internal/paths"
	"github.com/hamoudiayoub/gocker/internal/types"
)

func setup(cfg *types.ContainerConfig, rootfsPath string) error {
	root, err := validateRootfsPath(rootfsPath)
	if err != nil {
		return err
	}

	// 1. Nothing mounted from now on may propagate to the host: with the
	// usual shared "/" (systemd), forgetting this pollutes the host's mounts.
	if err := unix.Mount("", "/", "", unix.MS_REC|unix.MS_PRIVATE, ""); err != nil {
		return fmt.Errorf("make / private (MS_REC|MS_PRIVATE): %w", err)
	}

	// 2. pivot_root requires the new root to be a mount point.
	if err := unix.Mount(root, root, "", unix.MS_BIND|unix.MS_REC, ""); err != nil {
		return fmt.Errorf("bind-mount rootfs %s on itself: %w", root, err)
	}

	// 3. Mounts inside the new root, while host paths are still reachable.
	if _, err := mountInRoot(root, procMount); err != nil {
		return err
	}
	if err := mountDev(root); err != nil {
		return err
	}
	if err := mountSys(root, cfg.NetworkMode); err != nil {
		return err
	}
	if err := mountCgroup(root); err != nil {
		return err
	}
	if err := mountEtcFiles(root, cfg); err != nil {
		return err
	}
	if err := mountVolumes(root, cfg); err != nil {
		return err
	}
	// Last, so that no volume can uncover a masked or read-only path.
	if err := maskPaths(root); err != nil {
		return err
	}

	// 4. Switch roots and get rid of the old one.
	return pivotRoot(root)
}

// mountInRoot creates the mount point of m inside root and mounts m on it.
// It returns the host path of the mount point.
func mountInRoot(root string, m mountSpec) (string, error) {
	target, err := mkdirInRoot(root, m.dest, 0o755)
	if err != nil {
		return "", fmt.Errorf("mount %s: %w", m.dest, err)
	}
	if err := unix.Mount(m.source, target, m.fstype, m.flags, m.data); err != nil {
		return "", fmt.Errorf("mount %s (%s, %q) on %s: %w", m.dest, m.fstype, m.data, target, err)
	}
	return target, nil
}

// mountDev mounts a tmpfs on /dev and populates it: device nodes, standard
// symlinks, /dev/pts (private devpts instance) and /dev/shm.
func mountDev(root string) error {
	if _, err := mountInRoot(root, devMount); err != nil {
		return err
	}
	for _, d := range defaultDevices {
		if err := createDevice(root, d); err != nil {
			return err
		}
	}
	for _, l := range defaultDevSymlinks {
		p, err := securePath(root, "/dev/"+l.name)
		if err != nil {
			return fmt.Errorf("symlink /dev/%s: %w", l.name, err)
		}
		if err := os.Symlink(l.target, p); err != nil {
			return fmt.Errorf("symlink /dev/%s -> %s: %w", l.name, l.target, err)
		}
	}
	if _, err := mountInRoot(root, devptsMount); err != nil {
		return err
	}
	if _, err := mountInRoot(root, shmMount); err != nil {
		return err
	}
	return nil
}

// createDevice creates the character device d in the container's /dev. When
// mknod is not allowed (EPERM), it bind-mounts the host's node instead,
// which is still reachable because pivot_root has not happened yet.
func createDevice(root string, d device) error {
	dest := "/dev/" + d.name
	p, err := securePath(root, dest)
	if err != nil {
		return fmt.Errorf("device %s: %w", dest, err)
	}
	perm := uint32(d.perm.Perm())
	err = unix.Mknod(p, unix.S_IFCHR|perm, int(unix.Mkdev(d.major, d.minor)))
	if err == nil {
		// mknod is subject to the umask: set the mode explicitly.
		if err := unix.Chmod(p, perm); err != nil {
			return fmt.Errorf("chmod device %s to %o: %w", p, perm, err)
		}
		return nil
	}
	if !isMknodDenied(err) {
		return fmt.Errorf("mknod %s (%d:%d): %w", p, d.major, d.minor, err)
	}
	target, ferr := fileInRoot(root, dest)
	if ferr != nil {
		return fmt.Errorf("mknod %s: %v; bind fallback: %w", p, err, ferr)
	}
	if berr := unix.Mount(dest, target, "", unix.MS_BIND, ""); berr != nil {
		return fmt.Errorf("mknod %s: %v; bind-mount host %s: %w", p, err, dest, berr)
	}
	return nil
}

// mountSys mounts a read-only sysfs on /sys. With the host network
// namespace the kernel may refuse a new sysfs instance; the host's /sys is
// then bind-mounted recursively and every mount of it remounted read-only.
func mountSys(root, networkMode string) error {
	target, err := mkdirInRoot(root, sysMount.dest, 0o755)
	if err != nil {
		return fmt.Errorf("mount /sys: %w", err)
	}
	err = unix.Mount(sysMount.source, target, sysMount.fstype, sysMount.flags, sysMount.data)
	if err == nil {
		return nil
	}
	if networkMode != types.NetworkHost {
		return fmt.Errorf("mount /sys (sysfs, read-only) on %s: %w", target, err)
	}
	if berr := bindReadOnly("/sys", target); berr != nil {
		return fmt.Errorf("mount /sys (sysfs) on %s: %v; host /sys fallback: %w", target, err, berr)
	}
	return nil
}

// mountCgroup mounts cgroup2 read-only on /sys/fs/cgroup, over the empty
// directory sysfs provides (or over the host's cgroup mount in the host /sys
// fallback). The calling thread must be in the container's cgroup namespace:
// the mount then shows the container's cgroup as its root.
//
// A failure is fatal (exit 125), like for /proc and /sys, and like runc: a
// kernel with cgroup namespaces (4.6+) always has cgroup2 (4.5+), and init
// runs as real root in the initial user namespace, so the mount only fails
// on a broken system. Silently leaving /sys/fs/cgroup empty would mislead
// programs that size themselves from memory.max or cpu.max (JVM, Go's
// GOMAXPROCS). Rootless mode (phase 7) will need runc's fallback: on
// EPERM/EBUSY, bind-mount the container's cgroup directory instead.
func mountCgroup(root string) error {
	_, err := mountInRoot(root, cgroupMount)
	return err
}

// bindReadOnly bind-mounts src recursively on target, then remounts target
// and every submount read-only (a remount only applies to one mount).
func bindReadOnly(src, target string) error {
	if err := unix.Mount(src, target, "", unix.MS_BIND|unix.MS_REC, ""); err != nil {
		return fmt.Errorf("rbind %s on %s: %w", src, target, err)
	}
	f, err := os.Open("/proc/self/mountinfo")
	if err != nil {
		return fmt.Errorf("list submounts of %s: %w", target, err)
	}
	mounts, err := submountsUnder(f, target)
	f.Close()
	if err != nil {
		return fmt.Errorf("list submounts of %s: %w", target, err)
	}
	if len(mounts) == 0 {
		return fmt.Errorf("rbind %s on %s: mount not found in mountinfo", src, target)
	}
	for _, mp := range mounts {
		if err := unix.Mount("", mp, "", roRemountFlags, ""); err != nil {
			return fmt.Errorf("remount %s read-only: %w", mp, err)
		}
	}
	return nil
}

// pivotRoot makes root the new "/" of the mount namespace: pivot_root(root,
// root/.oldroot), chdir("/"), then detaches and removes /.oldroot.
//
// Several containers may share one --rootfs directory, and the .oldroot
// directory lives on that shared filesystem: a concurrent container can
// remove it at any time. Removing it from another mount namespace makes the
// kernel lazily detach whatever we mounted there, so ENOENT/EINVAL after a
// successful pivot_root mean the old root is already gone. The final rmdir
// is the safety net: it fails with EBUSY if the old root is still mounted.
func pivotRoot(root string) error {
	put := filepath.Join(root, oldRootName)
	var err error
	for attempt := 0; attempt < 3; attempt++ {
		if err = mkdirOldRoot(put); err != nil {
			return err
		}
		// ENOENT: a concurrent container removed put after our mkdir; retry.
		if err = unix.PivotRoot(root, put); !errors.Is(err, unix.ENOENT) {
			break
		}
	}
	if err != nil {
		return fmt.Errorf("pivot_root %s %s: %w", root, put, err)
	}
	if err := unix.Chdir("/"); err != nil {
		return fmt.Errorf("chdir / after pivot_root: %w", err)
	}
	old := "/" + oldRootName
	if err := unix.Unmount(old, unix.MNT_DETACH); err != nil &&
		!errors.Is(err, unix.ENOENT) && !errors.Is(err, unix.EINVAL) {
		return fmt.Errorf("detach old root %s: %w", old, err)
	}
	if err := unix.Rmdir(old); err != nil && !errors.Is(err, unix.ENOENT) {
		return fmt.Errorf("remove old root mount point %s: %w", old, err)
	}
	return nil
}

// mkdirOldRoot creates the pivot_root put_old directory (mode 0700). An
// existing real directory is reused: left by a crashed container, or in use
// by a concurrent one sharing the rootfs.
func mkdirOldRoot(p string) error {
	err := unix.Mkdir(p, 0o700)
	if err == nil {
		return nil
	}
	if !errors.Is(err, unix.EEXIST) {
		return fmt.Errorf("create old root mount point %s: %w", p, err)
	}
	fi, lerr := os.Lstat(p)
	if lerr != nil {
		return fmt.Errorf("stat old root mount point %s: %w", p, lerr)
	}
	if !fi.IsDir() {
		return fmt.Errorf("old root mount point %s exists and is not a directory", p)
	}
	return nil
}

// mountEtcFiles bind-mounts, read-write, the hosts, hostname and
// resolv.conf files the shim wrote into the container directory on
// /etc/hosts, /etc/hostname and /etc/resolv.conf, before pivot_root while
// the container directory is reachable. Each target is created in the root
// if missing (an empty file, through securejoin like every mount target).
// A file missing from the container directory is skipped. Writes from the
// container go to its own copy, never to the host's /etc or to the root
// (shared by every container of a --rootfs directory or an image).
func mountEtcFiles(root string, cfg *types.ContainerConfig) error {
	if cfg.ID == "" {
		return nil
	}
	mounts, err := etcFileMounts(paths.ContainerDir(cfg.ID))
	if err != nil {
		return fmt.Errorf("mount /etc files: %w", err)
	}
	for _, m := range mounts {
		target, err := fileInRoot(root, m.dest)
		if err != nil {
			return fmt.Errorf("mount %s: %w", m.dest, err)
		}
		if err := unix.Mount(m.source, target, "", unix.MS_BIND, ""); err != nil {
			return fmt.Errorf("bind-mount %s on %s (%s): %w", m.source, m.dest, target, err)
		}
	}
	return nil
}

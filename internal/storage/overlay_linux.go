package storage

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"time"

	"golang.org/x/sys/unix"
)

// prepareRootfs creates upper, work and merged for container id and mounts
// the overlay of lowers (absolute layer paths, top first) on merged.
func (s *Store) prepareRootfs(id string, lowers []string) (string, error) {
	dir := s.containerDir(id)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", fmt.Errorf("create container directory %s: %w", dir, err)
	}
	cdir, err := s.realContainerDir(id)
	if err != nil {
		return "", fmt.Errorf("resolve %s: %w", dir, err)
	}
	upper := filepath.Join(cdir, "upper")
	work := filepath.Join(cdir, "work")
	merged := filepath.Join(cdir, "merged")

	points, err := readMountPoints()
	if err != nil {
		return "", err
	}
	for _, p := range points {
		if p == merged {
			return "", fmt.Errorf("prepare rootfs of %s: %s is already mounted", id, merged)
		}
	}
	if err := makeUpper(upper, lowers[0]); err != nil {
		return "", err
	}
	if err := mkdirIfMissing(work, 0o700); err != nil {
		return "", err
	}
	if err := mkdirIfMissing(merged, 0o755); err != nil {
		return "", err
	}
	if err := mountOverlay(lowers, upper, work, merged); err != nil {
		return "", fmt.Errorf("mount overlay of %d layers on %s: %w", len(lowers), merged, err)
	}
	return merged, nil
}

// makeUpper creates the upper directory, the container's "/", with the mode
// and owner of the top layer's root. An existing one (a restarted
// container) is kept as is.
func makeUpper(upper, top string) error {
	err := unix.Mkdir(upper, 0o700)
	if errors.Is(err, unix.EEXIST) {
		return checkDir(upper)
	}
	if err != nil {
		return fmt.Errorf("mkdir %s: %w", upper, err)
	}
	var st unix.Stat_t
	if err := unix.Lstat(top, &st); err != nil {
		return fmt.Errorf("stat layer %s: %w", top, err)
	}
	if err := unix.Lchown(upper, int(st.Uid), int(st.Gid)); err != nil {
		return fmt.Errorf("chown %s: %w", upper, err)
	}
	if err := unix.Chmod(upper, st.Mode&0o7777); err != nil {
		return fmt.Errorf("chmod %s: %w", upper, err)
	}
	return nil
}

// mkdirIfMissing creates directory p with exactly mode perm, or checks that
// the existing p is a directory (not a symlink, which mount would follow).
func mkdirIfMissing(p string, perm uint32) error {
	err := unix.Mkdir(p, perm)
	if errors.Is(err, unix.EEXIST) {
		return checkDir(p)
	}
	if err != nil {
		return fmt.Errorf("mkdir %s: %w", p, err)
	}
	if err := unix.Chmod(p, perm); err != nil {
		return fmt.Errorf("chmod %s: %w", p, err)
	}
	return nil
}

func checkDir(p string) error {
	fi, err := os.Lstat(p)
	if err != nil {
		return err
	}
	if !fi.IsDir() {
		return fmt.Errorf("%s exists and is not a directory", p)
	}
	return nil
}

// mountOverlay mounts overlay on merged, naming the directories by path when
// the options fit in a page and by descriptor otherwise (package comment).
func mountOverlay(lowers []string, upper, work, merged string) error {
	extra := overlayExtraOptions()
	if data, ok := absoluteOverlayData(extra, lowers, upper, work); ok {
		if err := unix.Mount("overlay", merged, "overlay", 0, data); err != nil {
			return fmt.Errorf("mount: %w", err)
		}
		return nil
	}
	return mountOverlayByFD(extra, lowers, upper, work, merged)
}

// overlayExtraOptions returns "index=off" when the kernel has the option
// (like Docker: the inodes index ties a lower layer to one upper, which does
// not suit lower layers shared by many containers).
func overlayExtraOptions() []string {
	if _, err := os.Stat("/sys/module/overlay/parameters/index"); err == nil {
		return []string{"index=off"}
	}
	return nil
}

// mountOverlayByFD opens every directory with O_PATH and mounts from a
// thread whose working directory, private to it, is /proc/self/fd, so that
// each directory is named by its descriptor number in the options.
func mountOverlayByFD(extra, lowers []string, upper, work, merged string) error {
	var fds []int
	defer func() {
		for _, fd := range fds {
			unix.Close(fd)
		}
	}()
	open := func(p string) (int, error) {
		fd, err := unix.Open(p, unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
		if err != nil {
			return -1, fmt.Errorf("open %s: %w", p, err)
		}
		fds = append(fds, fd)
		return fd, nil
	}
	lowerFDs := make([]int, len(lowers))
	for i, l := range lowers {
		fd, err := open(l)
		if err != nil {
			return err
		}
		lowerFDs[i] = fd
	}
	upperFD, err := open(upper)
	if err != nil {
		return err
	}
	workFD, err := open(work)
	if err != nil {
		return err
	}
	data := fdOverlayData(extra, lowerFDs, upperFD, workFD)
	if !fitsMountData(data) {
		return fmt.Errorf("overlay options are %d bytes, more than mount(2) accepts", len(data))
	}
	target, err := filepath.Abs(merged)
	if err != nil {
		return err
	}

	return inFDDir(func() error {
		if err := unix.Mount("overlay", target, "overlay", 0, data); err != nil {
			return fmt.Errorf("mount (directories by descriptor): %w", err)
		}
		return nil
	})
}

// inFDDir runs fn on a dedicated OS thread whose working directory, private
// to that thread (unshare(CLONE_FS)), is /proc/self/fd: relative names there
// are descriptor numbers. The rest of the process keeps its own directory.
func inFDDir(fn func() error) error {
	errc := make(chan error, 1)
	go func() {
		runtime.LockOSThread()
		// Once its working directory is private the thread must not run
		// anything else: the goroutine exits still locked, and the Go
		// runtime then terminates the thread.
		if err := unix.Unshare(unix.CLONE_FS); err != nil {
			runtime.UnlockOSThread()
			errc <- fmt.Errorf("unshare(CLONE_FS): %w", err)
			return
		}
		if err := unix.Chdir("/proc/self/fd"); err != nil {
			errc <- fmt.Errorf("chdir /proc/self/fd: %w", err)
			return
		}
		errc <- fn()
	}()
	return <-errc
}

// realContainerDir returns the directory of container id absolute and with
// symlinks resolved, as mountinfo shows paths.
func (s *Store) realContainerDir(id string) (string, error) {
	abs, err := filepath.Abs(s.containerDir(id))
	if err != nil {
		return "", err
	}
	return filepath.EvalSymlinks(abs)
}

// unmountRootfs unmounts merged and anything below it.
func (s *Store) unmountRootfs(id string) error {
	cdir, err := s.realContainerDir(id)
	if errors.Is(err, fs.ErrNotExist) {
		return nil // nothing can be mounted there
	}
	if err != nil {
		return fmt.Errorf("resolve %s: %w", s.containerDir(id), err)
	}
	return unmountTree(filepath.Join(cdir, "merged"))
}

// unmountTree unmounts every mount on or below target, deepest and most
// recent first, until mountinfo lists none.
func unmountTree(target string) error {
	// mountinfo and umount2 must see the same mount namespace.
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	for range 16 {
		points, err := readMountPoints()
		if err != nil {
			return err
		}
		below := mountsAtOrBelow(points, target)
		if len(below) == 0 {
			return nil
		}
		for _, p := range below {
			if err := unmount(p); err != nil {
				return err
			}
		}
	}
	return fmt.Errorf("%s is still mounted", target)
}

// unmount unmounts p, retrying a busy mount briefly before detaching it
// (MNT_DETACH: gone from the namespace now, freed once no longer used).
func unmount(p string) error {
	for range 5 {
		err := unix.Unmount(p, 0)
		switch {
		case err == nil, errors.Is(err, unix.EINVAL), errors.Is(err, unix.ENOENT):
			return nil // EINVAL: not a mount point (any more)
		case errors.Is(err, unix.EBUSY):
			time.Sleep(50 * time.Millisecond)
		default:
			return fmt.Errorf("unmount %s: %w", p, err)
		}
	}
	if err := unix.Unmount(p, unix.MNT_DETACH); err != nil && !errors.Is(err, unix.EINVAL) {
		return fmt.Errorf("unmount (detach) %s: %w", p, err)
	}
	return nil
}

// removeRootfs unmounts the overlay of id, then deletes merged, upper and
// work, refusing to delete anything that still has a mount on or below it.
func (s *Store) removeRootfs(id string) error {
	if err := s.unmountRootfs(id); err != nil {
		return err
	}
	cdir, err := s.realContainerDir(id)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("resolve %s: %w", s.containerDir(id), err)
	}
	points, err := readMountPoints()
	if err != nil {
		return err
	}
	for _, name := range []string{"merged", "upper", "work"} {
		p := filepath.Join(cdir, name)
		if m := mountsAtOrBelow(points, p); len(m) > 0 {
			return fmt.Errorf("not removing %s: %s is still mounted", p, m[0])
		}
		if err := removeAll(p); err != nil {
			return err
		}
	}
	return nil
}

// readMountPoints returns the mount points of the calling thread's mount
// namespace.
func readMountPoints() ([]string, error) {
	f, err := os.Open("/proc/thread-self/mountinfo")
	if errors.Is(err, fs.ErrNotExist) {
		f, err = os.Open("/proc/self/mountinfo") // Linux < 3.17
	}
	if err != nil {
		return nil, fmt.Errorf("open mountinfo: %w", err)
	}
	defer f.Close()
	return parseMountPoints(f)
}

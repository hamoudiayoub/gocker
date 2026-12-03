// Package rootfs builds the container's filesystem view from inside its
// mount namespace: private propagation, pivot_root, /proc, /dev, /sys.
//
// Setup is called by the init child (internal/initproc) after the go signal,
// as root, already in its own mount namespace. It runs, in order:
//
//  1. mount("", "/", MS_REC|MS_PRIVATE): nothing propagates to the host;
//  2. bind-mount the new root on itself, so that pivot_root accepts it;
//  3. mount /proc, /dev (tmpfs, device nodes, symlinks, /dev/pts, /dev/shm),
//     a read-only /sys and a read-only cgroup2 on /sys/fs/cgroup inside the
//     new root, while host paths are still reachable for the fallbacks (host
//     device nodes, host /sys);
//  4. pivot_root(root, root/.oldroot), chdir("/"), detach and remove the
//     old root.
//
// The cgroup2 mount is rooted at the root of the calling thread's cgroup
// namespace: Setup must run on the thread that owns the container's cgroup
// namespace (initproc locks its main goroutine to the main thread and
// unshares the namespace there). Failing to mount it is fatal (see
// mountCgroup).
//
// Every mount point is resolved with filepath-securejoin: symlinks inside
// the rootfs are followed as if the rootfs were "/", so a hostile rootfs
// cannot make Gocker create or mount anything outside of it.
//
// PHASE 1 CONTRACT — owned by the "rootfs" track. internal/initproc calls Setup.
package rootfs

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	securejoin "github.com/cyphar/filepath-securejoin"

	"github.com/hamoudiayoub/gocker/internal/types"
)

// Setup must be called by the init child, already in its own mount
// namespace, with rootfsPath the directory that becomes "/". On return the
// process is chrooted via pivot_root into rootfsPath with cwd "/", /proc,
// /dev (+ /dev/pts, /dev/shm), a read-only /sys and a read-only cgroup2 on
// /sys/fs/cgroup mounted, and the old root detached and removed. Nothing
// propagates to the host. Call it on the thread that owns the container's
// cgroup namespace.
func Setup(cfg *types.ContainerConfig, rootfsPath string) error {
	if cfg == nil {
		return errors.New("rootfs setup: nil container config")
	}
	return setup(cfg, rootfsPath)
}

// oldRootName is the directory, created in the new root, on which
// pivot_root puts the old root before it is detached and removed.
const oldRootName = ".oldroot"

// tmpfsSize caps the /dev and /dev/shm tmpfs instances (Docker's default).
const tmpfsSize = "65536k"

// device is a character device node created in the container's /dev.
type device struct {
	name         string // file name under /dev
	major, minor uint32
	perm         os.FileMode
}

// defaultDevices are the nodes every container gets (same set as Docker/runc).
var defaultDevices = []device{
	{name: "null", major: 1, minor: 3, perm: 0o666},
	{name: "zero", major: 1, minor: 5, perm: 0o666},
	{name: "full", major: 1, minor: 7, perm: 0o666},
	{name: "random", major: 1, minor: 8, perm: 0o666},
	{name: "urandom", major: 1, minor: 9, perm: 0o666},
	{name: "tty", major: 5, minor: 0, perm: 0o666},
}

// devSymlink is a symbolic link created in the container's /dev.
type devSymlink struct {
	name   string // file name under /dev
	target string // link content
}

// defaultDevSymlinks are the standard /dev links. /dev/core → /proc/kcore is
// deliberately absent: it would expose kernel memory.
var defaultDevSymlinks = []devSymlink{
	{name: "fd", target: "/proc/self/fd"},
	{name: "stdin", target: "/proc/self/fd/0"},
	{name: "stdout", target: "/proc/self/fd/1"},
	{name: "stderr", target: "/proc/self/fd/2"},
	{name: "ptmx", target: "pts/ptmx"},
}

// mountData joins filesystem-specific mount options ("mode=755",
// "size=65536k") into the data string passed to mount(2), skipping empty ones.
func mountData(opts ...string) string {
	kept := make([]string, 0, len(opts))
	for _, o := range opts {
		if o != "" {
			kept = append(kept, o)
		}
	}
	return strings.Join(kept, ",")
}

// validateRootfsPath checks that p is an absolute path to an existing
// directory other than "/" and returns it with symlinks resolved, so that
// the paths later handed to mount(2), pivot_root(2) and securejoin are
// canonical.
func validateRootfsPath(p string) (string, error) {
	if p == "" {
		return "", errors.New("rootfs path is empty")
	}
	if !filepath.IsAbs(p) {
		return "", fmt.Errorf("rootfs path %q is not absolute", p)
	}
	resolved, err := filepath.EvalSymlinks(p)
	if err != nil {
		return "", fmt.Errorf("resolve rootfs path %s: %w", p, err)
	}
	fi, err := os.Stat(resolved)
	if err != nil {
		return "", fmt.Errorf("stat rootfs path %s: %w", resolved, err)
	}
	if !fi.IsDir() {
		return "", fmt.Errorf("rootfs path %s is not a directory", p)
	}
	if resolved == string(filepath.Separator) {
		return "", fmt.Errorf("rootfs path %s resolves to the host root", p)
	}
	return resolved, nil
}

// securePath resolves dest, an absolute path inside the container, to a host
// path under root. Symlinks are followed as if root were "/", so the result
// never leaves root. dest must not resolve to root itself: mounting there
// would hide the whole rootfs.
func securePath(root, dest string) (string, error) {
	p, err := securejoin.SecureJoin(root, dest)
	if err != nil {
		return "", fmt.Errorf("resolve %s inside rootfs %s: %w", dest, root, err)
	}
	if p == filepath.Clean(root) {
		return "", fmt.Errorf("%s resolves to the rootfs %s itself", dest, root)
	}
	return p, nil
}

// mkdirInRoot creates the directory dest (an absolute container path) and
// its parents inside root, and returns its host path.
func mkdirInRoot(root, dest string, perm os.FileMode) (string, error) {
	p, err := securePath(root, dest)
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(p, perm); err != nil {
		return "", fmt.Errorf("create directory %s for %s: %w", p, dest, err)
	}
	return p, nil
}

// fileInRoot makes sure dest (an absolute container path) exists inside
// root as a non-directory, creating an empty regular file if needed, and
// returns its host path. It is the target of file bind mounts.
func fileInRoot(root, dest string) (string, error) {
	p, err := securePath(root, dest)
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		return "", fmt.Errorf("create parent directory of %s for %s: %w", p, dest, err)
	}
	fi, err := os.Lstat(p)
	switch {
	case err == nil && fi.IsDir():
		return "", fmt.Errorf("%s (for %s) is a directory", p, dest)
	case err == nil:
		return p, nil
	case !errors.Is(err, os.ErrNotExist):
		return "", fmt.Errorf("stat %s for %s: %w", p, dest, err)
	}
	// O_EXCL: never follow a symlink that would appear in the meantime.
	f, err := os.OpenFile(p, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o644)
	if err != nil {
		return "", fmt.Errorf("create file %s for %s: %w", p, dest, err)
	}
	if err := f.Close(); err != nil {
		return "", fmt.Errorf("close %s: %w", p, err)
	}
	return p, nil
}

// submountsUnder parses a /proc/<pid>/mountinfo stream and returns the mount
// points equal to target or below it, in file order (parents before their
// children).
func submountsUnder(r io.Reader, target string) ([]string, error) {
	target = filepath.Clean(target)
	prefix := target + "/"
	if target == "/" {
		prefix = "/"
	}
	var out []string
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for sc.Scan() {
		// 36 35 98:0 /mnt1 /mnt/parent rw,noatime master:1 - ext3 /dev/root rw
		fields := strings.Fields(sc.Text())
		if len(fields) < 5 {
			continue
		}
		mp := unescapeMountinfo(fields[4])
		if mp == target || strings.HasPrefix(mp, prefix) {
			out = append(out, mp)
		}
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("read mountinfo: %w", err)
	}
	return out, nil
}

// unescapeMountinfo decodes the octal escapes (\040 for a space, \011,
// \012, \134) the kernel uses for paths in mountinfo.
func unescapeMountinfo(s string) string {
	if !strings.Contains(s, `\`) {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+4 <= len(s) {
			if v, err := strconv.ParseUint(s[i+1:i+4], 8, 8); err == nil {
				b.WriteByte(byte(v))
				i += 3
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

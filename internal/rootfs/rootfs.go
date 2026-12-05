// Package rootfs builds the container's filesystem view from inside its
// mount namespace: private propagation, pivot_root, /proc, /dev, /sys,
// volumes, masked and read-only paths.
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
//  4. bind-mount, read-write, the container's own hosts, hostname and
//     resolv.conf (written by the shim into paths.ContainerDir(cfg.ID),
//     see network.WriteEtcFiles) on /etc/hosts, /etc/hostname and
//     /etc/resolv.conf; a file missing from the container directory is
//     skipped;
//  5. bind-mount the volumes (cfg.Volumes, whose Source is an absolute host
//     path: internal/volume resolved named volumes), recursively
//     (MS_BIND|MS_REC), parents before children; a read-only one is then
//     remounted read-only, keeping the flags of its source mount (nosuid,
//     nodev, noexec...), and so are its submounts where the kernel has
//     mount_setattr (5.12+). A volume may not hide /proc or a path inside
//     it (except runc's lxcfs list: /proc/cpuinfo, /proc/meminfo...);
//  6. hide Docker's masked paths (/proc/kcore, /proc/keys,
//     /proc/timer_list, /sys/firmware... see maskedPaths): a file is
//     covered by /dev/null, a directory by an empty read-only tmpfs; and
//     bind-mount Docker's read-only paths (/proc/bus, /proc/fs, /proc/irq,
//     /proc/sys, /proc/sysrq-trigger) read-only on themselves. Paths the
//     kernel does not provide are skipped. This comes after the volumes, so
//     that no volume can uncover them;
//  7. pivot_root(root, root/.oldroot), chdir("/"), detach and remove the
//     old root.
//
// Mount targets missing from the root are created in it: directories for
// /proc, /dev, /sys and directory volumes, and empty files for the /etc
// files (with /etc itself if needed) and file volumes. With an image, they
// land in the container's writable layer; a --rootfs directory, used in
// place, keeps them: after a run it holds proc/, dev/, sys/ and etc/ with
// empty hosts, hostname and resolv.conf mount targets (the files' contents
// never reach it), plus the volumes' mount points.
//
// The cgroup2 mount is rooted at the root of the calling thread's cgroup
// namespace: Setup must run on the thread that owns the container's cgroup
// namespace (initproc locks its main goroutine to the main thread and
// unshares the namespace there). Failing to mount it is fatal (see
// mountCgroup).
//
// Every mount point is resolved with filepath-securejoin: symlinks inside
// the rootfs are followed as if the rootfs were "/", so a hostile rootfs
// cannot make Gocker create or mount anything outside of it. Volumes,
// masked and read-only paths are moreover mounted through an O_PATH
// descriptor of the resolved mount point whose /proc/self/fd path is
// checked first, so that a symlink swapped in meanwhile (a container
// sharing the --rootfs directory or a volume) is refused.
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
// /dev (+ /dev/pts, /dev/shm), a read-only /sys, a read-only cgroup2 on
// /sys/fs/cgroup, the container's /etc/hosts, /etc/hostname and
// /etc/resolv.conf (those present in paths.ContainerDir(cfg.ID)) and its
// volumes mounted, the masked and read-only paths covered, and the old
// root detached and removed. Nothing propagates to the host.
// Call it on the thread that owns the container's cgroup namespace.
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
	if err := createEmptyFile(p); err != nil {
		return "", fmt.Errorf("create file %s for %s: %w", p, dest, err)
	}
	return p, nil
}

// createEmptyFile creates p as an empty regular file. O_EXCL never follows
// a symlink that would appear in the meantime. If p appears meanwhile (a
// concurrent container sharing a --rootfs directory creates the same mount
// target), an existing regular file is accepted; anything else is an error.
func createEmptyFile(p string) error {
	f, err := os.OpenFile(p, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o644)
	if errors.Is(err, os.ErrExist) {
		fi, lerr := os.Lstat(p)
		if lerr == nil && fi.Mode().IsRegular() {
			return nil
		}
		return err
	}
	if err != nil {
		return err
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("close %s: %w", p, err)
	}
	return nil
}

// etcFiles are the files of the container directory bind-mounted on the
// container's /etc (network.WriteEtcFiles writes them).
var etcFiles = []string{"hosts", "hostname", "resolv.conf"}

// bindSpec is a host file bind-mounted on a path of the container.
type bindSpec struct {
	source string // host path
	dest   string // absolute path inside the container
}

// etcFileMounts returns the bind mounts of the etc files present in dir
// (normally paths.ContainerDir(id)), in etcFiles order: dir/<name> on
// /etc/<name>. A missing file (or dir) is skipped; a source that is not a
// regular file is an error, so that nothing unexpected is mounted.
func etcFileMounts(dir string) ([]bindSpec, error) {
	var out []bindSpec
	for _, name := range etcFiles {
		src := filepath.Join(dir, name)
		fi, err := os.Lstat(src)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("stat %s: %w", src, err)
		}
		if !fi.Mode().IsRegular() {
			return nil, fmt.Errorf("%s is not a regular file", src)
		}
		out = append(out, bindSpec{source: src, dest: "/etc/" + name})
	}
	return out, nil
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

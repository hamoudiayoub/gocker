package rootfs

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"

	"github.com/hamoudiayoub/gocker/internal/types"
)

// volumePlan is one validated -v bind mount.
type volumePlan struct {
	source   string // cleaned absolute host path
	dest     string // cleaned absolute container path, not "/"
	dir      bool   // the source is a directory (else a file, socket, device...)
	readOnly bool
}

// planVolumes validates vols and returns them in mount order: by
// increasing destination depth, so that a volume nested in another one is
// mounted after it whatever the order of the -v flags (like Docker);
// volumes of the same depth keep their order. stat (os.Stat: the mount
// follows symlinks) tells a directory source from a file. Two volumes on
// one destination are an error.
func planVolumes(vols []types.VolumeMount, stat func(string) (os.FileInfo, error)) ([]volumePlan, error) {
	seen := map[string]bool{}
	out := make([]volumePlan, 0, len(vols))
	for _, v := range vols {
		if !filepath.IsAbs(v.Source) {
			return nil, fmt.Errorf("volume %s: source %q is not an absolute host path", v.Destination, v.Source)
		}
		if !filepath.IsAbs(v.Destination) {
			return nil, fmt.Errorf("volume %s: destination is not an absolute path", v.Destination)
		}
		dest := filepath.Clean(v.Destination)
		if dest == "/" {
			return nil, fmt.Errorf("volume %s: destination can't be /", v.Source)
		}
		if seen[dest] {
			return nil, fmt.Errorf("duplicate mount point %s", dest)
		}
		seen[dest] = true
		src := filepath.Clean(v.Source)
		fi, err := stat(src)
		if err != nil {
			return nil, fmt.Errorf("volume %s: source: %w", dest, err)
		}
		out = append(out, volumePlan{source: src, dest: dest, dir: fi.IsDir(), readOnly: v.ReadOnly})
	}
	sort.SliceStable(out, func(i, j int) bool {
		return strings.Count(out[i].dest, "/") < strings.Count(out[j].dest, "/")
	})
	return out, nil
}

// procVolumeFiles are the only /proc entries a volume may cover, like runc
// (lxcfs-style overrides of the host's figures).
var procVolumeFiles = []string{
	"cpuinfo", "diskstats", "loadavg", "meminfo", "net/dev", "slabinfo", "stat", "swaps", "uptime",
}

// checkVolumeTarget refuses a volume whose mount point target (a host path
// resolved inside root) is the pivot_root put_old directory or below it,
// or is /proc or below it (procDir: where /proc resolves in root) other
// than procVolumeFiles: hiding procfs or masked /proc paths is not allowed.
func checkVolumeTarget(root, procDir, target string) error {
	old := filepath.Join(root, oldRootName)
	if target == old || strings.HasPrefix(target, old+"/") {
		return fmt.Errorf("%s is reserved by gocker", "/"+oldRootName)
	}
	if target == procDir {
		return errors.New("cannot mount a volume on /proc")
	}
	if rel, ok := strings.CutPrefix(target, procDir+"/"); ok && !slices.Contains(procVolumeFiles, rel) {
		return fmt.Errorf("cannot mount a volume inside /proc (only on /proc/{%s})", strings.Join(procVolumeFiles, ","))
	}
	return nil
}

// mountVolumes bind-mounts cfg.Volumes inside root, before pivot_root while
// the host sources are reachable: every source is validated first (see
// planVolumes), then, parents first, each destination is resolved inside
// root with securejoin (a symlink of the image cannot redirect it outside),
// checked (checkVolumeTarget), created if missing (a directory for a
// directory source, an empty file otherwise), and the source is mounted
// there with MS_BIND|MS_REC, through an O_PATH descriptor whose path is
// verified (withProcfd). A read-only volume is then remounted read-only
// (remountReadOnly). Propagation stays private, like every mount of the
// namespace (step 1 of Setup).
func mountVolumes(root string, cfg *types.ContainerConfig) error {
	if len(cfg.Volumes) == 0 {
		return nil
	}
	plan, err := planVolumes(cfg.Volumes, os.Stat)
	if err != nil {
		return err
	}
	procDir, err := securePath(root, procMount.dest)
	if err != nil {
		return fmt.Errorf("volumes: %w", err)
	}
	for _, v := range plan {
		if err := mountVolume(root, procDir, v); err != nil {
			return fmt.Errorf("volume %s:%s: %w", v.source, v.dest, err)
		}
	}
	return nil
}

func mountVolume(root, procDir string, v volumePlan) error {
	want, err := securePath(root, v.dest)
	if err != nil {
		return err
	}
	if err := checkVolumeTarget(root, procDir, want); err != nil {
		return err
	}
	var target string
	if v.dir {
		target, err = mkdirInRoot(root, v.dest, 0o755)
	} else {
		target, err = fileInRoot(root, v.dest)
	}
	if err != nil {
		return err
	}
	if target != want {
		return fmt.Errorf("mount point moved from %s to %s while being created", want, target)
	}
	err = withProcfd(target, func(_ int, p string) error {
		return unix.Mount(v.source, p, "", unix.MS_BIND|unix.MS_REC, "")
	})
	if err != nil {
		return fmt.Errorf("bind-mount %s on %s: %w", v.source, target, err)
	}
	if v.readOnly {
		return remountReadOnly(target)
	}
	return nil
}

// maskedPaths are hidden from the container (Docker's defaults): a file is
// covered by the container's /dev/null, a directory by an empty read-only
// tmpfs. /proc/interrupts is deliberately not masked, like Docker: it only
// shows per-CPU interrupt counters, which monitoring tools read.
var maskedPaths = []string{
	"/proc/acpi",
	"/proc/asound",
	"/proc/kcore",
	"/proc/keys",
	"/proc/latency_stats",
	"/proc/sched_debug",
	"/proc/scsi",
	"/proc/timer_list",
	"/proc/timer_stats",
	"/sys/devices/virtual/powercap",
	"/sys/firmware",
}

// readOnlyPaths are bind-mounted on themselves read-only (Docker's defaults).
var readOnlyPaths = []string{
	"/proc/bus",
	"/proc/fs",
	"/proc/irq",
	"/proc/sys",
	"/proc/sysrq-trigger",
}

// pathMountKind is how a masked or read-only path is covered.
type pathMountKind int

const (
	maskWithNull  pathMountKind = iota // a file: bind /dev/null on it
	maskWithTmpfs                      // a directory: empty read-only tmpfs
	readOnlyBind                       // bind on itself, then remount read-only
)

// pathMount is one masked or read-only path.
type pathMount struct {
	dest   string // path inside the container
	target string // host path inside root
	kind   pathMountKind
}

// planPathMounts resolves maskedPaths then readOnlyPaths inside root (whose
// /proc and /sys are mounted) and returns what to mount on each, in that
// order. Paths the kernel does not provide are skipped.
func planPathMounts(root string) ([]pathMount, error) {
	var out []pathMount
	add := func(dest string, masked bool) error {
		target, err := securePath(root, dest)
		if err != nil {
			return err
		}
		fi, err := os.Lstat(target)
		if errors.Is(err, fs.ErrNotExist) || errors.Is(err, unix.ENOTDIR) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("stat %s: %w", target, err)
		}
		kind := readOnlyBind
		if masked {
			kind = maskWithNull
			if fi.IsDir() {
				kind = maskWithTmpfs
			}
		}
		out = append(out, pathMount{dest: dest, target: target, kind: kind})
		return nil
	}
	for _, p := range maskedPaths {
		if err := add(p, true); err != nil {
			return nil, err
		}
	}
	for _, p := range readOnlyPaths {
		if err := add(p, false); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// maskTmpfsFlags mount the empty tmpfs that hides a masked directory.
const maskTmpfsFlags = unix.MS_RDONLY | unix.MS_NOSUID | unix.MS_NODEV | unix.MS_NOEXEC

// maskPaths hides maskedPaths and makes readOnlyPaths read-only inside
// root, after /proc, /dev, /sys and the volumes are mounted (so that no
// volume can uncover them) and before pivot_root.
func maskPaths(root string) error {
	plan, err := planPathMounts(root)
	if err != nil {
		return fmt.Errorf("masked paths: %w", err)
	}
	devNull, err := securePath(root, "/dev/null")
	if err != nil {
		return fmt.Errorf("masked paths: %w", err)
	}
	for _, m := range plan {
		switch m.kind {
		case maskWithNull:
			err = withProcfd(m.target, func(_ int, p string) error {
				return unix.Mount(devNull, p, "", unix.MS_BIND, "")
			})
		case maskWithTmpfs:
			err = withProcfd(m.target, func(_ int, p string) error {
				return unix.Mount("tmpfs", p, "tmpfs", maskTmpfsFlags, "")
			})
		case readOnlyBind:
			err = withProcfd(m.target, func(_ int, p string) error {
				return unix.Mount(p, p, "", unix.MS_BIND|unix.MS_REC, "")
			})
			if err == nil {
				err = remountReadOnly(m.target)
			}
		}
		if err != nil {
			return fmt.Errorf("mask %s (%s): %w", m.dest, m.target, err)
		}
	}
	return nil
}

// withProcfd opens path with O_PATH, checks through /proc/self/fd that the
// descriptor really is path (no symlink swapped in since it was resolved
// with securejoin) and calls fn with the descriptor and its /proc/self/fd
// path: a mount on that path lands exactly on the verified inode (runc's
// technique). It runs before pivot_root, while /proc is the host's.
func withProcfd(path string, fn func(fd int, procPath string) error) error {
	fd, err := unix.Open(path, unix.O_PATH|unix.O_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("open %s: %w", path, err)
	}
	defer unix.Close(fd)
	procPath := "/proc/self/fd/" + strconv.Itoa(fd)
	real, err := os.Readlink(procPath)
	if err != nil {
		return fmt.Errorf("verify %s: %w", path, err)
	}
	if real != path {
		return fmt.Errorf("%s now resolves to %s: refusing to mount there", path, real)
	}
	return fn(fd, procPath)
}

// remountReadOnly makes the mount at path (the root of a mount: reopened
// after it was mounted) read-only: MS_REMOUNT|MS_BIND|MS_RDONLY plus the
// flags the mount already has (statfs), since the kernel refuses with
// EPERM to clear locked nosuid, nodev or noexec flags and would otherwise
// change the others. Then, where the kernel has mount_setattr (5.12+),
// every submount of a recursive bind is made read-only too; on older
// kernels (ENOSYS), or where a seccomp profile denies the call (EPERM),
// they stay writable, like with Docker before v25.
func remountReadOnly(path string) error {
	return withProcfd(path, func(fd int, p string) error {
		var st unix.Statfs_t
		if err := unix.Fstatfs(fd, &st); err != nil {
			return fmt.Errorf("statfs %s: %w", path, err)
		}
		flags := statfsToMountFlags(st.Flags) | unix.MS_REMOUNT | unix.MS_BIND | unix.MS_RDONLY
		if err := unix.Mount("", p, "", flags, ""); err != nil {
			return fmt.Errorf("remount %s read-only: %w", path, err)
		}
		attr := unix.MountAttr{Attr_set: unix.MOUNT_ATTR_RDONLY}
		err := unix.MountSetattr(fd, "", unix.AT_EMPTY_PATH|unix.AT_RECURSIVE, &attr)
		if err != nil && !errors.Is(err, unix.ENOSYS) && !errors.Is(err, unix.EPERM) {
			return fmt.Errorf("make submounts of %s read-only: %w", path, err)
		}
		return nil
	})
}

// stNoSymFollow is ST_NOSYMFOLLOW (<linux/statfs.h>), missing from x/sys.
const stNoSymFollow = 0x2000

// statfsToMountFlags turns the f_flags of statfs(2) into the MS_* flags
// that keep a mount as it is on MS_REMOUNT (runc's statfsToMountFlags).
// MS_STRICTATIME is not reported by statfs: it is inferred when neither
// noatime nor relatime is set.
func statfsToMountFlags(stFlags int64) uintptr {
	pairs := []struct {
		st int64
		ms uintptr
	}{
		{unix.ST_RDONLY, unix.MS_RDONLY},
		{unix.ST_NOSUID, unix.MS_NOSUID},
		{unix.ST_NODEV, unix.MS_NODEV},
		{unix.ST_NOEXEC, unix.MS_NOEXEC},
		{unix.ST_SYNCHRONOUS, unix.MS_SYNCHRONOUS},
		{unix.ST_MANDLOCK, unix.MS_MANDLOCK},
		{unix.ST_NOATIME, unix.MS_NOATIME},
		{unix.ST_NODIRATIME, unix.MS_NODIRATIME},
		{unix.ST_RELATIME, unix.MS_RELATIME},
		{stNoSymFollow, unix.MS_NOSYMFOLLOW},
	}
	var flags uintptr
	for _, p := range pairs {
		if stFlags&p.st == p.st {
			flags |= p.ms
		}
	}
	if flags&(unix.MS_NOATIME|unix.MS_RELATIME) == 0 {
		flags |= unix.MS_STRICTATIME
	}
	return flags
}

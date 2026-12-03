package initproc

import (
	"errors"
	"fmt"
	"io"
	"os"
	goruntime "runtime"

	"golang.org/x/sys/unix"

	"github.com/hamoudiayoub/gocker/internal/container"
	"github.com/hamoudiayoub/gocker/internal/paths"
	"github.com/hamoudiayoub/gocker/internal/rootfs"
	"github.com/hamoudiayoub/gocker/internal/runtime"
	"github.com/hamoudiayoub/gocker/internal/types"
)

// init wires the main goroutine to the main thread in the init child, from
// the start: unshare(CLONE_NEWCGROUP) only changes the calling thread, and
// the cgroup2 mount, the final execve and the --init fork must all happen
// in that thread's cgroup namespace (see the package comment). Locking this
// early also starts Go's template thread while the process is still in a
// known-good state, so threads created later never clone a modified one.
//
// Only the init child (InitEnv=1, which run requires anyway) is locked: the
// CLI and the shim keep a free main goroutine.
func init() {
	if os.Getenv(runtime.InitEnv) == "1" {
		goruntime.LockOSThread()
	}
}

// hostSystem returns the real setup steps.
func hostSystem() system {
	return system{
		loadConfig: func(id string) (*types.ContainerConfig, error) {
			return container.NewStore(paths.ContainersDir()).LoadConfig(id)
		},
		// Only the calling thread moves to the new namespace: run checks
		// that it is the main thread, the one locked by init().
		unshareCgroupNS: func() error { return unix.Unshare(unix.CLONE_NEWCGROUP) },
		// The UTS namespace was created by clone(CLONE_NEWUTS) for this
		// whole process, so sethostname changes the container's hostname
		// for every thread, and never the host's.
		sethostname: func(name string) error { return unix.Sethostname([]byte(name)) },
		loopbackUp:  loopbackUp,
		setupRootfs: rootfs.Setup,
	}
}

// run is Main without os.Exit: it returns the exit code on failure (or, with
// --init, the program's exit code) and does not return at all when execve
// succeeds.
func run(args []string, sys system) int {
	if err := checkInvocation(args); err != nil {
		fmt.Fprintf(os.Stderr, "gocker init: %v\n", err)
		return 1
	}

	// First of all, before anything could exec: the pipes must not survive
	// execve, otherwise the parent never sees EOF on the error pipe.
	// (unix.CloseOnExec, with the error checked.) Blocking mode too: rawFD
	// reads and writes with plain syscalls, not through the Go poller.
	for _, fd := range []int{runtime.SyncFD, runtime.ErrorFD} {
		if _, err := unix.FcntlInt(uintptr(fd), unix.F_SETFD, unix.FD_CLOEXEC); err != nil {
			fmt.Fprintf(os.Stderr, "gocker init: fd %d: %v\n", fd, err)
			return 1
		}
		if err := unix.SetNonblock(fd, false); err != nil {
			fmt.Fprintf(os.Stderr, "gocker init: fd %d: %v\n", fd, err)
			return 1
		}
	}
	errPipe := rawFD(runtime.ErrorFD)

	err := runtime.ReceiveGo(rawFD(runtime.SyncFD))
	if errors.Is(err, runtime.ErrAborted) {
		return 1 // the parent gave up: nothing to run, nobody to report to
	}
	if err != nil {
		// Not a clean abort: the parent may be waiting on the error pipe,
		// and must not mistake our silent exit for a successful execve.
		return report(errPipe, failf(runtime.ExitSetupFailed, "init: %w", err))
	}
	unix.Close(runtime.SyncFD)

	cfg, path, err := setup(args[0], sys)
	if err != nil {
		return report(errPipe, err)
	}
	if cfg.Init {
		return runInit(errPipe, cfg, path)
	}
	// execve replaces the whole process, all Go threads included; the
	// calling (main) thread keeps its namespaces. The container gets
	// cfg.Env only, none of the host environment.
	err = unix.Exec(path, cfg.Args, cfg.Env)
	return report(errPipe, execError(path, err))
}

// report sends err to the parent and returns its exit code.
func report(errPipe io.Writer, err error) int {
	code := exitCodeOf(err)
	if werr := runtime.WriteInitError(errPipe, code, err.Error()); werr != nil {
		// The parent is gone; stderr is the only place left.
		fmt.Fprintf(os.Stderr, "gocker init: %v\n", err)
	}
	return code
}

// setup configures the container from the inside and resolves its program:
// cgroup namespace, config, hostname, lo, root filesystem, working
// directory, PATH lookup. It returns the config and the program's path.
func setup(id string, sys system) (cfg *types.ContainerConfig, path string, err error) {
	defer func() {
		if r := recover(); r != nil {
			cfg, path, err = nil, "", failf(runtime.ExitSetupFailed, "init: panic: %v", r)
		}
	}()

	// Every per-thread step below (unshare, the cgroup2 mount in
	// rootfs.Setup, then execve or the --init fork) runs on this thread.
	if tid, pid := unix.Gettid(), unix.Getpid(); tid != pid {
		return nil, "", failf(runtime.ExitSetupFailed,
			"init: running on thread %d, not on the main thread %d (initproc.Main must be called from main)", tid, pid)
	}
	// Born in its cgroup without CLONE_NEWCGROUP (see runtime.UnshareCgroupEnv):
	// a namespace created now is rooted at the container's cgroup.
	if os.Getenv(runtime.UnshareCgroupEnv) == "1" {
		if err := sys.unshareCgroupNS(); err != nil {
			return nil, "", failf(runtime.ExitSetupFailed, "unshare cgroup namespace: %w", err)
		}
	}

	cfg, err = sys.loadConfig(id)
	if err != nil {
		return nil, "", failf(runtime.ExitSetupFailed, "load config of container %s: %w", id, err)
	}
	if len(cfg.Args) == 0 || cfg.Args[0] == "" {
		return nil, "", failf(runtime.ExitSetupFailed, "no command specified")
	}

	if cfg.Hostname != "" {
		if err := sys.sethostname(cfg.Hostname); err != nil {
			return nil, "", failf(runtime.ExitSetupFailed, "sethostname %q: %w", cfg.Hostname, err)
		}
	}
	if cfg.NetworkMode != types.NetworkHost {
		if err := sys.loopbackUp(); err != nil {
			return nil, "", failf(runtime.ExitSetupFailed, "bring up lo: %w", err)
		}
	}

	rootfsPath := cfg.RootfsDir
	if rootfsPath == "" {
		rootfsPath = paths.ContainerMerged(id)
	}
	if err := sys.setupRootfs(cfg, rootfsPath); err != nil {
		return nil, "", failf(runtime.ExitSetupFailed, "rootfs %s: %w", rootfsPath, err)
	}

	// From here on, every path is inside the container root. cwd is shared
	// by all Go threads (CLONE_FS), so this chdir holds for the execve (and
	// is inherited by the --init child).
	wd := cfg.WorkingDir
	if wd == "" {
		wd = "/"
	}
	if err := os.Chdir(wd); err != nil {
		return nil, "", failf(runtime.ExitSetupFailed, "chdir to working directory %q: %w", wd, err)
	}

	path, err = lookPath(cfg.Args[0], cfg.Env)
	if err != nil {
		return nil, "", err
	}
	return cfg, path, nil
}

// execError turns a failed execve into a setupError with the shell's code.
func execError(path string, err error) error {
	code := execExitCode(err)
	if errors.Is(err, unix.ENOENT) {
		if _, serr := os.Stat(path); serr == nil {
			// The file exists: the kernel did not find its ELF interpreter
			// or the #! interpreter.
			return failf(code, "exec %s: %w (missing interpreter or dynamic loader?)", path, err)
		}
	}
	return failf(code, "exec %s: %w", path, err)
}

// execExitCode maps an execve error to 127 (not found), 126 (not
// executable) or 125.
func execExitCode(err error) int {
	var errno unix.Errno
	if !errors.As(err, &errno) {
		return runtime.ExitSetupFailed
	}
	switch errno {
	case unix.ENOENT, unix.ENOTDIR:
		return runtime.ExitNotFound
	case unix.EACCES, unix.EPERM, unix.ENOEXEC, unix.EISDIR, unix.ETXTBSY:
		return runtime.ExitNotExecutable
	default:
		return runtime.ExitSetupFailed
	}
}

// loopbackUp sets IFF_UP on lo with an ioctl. The network namespace was
// created by clone(CLONE_NEWNET) for the whole process, so the socket below
// (opened by whichever thread runs this) lives in the container's netns.
func loopbackUp() error {
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("socket: %w", err)
	}
	defer unix.Close(fd)
	ifr, err := unix.NewIfreq("lo")
	if err != nil {
		return err
	}
	if err := unix.IoctlIfreq(fd, unix.SIOCGIFFLAGS, ifr); err != nil {
		return fmt.Errorf("SIOCGIFFLAGS: %w", err)
	}
	ifr.SetUint16(ifr.Uint16() | unix.IFF_UP)
	if err := unix.IoctlIfreq(fd, unix.SIOCSIFFLAGS, ifr); err != nil {
		return fmt.Errorf("SIOCSIFFLAGS: %w", err)
	}
	return nil
}

// rawFD is an inherited pipe used without *os.File: an *os.File finalizer
// could close the error pipe before execve, which the parent would read
// as a successful exec.
type rawFD int

func (fd rawFD) Read(p []byte) (int, error) {
	for {
		n, err := unix.Read(int(fd), p)
		switch {
		case err == unix.EINTR:
			continue
		case err != nil:
			return 0, err
		case n == 0 && len(p) > 0:
			return 0, io.EOF
		}
		return n, nil
	}
}

func (fd rawFD) Write(p []byte) (int, error) {
	written := 0
	for written < len(p) {
		n, err := unix.Write(int(fd), p[written:])
		if err == unix.EINTR {
			continue
		}
		if err != nil {
			return written, err
		}
		written += n
	}
	return written, nil
}

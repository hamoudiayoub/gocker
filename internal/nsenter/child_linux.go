package nsenter

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math"
	"os"
	goruntime "runtime"
	"slices"
	"strconv"
	"syscall"

	"golang.org/x/sys/unix"

	"github.com/hamoudiayoub/gocker/internal/runtime"
	"github.com/hamoudiayoub/gocker/internal/security"
	"github.com/hamoudiayoub/gocker/internal/types"
	"github.com/hamoudiayoub/gocker/internal/user"
)

// init locks the main goroutine to the main thread in the helper, from the
// start: the cgroup namespace (setns), capabilities, no_new_privs and
// seccomp are per-thread, so ChildMain joins, confines and execve()s from
// that one thread. Locking this early also starts Go's template thread
// while the process is in a known-good state. gocker's other modes keep a
// free main goroutine.
func init() {
	if len(os.Args) > 1 && os.Args[1] == ChildCommand && os.Getenv(childEnvVar) == "1" {
		goruntime.LockOSThread()
	}
}

// finalizeProcess is security.Finalize; the helper of unit tests replaces it.
var finalizeProcess = security.Finalize

func childMain(args []string) {
	os.Exit(childRun(args))
}

// childRun is ChildMain without os.Exit: it returns the exit code of a
// failure and does not return when execve succeeds.
func childRun(args []string) int {
	if os.Getenv(childEnvVar) != "1" {
		fmt.Fprintln(os.Stderr, "gocker exec-init: internal command, run by gocker exec inside a container")
		return 1
	}
	if len(args) != 0 {
		fmt.Fprintf(os.Stderr, "gocker exec-init: unexpected arguments %q\n", args)
		return 1
	}
	// First of all: the pipes must not survive execve (EOF on the error
	// pipe is the parent's proof of success). Blocking mode: rawFD uses
	// plain read(2) and write(2), not the Go poller.
	for _, fd := range []int{specFD, errorFD} {
		if _, err := unix.FcntlInt(uintptr(fd), unix.F_SETFD, unix.FD_CLOEXEC); err != nil {
			fmt.Fprintf(os.Stderr, "gocker exec-init: fd %d: %v\n", fd, err)
			return 1
		}
		if err := unix.SetNonblock(fd, false); err != nil {
			fmt.Fprintf(os.Stderr, "gocker exec-init: fd %d: %v\n", fd, err)
			return 1
		}
	}
	errPipe := rawFD(errorFD)
	// Nothing else gocker inherited may reach the process either (fds 5 and
	// 6 are closed once joined anyway).
	if err := cloexecFrom(mountNSFD); err != nil {
		return report(errPipe, failf(runtime.ExitSetupFailed, "exec-init: mark descriptors close-on-exec: %w", err))
	}

	// Our cwd is gocker's /proc/<pid>/fd on the host (see the package
	// comment): leave it before anything else. The mount namespace is still
	// gocker's until joinMountNS.
	if err := unix.Chdir("/"); err != nil {
		return report(errPipe, failf(runtime.ExitSetupFailed, "exec-init: chdir /: %w", err))
	}
	// Until execve, container processes must not reach our /proc entries
	// (cwd, fds, memory) even with CAP_SYS_PTRACE; execve resets it.
	if err := unix.Prctl(unix.PR_SET_DUMPABLE, 0, 0, 0, 0); err != nil {
		return report(errPipe, failf(runtime.ExitSetupFailed, "exec-init: prctl(PR_SET_DUMPABLE): %w", err))
	}
	if tid, pid := unix.Gettid(), unix.Getpid(); tid != pid {
		return report(errPipe, failf(runtime.ExitSetupFailed,
			"exec-init: running on thread %d, not on the main thread %d (ChildMain must be called from main)", tid, pid))
	}

	spec, err := readSpec(rawFD(specFD))
	unix.Close(specFD)
	if err != nil {
		return report(errPipe, failf(runtime.ExitSetupFailed, "exec-init: %w", err))
	}
	if err := childExec(spec, hostSteps()); err != nil {
		return report(errPipe, err)
	}
	return 0 // not reached: a successful execve does not return
}

// cloexecFrom marks every descriptor from first up close-on-exec. gocker
// itself opens everything O_CLOEXEC, but it may have inherited descriptors
// without it from its own parent, which Go's fork passes on: one on a host
// directory would let the container out (CVE-2024-21626 in runc).
func cloexecFrom(first int) error {
	err := unix.CloseRange(uint(first), math.MaxUint32, unix.CLOSE_RANGE_CLOEXEC)
	if err != unix.ENOSYS && err != unix.EINVAL {
		return err
	}
	// Before Linux 5.11: every open descriptor, listed in /proc.
	entries, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		return err
	}
	for _, e := range entries {
		fd, err := strconv.Atoi(e.Name())
		if err != nil || fd < first {
			continue
		}
		// EBADF: the directory read above, closed since.
		if _, err := unix.FcntlInt(uintptr(fd), unix.F_SETFD, unix.FD_CLOEXEC); err != nil && err != unix.EBADF {
			return fmt.Errorf("fd %d: %w", fd, err)
		}
	}
	return nil
}

// readSpec decodes the spec sent by Exec, up to EOF.
func readSpec(r io.Reader) (*childSpec, error) {
	data, err := io.ReadAll(io.LimitReader(r, maxSpec+1))
	if err != nil {
		return nil, fmt.Errorf("read spec: %w", err)
	}
	if len(data) > maxSpec {
		return nil, fmt.Errorf("read spec: larger than %d bytes", maxSpec)
	}
	var spec childSpec
	if err := json.Unmarshal(data, &spec); err != nil {
		return nil, fmt.Errorf("decode spec: %w", err)
	}
	return &spec, nil
}

// childSteps are the helper's system calls, replaced by fakes in tests.
type childSteps struct {
	// joinCgroupNS joins the namespace open on fd 6 and closes it.
	joinCgroupNS func() error
	// joinMountNS joins the mount namespace open on fd 5 and closes it:
	// from then on "/" is the container's root.
	joinMountNS func() error
	resolveUser func(spec string) (user.User, error)
	chdir       func(dir string) error
	lookPath    func(name string, env []string, u user.User) (string, error)
	// finalize confines the calling thread as u (security.Finalize).
	finalize func(cfg *types.ContainerConfig, u user.User) error
	exec     func(path string, argv, envv []string) error
}

func hostSteps() childSteps {
	return childSteps{
		joinCgroupNS: func() error {
			// Only the calling (main, locked) thread moves: the one that
			// execs. setns needs no single-threaded process for cgroup.
			err := unix.Setns(cgroupNSFD, unix.CLONE_NEWCGROUP)
			unix.Close(cgroupNSFD)
			return err
		},
		joinMountNS: func() error {
			// setns(CLONE_NEWNS) refuses a thread that shares its
			// filesystem context (root, cwd) with other threads, as every
			// Go thread does: give the calling (main, locked) thread a
			// private one first. That thread then has the container's
			// root and cwd, and every later step runs on it; execve keeps
			// them for the process.
			if err := unix.Unshare(unix.CLONE_FS); err != nil {
				return fmt.Errorf("unshare(CLONE_FS): %w", err)
			}
			err := unix.Setns(mountNSFD, unix.CLONE_NEWNS)
			unix.Close(mountNSFD)
			return err
		},
		// The mount namespace and root are the container's for the whole
		// process: "/" is the container's root.
		resolveUser: func(spec string) (user.User, error) { return user.Resolve(spec, "/") },
		chdir:       unix.Chdir,
		lookPath: func(name string, env []string, u user.User) (string, error) {
			return lookPath(name, env, executableBy(u))
		},
		finalize: func(cfg *types.ContainerConfig, u user.User) error { return finalizeProcess(cfg, u) },
		exec:     unix.Exec,
	}
}

// childExec prepares the process of spec and execs it. It returns only on
// failure (or when a fake exec returns nil), with a *setupError carrying
// the exit code: 127 not found, 126 not executable, 125 anything else.
func childExec(spec *childSpec, steps childSteps) error {
	cfg := &spec.Config
	if len(cfg.Args) == 0 || cfg.Args[0] == "" {
		return failf(runtime.ExitSetupFailed, "no command specified")
	}
	if spec.CgroupNS {
		if err := steps.joinCgroupNS(); err != nil {
			return failf(runtime.ExitSetupFailed, "join the cgroup namespace of the container: %w", err)
		}
	}
	// The helper was started in gocker's mount namespace, so that the
	// kernel found its ELF interpreter (a cgo build of gocker is dynamically
	// linked) on the host, not in the container. It joins the container's
	// now, before resolving anything inside it. (Without MountNS, unit tests
	// use their own mount namespace as the container's.)
	if spec.MountNS {
		if err := steps.joinMountNS(); err != nil {
			return failf(runtime.ExitSetupFailed, "join the mount namespace of the container: %w", err)
		}
	}
	// Errors read like Docker's ("unable to find user nobody2: ..."), unwrapped.
	u, err := steps.resolveUser(cfg.User)
	if err != nil {
		return failf(runtime.ExitSetupFailed, "%w", err)
	}
	cfg.Env = withHome(cfg.Env, u.Home)
	// As root, like runc: a directory the user could not reach by itself
	// (a parent it may not search) still works.
	wd := cfg.WorkingDir
	if wd == "" {
		wd = "/"
	}
	if err := steps.chdir(wd); err != nil {
		return failf(runtime.ExitSetupFailed, "chdir to working directory %q: %w", wd, err)
	}
	path, err := steps.lookPath(cfg.Args[0], cfg.Env, u)
	if err != nil {
		return err
	}
	// The last step before execve: capabilities, user, no_new_privs and
	// seccomp for this thread, the one that execs.
	if err := steps.finalize(cfg, u); err != nil {
		return failf(runtime.ExitSetupFailed, "security setup for user %s: %w", userLabel(cfg.User), err)
	}
	if err := steps.exec(path, cfg.Args, cfg.Env); err != nil {
		return execError(path, err)
	}
	return nil
}

// userLabel names a user spec in messages: the empty spec is root.
func userLabel(spec string) string {
	if spec == "" {
		return `"" (root)`
	}
	return fmt.Sprintf("%q", spec)
}

// report sends err to the parent and returns its exit code.
func report(errPipe io.Writer, err error) int {
	code := exitCodeOf(err)
	if werr := runtime.WriteInitError(errPipe, code, err.Error()); werr != nil {
		// The parent is gone; stderr is the only place left.
		fmt.Fprintf(os.Stderr, "gocker exec-init: %v\n", err)
	}
	return code
}

// executableBy returns the PATH lookup's test of whether u may execute a
// file, from its permission bits like the kernel: any x bit for root
// (CAP_DAC_OVERRIDE), else the owner's bit if u owns the file, else the
// group's bit if the file's group is u's gid or one of u's groups, else the
// others' bit. ACLs are left to execve (126 on EACCES).
func executableBy(u user.User) func(fs.FileInfo) bool {
	return func(fi fs.FileInfo) bool {
		perm := fi.Mode().Perm()
		st, ok := fi.Sys().(*syscall.Stat_t)
		if u.UID == 0 || !ok {
			return perm&0o111 != 0
		}
		switch {
		case st.Uid == uint32(u.UID):
			return perm&0o100 != 0
		case st.Gid == uint32(u.GID) || slices.ContainsFunc(u.Groups, func(g int) bool { return uint32(g) == st.Gid }):
			return perm&0o010 != 0
		default:
			return perm&0o001 != 0
		}
	}
}

// execError turns a failed execve into a setupError with the shell's code.
func execError(path string, err error) error {
	code := execExitCode(err)
	if errors.Is(err, unix.ENOENT) {
		if _, serr := os.Stat(path); serr == nil {
			// The file exists: its ELF or #! interpreter does not.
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

// rawFD is an inherited pipe used without *os.File: an *os.File finalizer
// could close the error pipe before execve, which the parent would read as
// a successful exec.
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

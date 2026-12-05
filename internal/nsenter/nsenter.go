// Package nsenter runs a new process inside a running container (`gocker
// exec`), in pure Go: no cgo constructor.
//
// # Joining the namespaces
//
// setns(CLONE_NEWNS) fails with EINVAL in a multi-threaded process because
// the threads share their filesystem context (CLONE_FS: root and cwd), and a
// Go program is always multi-threaded. A goroutine locked to its OS thread
// can unshare(CLONE_FS) first: the thread then owns a private copy of root
// and cwd. It setns()es into namespaces of the container's PID 1, opened
// beforehand through /proc/<pid>/ns: IPC, UTS, network (skipped when it is
// gocker's own, i.e. --network host) and PID (which only applies to the
// thread's future children). Namespaces and the fs context are per-thread in
// Linux: the other threads of gocker are untouched. A process forked from
// that thread is born in all of these namespaces, and directly in the
// container's cgroup with clone3(CLONE_INTO_CGROUP). The thread is never
// reused: its goroutine exits without UnlockOSThread, so the Go runtime
// terminates it instead of returning it to its pool, and the threads the
// runtime creates meanwhile are cloned by its template thread, not by it.
//
// The mount and cgroup namespaces are joined by the helper (below) itself,
// on its locked main thread, with the same unshare(CLONE_FS) step for the
// mount namespace:
//
//   - mount: the helper must be exec'd from gocker's mount namespace. A cgo
//     build of gocker is dynamically linked, and the kernel looks for its ELF
//     interpreter (/lib64/ld-linux-x86-64.so.2) in the root of the calling
//     thread: from inside the container's root it is usually missing and
//     execve fails with ENOENT.
//   - cgroup: with cgroup2 mounted "nsdelegate" (systemd's default),
//     clone3(CLONE_INTO_CGROUP) requires the caller's cgroup namespace to
//     see both the source cgroup (gocker's own) and the target; from inside
//     the container's cgroup namespace, rooted at the container's cgroup,
//     gocker's cgroup is invisible and clone3 fails with ENOENT. The helper
//     is born in the container's cgroup from a thread still in gocker's
//     cgroup namespace (setns has no such check).
//
// # The helper
//
// The forked process is gocker itself, "gocker exec-init" (ChildMain): it
// applies the identity and security of the exec'd process and execve()s the
// command. It gets everything through inherited file descriptors, since the
// host's /var/lib/gocker is not visible inside the container:
//
//	fd 3  spec pipe, read end: one JSON document (the container's config
//	      with the exec's command, environment, working directory and user),
//	      then EOF
//	fd 4  error pipe, write end, close-on-exec (runtime.WriteInitError
//	      format): EOF without data means execve succeeded
//	fd 5  the container's mount namespace
//	fd 6  the container's cgroup namespace (when it is not gocker's)
//
// The helper refuses to run unless started by Exec (_GOCKER_EXEC_INIT=1),
// leaves the cwd it was started with, joins the cgroup namespace, resolves
// the user (internal/user, against the container's /etc/passwd and
// /etc/group), adds HOME=<home> when the environment has none, changes to
// the working directory (as root, like runc), resolves the command in the
// container's PATH (127 not found, 126 not executable, like `run`), calls
// security.Finalize (capabilities, user switch, no_new_privs, seccomp) and
// execve()s, all on its main thread, locked from init(). Any failure is
// reported on fd 4 and the helper exits with the same code.
//
// # Which binary the helper is
//
// The usual re-exec path, "/proc/self/exe", would work from the forked
// child: it is a magic link to the executable of the calling process (still
// gocker's binary between fork and execve), followed even though that file
// is outside the container's root. But that path is resolved through the
// container's /proc, which a container with CAP_SYS_ADMIN could replace
// with a fake one pointing at any binary of its own, then run with all of
// gocker's privileges. And the helper's own binary must not be gocker's
// file on the host: the container can make the command a script starting
// with "#!/proc/self/exe", so that the helper's execve runs the helper's own
// binary again as the container process; a container process can then open
// it through /proc/<pid>/exe and, once it is no longer running, overwrite
// gocker's binary on the host (CVE-2019-5736 in runc; container root has
// CAP_DAC_OVERRIDE).
//
// So Exec copies its binary into a sealed memfd (F_SEAL_WRITE, SHRINK, GROW
// and SEAL: nobody can modify it, not even root) before joining anything,
// and the locked thread, after setns, changes its cwd to gocker's own
// /proc/self/fd directory opened on the host's /proc beforehand. The helper
// is exec'd from the relative path "./<memfd fd>": a magic link resolved in
// the host's procfs, never through the container's filesystem. Its cwd is a
// host directory until it runs: the helper leaves it first thing (chdir "/"),
// becomes non-dumpable (container processes cannot read its /proc entries)
// and always changes to the working directory before execve. A kernel that
// refuses executable memfds (vm.memfd_noexec=2) makes exec fail instead of
// falling back to an unprotected binary.
//
// # Process
//
// Exec waits for the process and returns its exit code (128+N when killed
// by signal N); a command that cannot be found or executed, or any other
// failure of the helper, is a *runtime.InitError (127, 126 or 125). While
// waiting, SIGINT, SIGTERM, SIGHUP, SIGQUIT, SIGUSR1, SIGUSR2 and (without
// TTY) SIGWINCH are forwarded to the process. The process leads a new
// session: without TTY it has no controlling terminal; with TTY a new
// pseudo-terminal (internal/tty) is its stdio and controlling terminal,
// sized like the user's terminal before the process starts, and proxied to
// Stdin/Stdout. The user's terminal is put in raw mode only when Stdin is a
// terminal; otherwise (exec -t without -i) Ctrl-C still reaches gocker,
// which forwards SIGINT.
//
// PHASE 5 CONTRACT — owned by the "exec" track. internal/cli and
// cmd/gocker/main.go rely on the exported API below; keep these signatures.
package nsenter

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"

	"github.com/hamoudiayoub/gocker/internal/runtime"
	"github.com/hamoudiayoub/gocker/internal/types"
)

// ChildCommand is the hidden argv[1] of the exec helper ("gocker exec-init").
const ChildCommand = "exec-init"

// childEnvVar is set to "1" in the helper's environment (its only variable
// in production): ChildMain refuses to run without it.
const childEnvVar = "_GOCKER_EXEC_INIT"

// File descriptors of the helper (see the package comment).
const (
	specFD     = 3
	errorFD    = runtime.ErrorFD // 4
	mountNSFD  = 5               // the container's mount namespace, joined by the helper
	cgroupNSFD = 6               // the container's cgroup namespace (when it is not gocker's)
)

// maxSpec bounds the spec read by the helper.
const maxSpec = 16 << 20

// defaultPath is used when the container environment has no (or an empty) PATH.
const defaultPath = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"

// ExecOptions describe the process to run in a container.
type ExecOptions struct {
	// ID is the full ID of a running container.
	ID string
	// Args is the command and its arguments; Args[0] is resolved against
	// the container's PATH.
	Args []string
	// Env is added to the container's environment (KEY=VALUE, later wins).
	Env []string
	// WorkingDir overrides the container's working directory when set.
	WorkingDir string
	// User overrides the container's user when set (same syntax as -u).
	User string
	// TTY runs the process on a new pseudo-terminal (exec -t); Stdin,
	// Stdout and Stderr are then proxied through it with internal/tty.
	TTY bool
	// Stdio of the process; nil Stdin means /dev/null.
	Stdin  io.Reader
	Stdout io.Writer
	Stderr io.Writer
}

// Exec runs opts.Args in container opts.ID and returns its exit code (128+N
// when killed by signal N). A command that cannot be found or executed
// returns a *runtime.InitError with code 127 or 126, like `run`.
//
// Other errors (invalid options, unknown or stopped container, failure to
// join it) are returned with code -1. Exec needs root and Linux.
func Exec(opts ExecOptions) (int, error) {
	if err := validateOptions(&opts); err != nil {
		return -1, err
	}
	return execContainer(opts)
}

// ChildMain is the entry point of "gocker exec-init", already inside the
// container's namespaces. It never returns.
func ChildMain(args []string) { childMain(args) }

// validateOptions checks opts and cleans WorkingDir.
func validateOptions(opts *ExecOptions) error {
	if opts.ID == "" {
		return errors.New("exec: no container ID")
	}
	if len(opts.Args) == 0 || opts.Args[0] == "" {
		return errors.New("exec: no command specified")
	}
	for _, a := range opts.Args {
		if strings.IndexByte(a, 0) >= 0 {
			return fmt.Errorf("exec: invalid argument %q: contains a NUL byte", a)
		}
	}
	for _, kv := range opts.Env {
		k, _, ok := strings.Cut(kv, "=")
		switch {
		case strings.IndexByte(kv, 0) >= 0:
			return fmt.Errorf("exec: invalid environment variable %q: contains a NUL byte", kv)
		case !ok:
			return fmt.Errorf("exec: invalid environment variable %q: want KEY=VALUE", kv)
		case k == "":
			return fmt.Errorf("exec: invalid environment variable %q: empty name", kv)
		}
	}
	if opts.WorkingDir != "" {
		if !path.IsAbs(opts.WorkingDir) || strings.IndexByte(opts.WorkingDir, 0) >= 0 {
			return fmt.Errorf("exec: invalid working directory %q: it must be an absolute path", opts.WorkingDir)
		}
		opts.WorkingDir = path.Clean(opts.WorkingDir)
	}
	if strings.ContainsAny(opts.User, "\x00\n") {
		return fmt.Errorf("exec: invalid user %q", opts.User)
	}
	return nil
}

// childSpec is what the helper reads on fd 3.
type childSpec struct {
	// Config is the container's config whose Args, Env, WorkingDir, User,
	// TTY and Interactive describe the exec'd process; its security fields
	// (CapAdd, CapDrop, Seccomp, AllowNewPrivileges) are the container's.
	Config types.ContainerConfig `json:"config"`
	// MountNS: the container's mount namespace is open on fd 5 (always for
	// a real container; unit tests run in their own).
	MountNS bool `json:"mountNs,omitempty"`
	// CgroupNS: the container's cgroup namespace is open on fd 6.
	CgroupNS bool `json:"cgroupNs,omitempty"`
}

// buildSpec returns the helper's spec for running opts in the container cfg:
// the container's environment then opts.Env (later wins), the working
// directory opts.WorkingDir, else the container's, else "/", and the user
// opts.User, else the container's.
func buildSpec(cfg *types.ContainerConfig, opts ExecOptions) *childSpec {
	c := *cfg
	c.Args = append([]string(nil), opts.Args...)
	c.Env = mergeEnv(cfg.Env, opts.Env)
	c.WorkingDir = opts.WorkingDir
	if c.WorkingDir == "" {
		c.WorkingDir = cfg.WorkingDir
	}
	if c.WorkingDir == "" {
		c.WorkingDir = "/"
	}
	if opts.User != "" {
		c.User = opts.User
	}
	c.TTY = opts.TTY
	c.Interactive = opts.Stdin != nil
	return &childSpec{Config: c}
}

// mergeEnv returns base with extra applied: a KEY=VALUE entry replaces the
// value of KEY in place, or is appended when KEY is new. Entries without
// "=" or with an empty name are dropped. Neither slice is modified.
func mergeEnv(base, extra []string) []string {
	out := make([]string, 0, len(base)+len(extra))
	index := make(map[string]int, len(base)+len(extra))
	for _, list := range [][]string{base, extra} {
		for _, kv := range list {
			k, _, ok := strings.Cut(kv, "=")
			if !ok || k == "" {
				continue
			}
			if i, seen := index[k]; seen {
				out[i] = kv
				continue
			}
			index[k] = len(out)
			out = append(out, kv)
		}
	}
	return out
}

// withHome returns env with HOME=home appended when env has no HOME entry.
// An explicit HOME, even empty, is kept. env itself is never modified.
func withHome(env []string, home string) []string {
	if _, ok := getenv(env, "HOME"); ok {
		return env
	}
	return append(env[:len(env):len(env)], "HOME="+home)
}

// getenv returns the value of key in env; like getenv(3), the first entry wins.
func getenv(env []string, key string) (string, bool) {
	prefix := key + "="
	for _, kv := range env {
		if strings.HasPrefix(kv, prefix) {
			return kv[len(prefix):], true
		}
	}
	return "", false
}

// setupError is a failure of the helper with the exit code it maps to.
type setupError struct {
	code int
	err  error
}

func (e *setupError) Error() string { return e.err.Error() }
func (e *setupError) Unwrap() error { return e.err }

func failf(code int, format string, a ...any) error {
	return &setupError{code: code, err: fmt.Errorf(format, a...)}
}

// exitCodeOf returns the code carried by err, 125 when it has none.
func exitCodeOf(err error) int {
	var se *setupError
	if errors.As(err, &se) {
		return se.code
	}
	return runtime.ExitSetupFailed
}

// lookPath resolves name like execvp(3) in the container environment env,
// in the current filesystem (the container's root in the helper). A name
// containing "/" is returned as is; an empty PATH element is the current
// directory. canExec tells whether the container user may execute a regular
// file found in PATH; others are skipped. The error is a *setupError: 127
// when nothing matches, 126 when only non-executable files match.
// exec.LookPath is not used: it reads the PATH of this process, not env's.
func lookPath(name string, env []string, canExec func(fs.FileInfo) bool) (string, error) {
	if name == "" {
		return "", failf(runtime.ExitSetupFailed, "exec: empty command name")
	}
	if strings.Contains(name, "/") {
		return name, nil
	}
	dirs := defaultPath
	if p, ok := getenv(env, "PATH"); ok && p != "" {
		dirs = p
	}
	var denied string
	for _, dir := range filepath.SplitList(dirs) {
		if dir == "" {
			dir = "."
		}
		p := filepath.Join(dir, name)
		if !strings.Contains(p, "/") {
			p = "./" + p // keep a relative match from being searched in PATH again
		}
		fi, err := os.Stat(p)
		if err != nil || fi.IsDir() {
			continue
		}
		if canExec(fi) {
			return p, nil
		}
		if denied == "" {
			denied = p
		}
	}
	if denied != "" {
		return "", failf(runtime.ExitNotExecutable, "exec: %q: permission denied (%s is not executable)", name, denied)
	}
	return "", failf(runtime.ExitNotFound, "exec: %q: executable file not found in $PATH", name)
}

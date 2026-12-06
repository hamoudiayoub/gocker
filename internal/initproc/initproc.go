// Package initproc runs inside the container, in the re-executed child
// ("gocker init <id>"), before the container program replaces it via execve.
//
// Sequence (see "How it works" in the README): refuse unless started by the runtime,
// mark the pipes close-on-exec, block until the go signal on fd 3,
// unshare the cgroup namespace (when runtime.UnshareCgroupEnv says so),
// load config.json, set the hostname, bring lo up (own network namespace
// only), rootfs.Setup (pivot_root, cgroup2 on /sys/fs/cgroup), resolve
// ContainerConfig.User against the container's /etc/passwd and /etc/group
// (internal/user) and add HOME=<home> to the environment when it has no
// HOME, chdir (still as root, like runc), resolve Args[0] in the container
// PATH, security.Finalize (bounding set, no_new_privs, seccomp, setgroups,
// setgid, setuid, capabilities), execve. Any failure
// after the go signal is reported on fd 4 with the runtime wire format and
// an exit code: 127 not found, 126 not executable, 125 anything else (an
// unknown user or group included: "unable to find user nobody2: no matching
// entries in passwd file", like Docker).
//
// The PATH lookup already judges executability as the container user would
// (owner, group or other x bit against the user's uid, gid and groups), so
// that a file only root may run is skipped like execvp(3) skips it, and
// reported 126 when nothing else matches. ACLs and directory search
// permissions are left to execve, whose EACCES is reported 126 as well.
//
// With --init (ContainerConfig.Init), init does not execve: like tini it
// stays PID 1, forks the program (own process group, terminal foreground
// with a TTY), relays every catchable signal to it, reaps all its children
// (orphans included) and exits with the program's code (128+N if killed by
// signal N). init keeps uid 0 but confines itself first with
// security.FinalizeInit (bounding set, no_new_privs, seccomp, capabilities
// reduced to the container's set plus CAP_SETUID, CAP_SETGID and CAP_KILL,
// non-dumpable), which the program inherits through fork; the program is
// started as the container user (SysProcAttr.Credential: the forked child
// sets its groups, gid and uid between fork and execve) with the same
// environment, HOME included, and ends up with the capabilities Finalize
// would give it. A start failure is reported on fd 4 as above; on success
// init closes fd 4 itself, so the parent's Resume still reads EOF = success.
//
// Threads: the Go runtime is already multi-threaded when Main runs. Most
// namespaces were created by clone(2) for the whole process before any
// thread existed, and Go threads share cwd and root (CLONE_FS). The cgroup
// namespace is the exception when the child was born in its cgroup:
// unshare(CLONE_NEWCGROUP) only moves the calling thread. So the init child
// locks its main goroutine to the main thread from init(), checks that it
// runs there, and does the unshare, the cgroup2 mount (whose root is the
// mounting thread's cgroup namespace root), the security setup, the execve
// and the --init fork on that thread.
//
// Identity and confinement: capabilities, no_new_privs and the seccomp
// filter are per-thread in the kernel, and so are setuid(2), setgid(2) and
// setgroups(2). security.Finalize runs on the locked main thread, the one
// that execs (see its documentation for the order and what applies to the
// other threads: the user switch through the syscall package's
// process-wide set*id, the filter through SECCOMP_FILTER_FLAG_TSYNC).
// Namespaces are not affected.
//
// PHASE 1 CONTRACT — owned by the "runtime" track. cmd/gocker/main.go calls Main.
package initproc

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/hamoudiayoub/gocker/internal/runtime"
	"github.com/hamoudiayoub/gocker/internal/types"
	"github.com/hamoudiayoub/gocker/internal/user"
)

// defaultPath is used when the container environment has no (or an empty) PATH.
const defaultPath = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"

// Main is the entry point of "gocker init <id>". It never returns: on
// success the process image is replaced by the container program; on error
// the message is written to fd 4 (the error pipe) and the process exits
// with the matching code (127, 126 or 125). Run by hand (no _GOCKER_INIT=1)
// or after the parent gave up, it exits 1 without reporting anything.
func Main(args []string) {
	os.Exit(run(args, hostSystem()))
}

// system holds the privileged steps of the setup, replaced by fakes in tests
// so that they never touch the host hostname, network, mounts or the
// identity of a real process.
type system struct {
	loadConfig func(id string) (*types.ContainerConfig, error)
	// unshareCgroupNS moves the calling thread to a new cgroup namespace.
	unshareCgroupNS func() error
	sethostname     func(name string) error
	loopbackUp      func() error
	setupRootfs     func(cfg *types.ContainerConfig, rootfsPath string) error
	// lookupUser resolves ContainerConfig.User once the container root is
	// "/" (after setupRootfs).
	lookupUser func(spec string) (user.User, error)
	// finalize gives the calling thread the container process's identity
	// and confinement (security.Finalize), right before execve.
	finalize func(cfg *types.ContainerConfig, u user.User) error
	// confineInit confines init itself in --init mode before it forks the
	// program (security.FinalizeInit).
	confineInit func(cfg *types.ContainerConfig) error
	// startProgram forks and execs the --init program (path, cfg.Args,
	// cfg.Env) as u and returns its PID once execve has succeeded.
	startProgram func(path string, cfg *types.ContainerConfig, u user.User) (int, error)
}

// withHome returns env with HOME=home appended when env has no HOME entry.
// An explicit HOME, even empty, is kept. env itself is never modified.
func withHome(env []string, home string) []string {
	if _, ok := getenv(env, "HOME"); ok {
		return env
	}
	return append(env[:len(env):len(env)], "HOME="+home)
}

// setupError is a failure with the exit code it maps to.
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

// checkInvocation refuses to run unless started by the runtime.
func checkInvocation(args []string) error {
	if os.Getenv(runtime.InitEnv) != "1" {
		return errors.New("internal command, run by gocker itself to start a container")
	}
	if len(args) != 1 {
		return fmt.Errorf("expected exactly one argument (the container ID), got %d", len(args))
	}
	return nil
}

// getenv returns the value of key in env. Like getenv(3) in the container
// program, the first KEY= entry wins.
func getenv(env []string, key string) (string, bool) {
	prefix := key + "="
	for _, kv := range env {
		if strings.HasPrefix(kv, prefix) {
			return kv[len(prefix):], true
		}
	}
	return "", false
}

// searchPath returns the PATH of env, or defaultPath when unset or empty.
func searchPath(env []string) string {
	if p, ok := getenv(env, "PATH"); ok && p != "" {
		return p
	}
	return defaultPath
}

// lookPath resolves name like execvp(3) in the container environment env,
// in the current filesystem (call it after pivot_root). A name containing
// "/" is returned as is. An empty PATH element means the current directory.
// exec.LookPath is not used because it reads the PATH of this process (the
// host's), not the container's.
//
// canExec tells whether a regular file found in PATH may be executed (by
// the container user, see executableBy): others are skipped.
//
// The error is a *setupError: 127 when nothing matches, 126 when only
// non-executable files match (like a shell's "permission denied").
func lookPath(name string, env []string, canExec func(fs.FileInfo) bool) (string, error) {
	if name == "" {
		return "", failf(runtime.ExitSetupFailed, "exec: empty command name")
	}
	if strings.Contains(name, "/") {
		return name, nil
	}
	var denied string
	for _, dir := range filepath.SplitList(searchPath(env)) {
		if dir == "" {
			dir = "."
		}
		p := filepath.Join(dir, name)
		if !strings.Contains(p, "/") {
			p = "./" + p // keep a relative match from being searched again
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

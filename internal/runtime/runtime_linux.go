package runtime

import (
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	goruntime "runtime"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"

	"github.com/hamoudiayoub/gocker/internal/types"
)

// start implements Start. namespaces=false keeps the child in the caller's
// namespaces: unit tests use it to exercise the pipe protocol without root.
func start(opts StartOptions, namespaces bool) (*Process, error) {
	cfg := opts.Config
	if cfg == nil || cfg.ID == "" {
		return nil, errors.New("runtime: start: a config with an ID is required")
	}

	attr := &syscall.SysProcAttr{}
	intoCgroup := opts.CgroupDir != nil
	if namespaces {
		attr.Cloneflags = cloneFlags(cfg.NetworkMode, intoCgroup)
	}
	if opts.CgroupDir != nil {
		// clone3(CLONE_INTO_CGROUP): the child is born in the container
		// cgroup, so its limits apply from the first instruction.
		attr.UseCgroupFD = true
		attr.CgroupFD = int(opts.CgroupDir.Fd())
	}
	// Always a new session (see Start): out of the caller's terminal job
	// control, so the container only gets the signals the CLI forwards.
	attr.Setsid = true
	if cfg.TTY {
		// The pty slave on the child's fd 0 becomes the controlling
		// terminal of that session (TIOCSCTTY). Ctty is a child fd number.
		if f, ok := opts.Stdin.(*os.File); !ok || f == nil {
			return nil, errors.New("runtime: start: TTY mode needs the pty slave (*os.File) as Stdin")
		}
		attr.Setctty = true
		attr.Ctty = 0
	}
	// No Pdeathsig, on purpose:
	//  - Go's fork code records the parent PID and, right after
	//    prctl(PR_SET_PDEATHSIG), kills the child if getppid() differs.
	//    With CLONE_NEWPID getppid() returns 0 in the child (its parent is
	//    outside its PID namespace), so the child would kill itself at once
	//    (see syscall/exec_linux.go, "Signal self if parent is already dead").
	//  - The signal fires when the *thread* that forked exits, not the
	//    process. Go may retire that thread (a goroutine exiting while
	//    locked to it, e.g. netns code in phase 4), killing a healthy
	//    container. Making it reliable needs a goroutine locked to its
	//    thread for the container's whole life.
	// Parent death before Resume is already handled by the sync pipe (the
	// child reads EOF and exits). After execve, a foreground CLI killed by
	// SIGKILL leaves the container running (signals it can catch are
	// forwarded by the CLI); `ps` reconciliation marks it stopped once it
	// exits. Whether a container must die with its shim is a phase 2
	// decision; if so, initproc can call prctl(PR_SET_PDEATHSIG) itself
	// before ReceiveGo, with the shim forking from a locked thread.

	syncR, syncW, err := os.Pipe()
	if err != nil {
		return nil, fmt.Errorf("runtime: sync pipe: %w", err)
	}
	errR, errW, err := os.Pipe()
	if err != nil {
		syncR.Close()
		syncW.Close()
		return nil, fmt.Errorf("runtime: error pipe: %w", err)
	}

	// init runs from a sealed in-memory copy of gocker's binary, never from
	// the file on the host (CVE-2019-5736 in runc): a container whose program
	// is a script starting with "#!/proc/self/exe" would otherwise run
	// gocker's own file as a container process, which other container
	// processes could then reopen through /proc/<pid>/exe and overwrite once
	// it exits. "/proc/self/fd/N" is resolved by the child before it execs,
	// in the host's /proc: nothing of the container is involved yet.
	exe, err := sealedSelf()
	if err != nil {
		syncR.Close()
		syncW.Close()
		errR.Close()
		errW.Close()
		return nil, err
	}
	defer exe.Close() // the child execs it before Start returns
	cmd := exec.Command(fmt.Sprintf("/proc/self/fd/%d", exe.Fd()), "init", cfg.ID)
	// Keep the caller's environment (GOCKER_ROOT in particular): the child
	// reloads config.json through paths. The container program never sees
	// it: initproc execs with cfg.Env only.
	cmd.Env = childEnv(os.Environ(), namespaces && intoCgroup)
	cmd.Stdin = opts.Stdin
	cmd.Stdout = opts.Stdout
	cmd.Stderr = opts.Stderr
	cmd.ExtraFiles = []*os.File{syncR, errW} // fd SyncFD and ErrorFD in the child
	cmd.SysProcAttr = attr

	err = cmd.Start()
	goruntime.KeepAlive(opts.CgroupDir) // its fd must stay open until the fork

	// Close our copies of the child's ends at once: otherwise the error
	// pipe never reaches EOF, and a dead child would not make the sync
	// pipe write fail.
	syncR.Close()
	errW.Close()
	if err != nil {
		syncW.Close()
		errR.Close()
		return nil, fmt.Errorf("runtime: start init of container %s: %w", cfg.ShortID(), err)
	}
	return &Process{pid: cmd.Process.Pid, cmd: cmd, syncW: syncW, errR: errR}, nil
}

// sealedSeals forbid any write, resize or seal change of the binary copy,
// for everyone, root included.
const sealedSeals = unix.F_SEAL_SEAL | unix.F_SEAL_SHRINK | unix.F_SEAL_GROW | unix.F_SEAL_WRITE

// sealedSelf copies gocker's own binary (selfExe) into a new executable,
// close-on-exec memfd and seals it. A kernel refusing executable memfds
// (vm.memfd_noexec=2) makes container start fail rather than fall back to
// the unprotected file.
func sealedSelf() (*os.File, error) {
	src, err := os.Open(selfExe)
	if err != nil {
		return nil, fmt.Errorf("runtime: open gocker's binary: %w", err)
	}
	defer src.Close()
	flags := unix.MFD_CLOEXEC | unix.MFD_ALLOW_SEALING
	fd, err := unix.MemfdCreate("gocker-init", flags|unix.MFD_EXEC)
	if err == unix.EINVAL { // MFD_EXEC needs Linux 6.3; memfds were executable before
		fd, err = unix.MemfdCreate("gocker-init", flags)
	}
	if err != nil {
		return nil, fmt.Errorf("runtime: memfd_create for init's binary: %w", err)
	}
	f := os.NewFile(uintptr(fd), "memfd:gocker-init")
	if _, err := io.Copy(f, src); err != nil {
		f.Close()
		return nil, fmt.Errorf("runtime: copy gocker's binary to a memfd: %w", err)
	}
	if _, err := unix.FcntlInt(f.Fd(), unix.F_ADD_SEALS, sealedSeals); err != nil {
		f.Close()
		return nil, fmt.Errorf("runtime: seal init's binary: %w", err)
	}
	return f, nil
}

// cloneFlags returns the namespaces created for a container by clone(2).
//
// CLONE_NEWCGROUP is left out when the child is born in its own cgroup
// (intoCgroup): a cgroup namespace created by clone is rooted at the
// caller's cgroup, not at the CLONE_INTO_CGROUP target, so init unshares it
// itself once it runs in its cgroup (see UnshareCgroupEnv).
func cloneFlags(networkMode string, intoCgroup bool) uintptr {
	flags := uintptr(unix.CLONE_NEWPID | unix.CLONE_NEWNS | unix.CLONE_NEWUTS | unix.CLONE_NEWIPC)
	if !intoCgroup {
		flags |= unix.CLONE_NEWCGROUP
	}
	if networkMode != types.NetworkHost {
		flags |= unix.CLONE_NEWNET
	}
	return flags
}

// childEnv returns the environment of the init child: the caller's
// environment (GOCKER_ROOT in particular), without any inherited copy of
// the runtime's own variables, plus InitEnv=1 and, when unshareCgroup is
// set, UnshareCgroupEnv=1. Stale copies are dropped because the first
// KEY= entry wins in the child: an inherited _GOCKER_INIT=0 would make init
// refuse to run, an inherited _GOCKER_UNSHARE_CGROUPNS=1 would nest a
// needless cgroup namespace.
func childEnv(environ []string, unshareCgroup bool) []string {
	env := make([]string, 0, len(environ)+2)
	for _, kv := range environ {
		if strings.HasPrefix(kv, InitEnv+"=") || strings.HasPrefix(kv, UnshareCgroupEnv+"=") {
			continue
		}
		env = append(env, kv)
	}
	env = append(env, InitEnv+"=1")
	if unshareCgroup {
		env = append(env, UnshareCgroupEnv+"=1")
	}
	return env
}

// statusCode converts the status of a reaped process to a shell-style code.
func statusCode(st *os.ProcessState) int {
	ws, ok := st.Sys().(syscall.WaitStatus)
	if !ok {
		return st.ExitCode()
	}
	return WaitStatusCode(ws)
}

// WaitStatusCode converts a wait(2) status to a shell-style exit code: the
// exit status, or 128+N when killed by signal N (-1 for a stopped or
// continued process). initproc uses it for the --init exit status.
func WaitStatusCode(ws syscall.WaitStatus) int {
	switch {
	case ws.Exited():
		return ws.ExitStatus()
	case ws.Signaled():
		return 128 + int(ws.Signal())
	default:
		return -1
	}
}

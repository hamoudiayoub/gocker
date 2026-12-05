package nsenter

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	goruntime "runtime"
	"strconv"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/hamoudiayoub/gocker/internal/cgroups"
	"github.com/hamoudiayoub/gocker/internal/container"
	"github.com/hamoudiayoub/gocker/internal/paths"
	"github.com/hamoudiayoub/gocker/internal/runtime"
	"github.com/hamoudiayoub/gocker/internal/tty"
	"github.com/hamoudiayoub/gocker/internal/types"
)

const (
	// ioDrain is how long Wait keeps copying non-*os.File stdio after the
	// process exited (a background child may hold the pipes open).
	ioDrain = 2 * time.Second
	// ttyDrain is how long the pty proxy may run after the process exited
	// before the master is closed (same reason).
	ttyDrain = 2 * time.Second
)

// extraChildEnv is added to the helper's environment; unit tests only.
var extraChildEnv []string

// childEnviron is the helper's whole environment: nothing of gocker's
// (the process's environment comes from the spec).
func childEnviron() []string {
	return append([]string{childEnvVar + "=1"}, extraChildEnv...)
}

// execContainer implements Exec for a validated opts.
func execContainer(opts ExecOptions) (int, error) {
	store := container.NewStore(paths.ContainersDir())
	cfg, err := store.LoadConfig(opts.ID)
	if err != nil {
		return -1, err
	}
	st, err := store.LoadState(opts.ID)
	if err != nil {
		return -1, err
	}
	if err := checkRunning(cfg, st); err != nil {
		return -1, err
	}
	t, err := openTarget(cfg, st.Pid, st.PidStartTime)
	if err != nil {
		return -1, err
	}
	defer t.close()
	if t.cgroupDir, err = cgroups.Default().Open(cfg.ID); err != nil {
		return -1, fmt.Errorf("container %s: %w", cfg.ShortID(), err)
	}
	return runInTarget(t, buildSpec(cfg, opts), opts)
}

// checkRunning returns an error unless st says the container runs and its
// PID 1 is still the process recorded there.
func checkRunning(cfg *types.ContainerConfig, st *types.ContainerState) error {
	switch {
	case st.Status == types.StatusPaused:
		return fmt.Errorf("container %s is paused", cfg.ShortID())
	case st.Status != types.StatusRunning || st.Pid <= 0 || !container.ProcessAlive(st.Pid, st.PidStartTime):
		return fmt.Errorf("container %s is not running", cfg.ShortID())
	}
	return nil
}

// namespace is one namespace joined by the locked thread.
type namespace struct {
	name string // as in /proc/<pid>/ns
	flag int    // CLONE_NEW*
	file *os.File
}

// threadNamespaces are joined in this order by the locked thread. The
// mount and cgroup namespaces are joined by the helper itself (see the
// package comment): the helper must be exec'd from gocker's mount
// namespace, where the kernel finds its ELF interpreter when gocker is
// dynamically linked (cgo builds).
var threadNamespaces = []struct {
	name string
	flag int
}{
	{"ipc", unix.CLONE_NEWIPC},
	{"uts", unix.CLONE_NEWUTS},
	{"net", unix.CLONE_NEWNET},
	{"pid", unix.CLONE_NEWPID},
}

// target is where the process is started: open handles taken before
// anything is joined.
type target struct {
	namespaces []namespace // joined by the locked thread, in order
	mountNS    *os.File    // joined by the helper
	cgroupNS   *os.File    // joined by the helper; nil: stay in gocker's
	cgroupDir  *os.File    // clone3 CLONE_INTO_CGROUP; nil: gocker's cgroup
}

func (t *target) close() {
	for _, ns := range t.namespaces {
		ns.file.Close()
	}
	if t.mountNS != nil {
		t.mountNS.Close()
	}
	if t.cgroupNS != nil {
		t.cgroupNS.Close()
	}
	if t.cgroupDir != nil {
		t.cgroupDir.Close()
	}
}

// openTarget opens the namespaces of the container's PID 1 (pid, started
// at startTime). Every namespace gocker creates must differ from gocker's
// own: the network namespace is only skipped (shared) for --network host;
// any other match means pid is not the container's init, and nothing is run.
func openTarget(cfg *types.ContainerConfig, pid int, startTime uint64) (_ *target, err error) {
	short := cfg.ShortID()
	// This handle pins the process: once PID 1 exits, every openat below
	// fails, even if its PID is reused meanwhile. Checking the start time
	// after opening it proves that it is the container's PID 1.
	dir, err := unix.Open("/proc/"+strconv.Itoa(pid), unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("container %s is not running", short)
	}
	defer unix.Close(dir)
	if !container.ProcessAlive(pid, startTime) {
		return nil, fmt.Errorf("container %s is not running", short)
	}

	t := &target{}
	defer func() {
		if err != nil {
			t.close()
		}
	}()
	open := func(name string) (*os.File, bool, error) {
		fd, err := unix.Openat(dir, "ns/"+name, unix.O_RDONLY|unix.O_CLOEXEC, 0)
		if err != nil {
			return nil, false, fmt.Errorf("container %s: open /proc/%d/ns/%s: %w", short, pid, name, err)
		}
		f := os.NewFile(uintptr(fd), "/proc/"+strconv.Itoa(pid)+"/ns/"+name)
		same, err := sameAsOurs(f, name)
		if err != nil {
			f.Close()
			return nil, false, fmt.Errorf("container %s: %w", short, err)
		}
		if !same {
			return f, false, nil
		}
		f.Close()
		if name == "net" && cfg.NetworkMode == types.NetworkHost {
			return nil, true, nil
		}
		return nil, true, fmt.Errorf("container %s: PID %d is in gocker's own %s namespace: refusing to run a command outside the container", short, pid, name)
	}
	for _, ns := range threadNamespaces {
		f, shared, err := open(ns.name)
		if err != nil {
			return nil, err
		}
		if !shared {
			t.namespaces = append(t.namespaces, namespace{name: ns.name, flag: ns.flag, file: f})
		}
	}
	if t.mountNS, _, err = open("mnt"); err != nil {
		return nil, err
	}
	if t.cgroupNS, _, err = open("cgroup"); err != nil {
		return nil, err
	}
	return t, nil
}

// sameAsOurs reports whether the namespace open on f is gocker's own (its
// main thread's): same nsfs device and inode.
func sameAsOurs(f *os.File, name string) (bool, error) {
	var theirs, ours unix.Stat_t
	if err := unix.Fstat(int(f.Fd()), &theirs); err != nil {
		return false, fmt.Errorf("fstat %s: %w", f.Name(), err)
	}
	if err := unix.Stat("/proc/self/ns/"+name, &ours); err != nil {
		return false, fmt.Errorf("stat /proc/self/ns/%s: %w", name, err)
	}
	return theirs.Dev == ours.Dev && theirs.Ino == ours.Ino, nil
}

// runInTarget starts the helper in t with spec, sends it the spec and
// waits for the process (see Exec for the result).
func runInTarget(t *target, spec *childSpec, opts ExecOptions) (int, error) {
	exe, err := helperExecutable()
	if err != nil {
		return -1, err
	}
	defer exe.Close()
	// gocker's fd table on the host's /proc, the helper's cwd at exec time.
	fdDir, err := os.Open("/proc/self/fd")
	if err != nil {
		return -1, fmt.Errorf("exec: %w", err)
	}
	defer fdDir.Close()

	streams, err := newStdio(opts)
	if err != nil {
		return -1, err
	}
	defer streams.close()

	specR, specW, err := os.Pipe()
	if err != nil {
		return -1, fmt.Errorf("exec: spec pipe: %w", err)
	}
	errR, errW, err := os.Pipe()
	if err != nil {
		specR.Close()
		specW.Close()
		return -1, fmt.Errorf("exec: error pipe: %w", err)
	}
	extra := []*os.File{specR, errW, t.mountNS} // fd 3, 4 and 5 (nil: fd 5 closed)
	spec.MountNS = t.mountNS != nil
	if t.cgroupNS != nil {
		extra = append(extra, t.cgroupNS) // fd 6
		spec.CgroupNS = true
	}

	// Always a new session: out of the user's terminal job control, so
	// the process only gets the signals forwarded below (with TTY, the pty
	// slave on fd 0 becomes its controlling terminal).
	attr := &syscall.SysProcAttr{Setsid: true}
	if opts.TTY {
		attr.Setctty = true
		attr.Ctty = 0
	}
	if t.cgroupDir != nil {
		attr.UseCgroupFD = true
		attr.CgroupFD = int(t.cgroupDir.Fd())
	}
	cmd := &exec.Cmd{
		// Relative to the cwd set by the locked thread: the sealed copy,
		// through the host's /proc (see the package comment).
		Path:        "./" + strconv.Itoa(int(exe.Fd())),
		Args:        []string{"gocker", ChildCommand},
		Env:         childEnviron(),
		Stdin:       streams.in,
		Stdout:      streams.out,
		Stderr:      streams.err,
		ExtraFiles:  extra,
		SysProcAttr: attr,
		WaitDelay:   ioDrain,
	}

	// Catch the signals before the process exists so that none is lost.
	sigCh := make(chan os.Signal, 32)
	signal.Notify(sigCh, forwardedSignals(opts.TTY)...)
	defer signal.Stop(sigCh)

	err = startInNamespaces(t, cmd, int(fdDir.Fd()))
	goruntime.KeepAlive(exe)
	goruntime.KeepAlive(fdDir)
	// Close our copies of the helper's ends: otherwise the error pipe never
	// reaches EOF and a dead helper would not make the spec write fail.
	specR.Close()
	errW.Close()
	streams.closeChildSide()
	if err != nil {
		specW.Close()
		errR.Close()
		return -1, fmt.Errorf("exec: start the helper in the container: %w", err)
	}

	werr := writeSpec(specW, spec)
	specW.Close()
	report, rerr := runtime.ReadInitError(errR)
	errR.Close()
	if report != nil || rerr != nil || werr != nil {
		if report == nil {
			_ = cmd.Process.Kill()
		}
		code, _ := waitCode(cmd)
		switch {
		case report != nil:
			return report.ExitCode, report
		case rerr != nil:
			return runtime.ExitSetupFailed, &runtime.InitError{ExitCode: runtime.ExitSetupFailed, Message: rerr.Error()}
		default:
			return runtime.ExitSetupFailed, &runtime.InitError{
				ExitCode: runtime.ExitSetupFailed,
				Message:  fmt.Sprintf("exec helper exited before reading its spec (exit code %d): %v", code, werr),
			}
		}
	}

	// The command runs.
	stopForward := forwardSignals(sigCh, cmd.Process)
	var proxyDone chan error
	restore := func() {}
	if streams.pair != nil {
		if in, ok := opts.Stdin.(*os.File); ok && in != nil && tty.IsTerminal(in) {
			if r, err := tty.MakeRaw(in); err == nil {
				restore = r
			}
		}
		proxyDone = make(chan error, 1)
		go func() { proxyDone <- tty.Proxy(streams.pair.Master, opts.Stdin, opts.Stdout, streams.term) }()
	}
	code, err := waitCode(cmd)
	stopForward()
	if proxyDone != nil {
		// The proxy ends with EIO once every slave descriptor is closed; a
		// background child of the command may still hold one.
		select {
		case <-proxyDone:
		case <-time.After(ttyDrain):
			streams.pair.Master.Close()
		}
	}
	restore()
	return code, err
}

// startInNamespaces joins t's namespaces on a locked thread and starts cmd
// from it. That thread is then discarded (see the package comment).
//
// The thread stays in gocker's mount namespace (the helper joins the
// container's); its private cwd is gocker's /proc/self/fd, against which
// cmd.Path is resolved.
func startInNamespaces(t *target, cmd *exec.Cmd, cwd int) error {
	fds := make([]int, len(t.namespaces))
	for i, ns := range t.namespaces {
		fds[i] = int(ns.file.Fd())
	}
	done := make(chan error, 1)
	go func() {
		// Never unlocked: the goroutine exits locked, so the runtime
		// terminates this thread with its namespaces instead of reusing it.
		goruntime.LockOSThread()
		done <- func() error {
			// A private cwd: the Fchdir below must not move gocker's.
			if err := unix.Unshare(unix.CLONE_FS); err != nil {
				return fmt.Errorf("unshare(CLONE_FS): %w", err)
			}
			for i, ns := range t.namespaces {
				if err := unix.Setns(fds[i], ns.flag); err != nil {
					return fmt.Errorf("setns %s namespace: %w", ns.name, err)
				}
			}
			if err := unix.Fchdir(cwd); err != nil {
				return fmt.Errorf("fchdir to gocker's /proc/self/fd: %w", err)
			}
			return cmd.Start()
		}()
	}()
	err := <-done
	goruntime.KeepAlive(t)
	return err
}

// helperExecutable returns a sealed in-memory copy of gocker's binary, the
// helper's executable (CVE-2019-5736, see the package comment).
func helperExecutable() (*os.File, error) {
	src, err := os.Open("/proc/self/exe")
	if err != nil {
		return nil, fmt.Errorf("exec: open gocker's binary: %w", err)
	}
	defer src.Close()
	f, err := sealedCopy(src, "gocker-exec")
	if err != nil {
		return nil, fmt.Errorf("exec: sealed copy of gocker's binary (an executable memfd, refused when vm.memfd_noexec=2): %w", err)
	}
	return f, nil
}

// sealedCopySeals are the seals of the helper's binary: no write, resize or
// further seal change, by anyone.
const sealedCopySeals = unix.F_SEAL_SEAL | unix.F_SEAL_SHRINK | unix.F_SEAL_GROW | unix.F_SEAL_WRITE

// sealedCopy copies src into a new executable memfd (close-on-exec) and
// seals it with sealedCopySeals.
func sealedCopy(src io.Reader, name string) (*os.File, error) {
	flags := unix.MFD_CLOEXEC | unix.MFD_ALLOW_SEALING
	fd, err := unix.MemfdCreate(name, flags|unix.MFD_EXEC)
	if err == unix.EINVAL { // MFD_EXEC needs Linux 6.3: executable by default before
		fd, err = unix.MemfdCreate(name, flags)
	}
	if err != nil {
		return nil, fmt.Errorf("memfd_create: %w", err)
	}
	f := os.NewFile(uintptr(fd), "memfd:"+name)
	if _, err := io.Copy(f, src); err != nil {
		f.Close()
		return nil, fmt.Errorf("copy to memfd: %w", err)
	}
	if _, err := unix.FcntlInt(f.Fd(), unix.F_ADD_SEALS, sealedCopySeals); err != nil {
		f.Close()
		return nil, fmt.Errorf("seal memfd: %w", err)
	}
	return f, nil
}

// writeSpec sends spec on the spec pipe.
func writeSpec(w io.Writer, spec *childSpec) error {
	data, err := json.Marshal(spec)
	if err != nil {
		return fmt.Errorf("encode spec: %w", err)
	}
	if _, err := w.Write(data); err != nil {
		return fmt.Errorf("write spec: %w", err)
	}
	return nil
}

// waitCode waits for cmd and returns its shell-style exit code. The error
// is non-nil only when no status was collected: copy errors of
// non-*os.File stdio, or the ioDrain timeout, are ignored.
func waitCode(cmd *exec.Cmd) (int, error) {
	err := cmd.Wait()
	if cmd.ProcessState == nil {
		return -1, fmt.Errorf("exec: wait for the process: %w", err)
	}
	if ws, ok := cmd.ProcessState.Sys().(syscall.WaitStatus); ok {
		return runtime.WaitStatusCode(ws), nil
	}
	return cmd.ProcessState.ExitCode(), nil
}

// forwardedSignals are relayed to the process while it runs. With a TTY,
// SIGWINCH is not: the proxy resizes the pty, and the kernel then signals
// the terminal's foreground process group itself.
func forwardedSignals(ttyMode bool) []os.Signal {
	sigs := []os.Signal{
		unix.SIGINT, unix.SIGTERM, unix.SIGHUP, unix.SIGQUIT, unix.SIGUSR1, unix.SIGUSR2,
	}
	if !ttyMode {
		sigs = append(sigs, unix.SIGWINCH)
	}
	return sigs
}

// forwardSignals relays the signals received on ch to p until the returned
// function is called (which waits for the relay to stop).
func forwardSignals(ch <-chan os.Signal, p *os.Process) (stop func()) {
	quit := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			select {
			case <-quit:
				return
			case sig := <-ch:
				// After exit (os.ErrProcessDone) there is nothing to do.
				_ = p.Signal(sig)
			}
		}
	}()
	return func() {
		close(quit)
		<-done
	}
}

// stdio is the helper's standard streams.
type stdio struct {
	in        io.Reader
	out, err  io.Writer
	pair      *tty.Pair // TTY mode
	term      *os.File  // the user's terminal (TTY mode), nil if none
	childSide []*os.File
}

// newStdio prepares the process's streams: the slave of a new pty with a
// TTY, opts' streams otherwise. A nil stream is the host's /dev/null,
// opened here: left nil, exec.Cmd would open it from the thread already in
// the container's mount namespace, i.e. the container's /dev/null (which
// the container controls: a FIFO there would block gocker).
func newStdio(opts ExecOptions) (*stdio, error) {
	s := &stdio{}
	if opts.TTY {
		pair, err := tty.Open()
		if err != nil {
			return nil, fmt.Errorf("exec: allocate a pseudo-terminal: %w", err)
		}
		s.pair = pair
		s.in, s.out, s.err = pair.Slave, pair.Slave, pair.Slave
		s.childSide = []*os.File{pair.Slave}
		s.term = terminalOf(opts.Stdin, opts.Stdout)
		if s.term != nil {
			// Before the process starts, so that its first TIOCGWINSZ is
			// right; the proxy keeps it in sync afterwards.
			_ = tty.CopySize(s.term, pair.Master)
		}
		return s, nil
	}
	s.in, s.out, s.err = opts.Stdin, opts.Stdout, opts.Stderr
	if s.in == nil || s.out == nil || s.err == nil {
		null, err := os.OpenFile(os.DevNull, os.O_RDWR, 0)
		if err != nil {
			return nil, fmt.Errorf("exec: %w", err)
		}
		s.childSide = append(s.childSide, null)
		if s.in == nil {
			s.in = null
		}
		if s.out == nil {
			s.out = null
		}
		if s.err == nil {
			s.err = null
		}
	}
	return s, nil
}

// closeChildSide closes gocker's copies of the files given to the helper.
func (s *stdio) closeChildSide() {
	for _, f := range s.childSide {
		f.Close()
	}
	s.childSide = nil
}

func (s *stdio) close() {
	s.closeChildSide()
	if s.pair != nil {
		s.pair.Close()
	}
}

// terminalOf returns the first of in and out that is a terminal, or nil.
func terminalOf(in io.Reader, out io.Writer) *os.File {
	for _, v := range []any{in, out} {
		if f, ok := v.(*os.File); ok && f != nil && tty.IsTerminal(f) {
			return f
		}
	}
	return nil
}

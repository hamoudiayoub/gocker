package cli

import (
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"time"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	"github.com/hamoudiayoub/gocker/internal/container"
	"github.com/hamoudiayoub/gocker/internal/runtime"
	"github.com/hamoudiayoub/gocker/internal/types"
)

// defaultPath is the container PATH when -e PATH=... is not given (Docker's default).
const defaultPath = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"

// Hooks replaced by tests: no unit test may create namespaces.
var (
	geteuid        = os.Geteuid
	startContainer = func(opts runtime.StartOptions) (containerProcess, error) {
		p, err := runtime.Start(opts)
		if err != nil {
			return nil, err
		}
		return p, nil
	}
)

// containerProcess is the part of *runtime.Process used by run.
type containerProcess interface {
	Pid() int
	Resume() error
	Abort() error
	Signal(os.Signal) error
	Wait() (int, error)
}

// runOptions are the parsed flags and arguments of `gocker run`.
type runOptions struct {
	rootfs      string
	name        string
	hostname    string
	env         []string
	workdir     string
	network     string
	autoRemove  bool
	interactive bool
	args        []string
}

// laterFlags are accepted by the parser (hidden) only to reject them with a
// clear message instead of "unknown flag".
var laterFlags = []struct {
	name, short, phase string
	isBool             bool
}{
	{"detach", "d", "phase 2", true},
	{"memory", "m", "phase 2", false},
	{"cpus", "", "phase 2", false},
	{"pids-limit", "", "phase 2", false},
	{"init", "", "phase 2", true},
	{"publish", "p", "phase 4", false},
	{"tty", "t", "phase 5", true},
	{"volume", "v", "phase 5", false},
	{"user", "u", "phase 5", false},
}

func addRunFlags(fs *pflag.FlagSet, o *runOptions) {
	fs.SetInterspersed(false) // flags after <cmd> belong to the command
	fs.StringVar(&o.rootfs, "rootfs", "", "Host directory used as the container root filesystem (required in phase 1)")
	fs.StringVar(&o.name, "name", "", "Assign a name to the container")
	fs.StringVar(&o.hostname, "hostname", "", "Container hostname (default: the short container ID)")
	fs.StringArrayVarP(&o.env, "env", "e", nil, "Set an environment variable (KEY=VALUE, or KEY to copy the host value)")
	fs.StringVarP(&o.workdir, "workdir", "w", "", "Working directory inside the container (absolute)")
	fs.StringVar(&o.network, "network", types.NetworkNone, "Network mode: none or host")
	fs.BoolVar(&o.autoRemove, "rm", false, "Remove the container when it exits")
	fs.BoolVarP(&o.interactive, "interactive", "i", false, "Keep stdin attached to the container")
	for _, f := range laterFlags {
		if f.isBool {
			fs.BoolP(f.name, f.short, false, "not supported yet")
		} else {
			fs.StringArrayP(f.name, f.short, nil, "not supported yet")
		}
		fs.MarkHidden(f.name)
	}
}

func newRunCmd(s streams) *cobra.Command {
	o := &runOptions{}
	cmd := &cobra.Command{
		Use:   "run --rootfs <dir> [flags] <cmd> [args...]",
		Short: "Run a command in a new container, in the foreground",
		Long: "Run a command in a new container, in the foreground.\n\n" +
			"Phase 1 only runs a host directory as the root filesystem (--rootfs);\n" +
			"images arrive in phase 3. Flags after <cmd> are passed to the command.",
		Example: "  gocker run --rootfs /tmp/alpine --hostname box /bin/sh -c 'hostname; ls /'",
		Args:    cobra.ArbitraryArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := o.complete(cmd.Flags(), args); err != nil {
				return newUsageError(cmd, err)
			}
			if euid := geteuid(); euid != 0 {
				return fmt.Errorf("gocker run requires root (euid 0, got %d): try sudo", euid)
			}
			rootfs, err := checkRootfs(o.rootfs)
			if err != nil {
				return err
			}
			o.rootfs = rootfs
			cfg, err := o.buildConfig(time.Now(), os.LookupEnv)
			if err != nil {
				return newUsageError(cmd, err)
			}
			return runContainer(newStore(), cfg, o.name == "", o, s)
		},
	}
	addRunFlags(cmd.Flags(), o)
	return cmd
}

// parseRunArgs parses `gocker run` arguments without cobra (used by tests;
// the command itself goes through the same addRunFlags and complete).
func parseRunArgs(argv []string) (*runOptions, error) {
	o := &runOptions{}
	fs := pflag.NewFlagSet("run", pflag.ContinueOnError)
	fs.SetOutput(io.Discard)
	addRunFlags(fs, o)
	if err := fs.Parse(argv); err != nil {
		return nil, err
	}
	if err := o.complete(fs, fs.Args()); err != nil {
		return nil, err
	}
	return o, nil
}

var hostnameRe = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]*$`)

// complete validates the parsed flags and stores the positional arguments.
// It does not touch the file system.
func (o *runOptions) complete(fs *pflag.FlagSet, args []string) error {
	for _, f := range laterFlags {
		if fs.Changed(f.name) {
			name := "--" + f.name
			if f.short != "" {
				name = "-" + f.short + "/" + name
			}
			return fmt.Errorf("%s is not supported yet (%s)", name, f.phase)
		}
	}
	if o.rootfs == "" {
		if len(args) > 0 {
			return errors.New("images arrive in phase 3; use --rootfs <dir>")
		}
		return errors.New(`"gocker run" requires --rootfs <dir> and a command`)
	}
	if len(args) == 0 {
		return errors.New(`"gocker run" requires a command: gocker run --rootfs <dir> <cmd> [args...]`)
	}
	if args[0] == "" {
		return errors.New("the command must not be empty")
	}
	o.args = append([]string(nil), args...)

	switch o.network {
	case "", types.NetworkNone:
		o.network = types.NetworkNone
	case types.NetworkHost:
	case types.NetworkBridge:
		return errors.New("--network bridge is not supported yet (phase 4)")
	default:
		return fmt.Errorf("invalid --network %q: use none or host", o.network)
	}
	if o.name != "" && !container.ValidName(o.name) {
		return fmt.Errorf("invalid container name %q: only [a-zA-Z0-9][a-zA-Z0-9_.-] are allowed", o.name)
	}
	if o.hostname != "" && (len(o.hostname) > 64 || !hostnameRe.MatchString(o.hostname)) {
		return fmt.Errorf("invalid hostname %q: at most 64 characters among [a-zA-Z0-9_.-], not starting with a symbol", o.hostname)
	}
	if o.workdir != "" {
		if !path.IsAbs(o.workdir) {
			return fmt.Errorf("invalid working directory %q: it must be an absolute path", o.workdir)
		}
		o.workdir = path.Clean(o.workdir)
	}
	return nil
}

// checkRootfs makes dir absolute and checks that it is an existing directory.
func checkRootfs(dir string) (string, error) {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return "", fmt.Errorf("invalid --rootfs %s: %w", dir, err)
	}
	fi, err := os.Stat(abs)
	if err != nil {
		return "", fmt.Errorf("invalid --rootfs: %w", err)
	}
	if !fi.IsDir() {
		return "", fmt.Errorf("invalid --rootfs: %s is not a directory", abs)
	}
	return abs, nil
}

// buildConfig turns validated options into the container config: new ID,
// name (generated if absent), default hostname, merged environment.
func (o *runOptions) buildConfig(now time.Time, lookup func(string) (string, bool)) (*types.ContainerConfig, error) {
	id, err := container.NewID()
	if err != nil {
		return nil, err
	}
	name := o.name
	if name == "" {
		name = container.GenerateName()
	}
	hostname := o.hostname
	if hostname == "" {
		hostname = id[:12]
	}
	env, err := buildEnv(o.env, hostname, lookup)
	if err != nil {
		return nil, err
	}
	return &types.ContainerConfig{
		ID:          id,
		Name:        name,
		RootfsDir:   o.rootfs,
		Args:        o.args,
		Env:         env,
		WorkingDir:  o.workdir,
		Hostname:    hostname,
		NetworkMode: o.network,
		Interactive: o.interactive,
		CreatedAt:   now.UTC(),
	}, nil
}

// buildEnv merges the -e flags with Docker's defaults. "KEY=VALUE" sets a
// variable, a bare "KEY" copies the host value (and is skipped when unset);
// a later flag overrides an earlier one. The result starts with PATH (default
// defaultPath) and HOSTNAME (default hostname), then the user's variables in
// order, then HOME=/root when not set.
func buildEnv(flags []string, hostname string, lookup func(string) (string, bool)) ([]string, error) {
	vals := map[string]string{}
	var order []string
	for _, f := range flags {
		if strings.IndexByte(f, 0) >= 0 {
			return nil, fmt.Errorf("invalid environment variable %q: contains a NUL byte", f)
		}
		k, v, hasValue := strings.Cut(f, "=")
		if k == "" {
			return nil, fmt.Errorf("invalid environment variable %q: empty name", f)
		}
		if !hasValue {
			hv, ok := lookup(k)
			if !ok {
				continue
			}
			v = hv
		}
		if _, seen := vals[k]; !seen {
			order = append(order, k)
		}
		vals[k] = v
	}
	env := make([]string, 0, len(order)+3)
	if p, ok := vals["PATH"]; ok {
		env = append(env, "PATH="+p)
	} else {
		env = append(env, "PATH="+defaultPath)
	}
	if h, ok := vals["HOSTNAME"]; ok {
		env = append(env, "HOSTNAME="+h)
	} else {
		env = append(env, "HOSTNAME="+hostname)
	}
	for _, k := range order {
		if k != "PATH" && k != "HOSTNAME" {
			env = append(env, k+"="+vals[k])
		}
	}
	if _, ok := vals["HOME"]; !ok {
		env = append(env, "HOME=/root")
	}
	return env, nil
}

// createContainer stores cfg, retrying with a new generated name when the
// name was generated and happens to be taken.
func createContainer(store *container.Store, cfg *types.ContainerConfig, generatedName bool) error {
	for attempt := 0; ; attempt++ {
		_, err := store.Create(cfg)
		if err == nil {
			return nil
		}
		if !generatedName || !errors.Is(err, container.ErrNameInUse) || attempt >= 10 {
			return err
		}
		cfg.Name = container.GenerateName()
	}
}

// runContainer runs cfg in the foreground. The CLI plays the shim's role
// (design §4): create → start (child blocked) → state running → resume →
// forward signals while waiting → state stopped → optional removal.
func runContainer(store *container.Store, cfg *types.ContainerConfig, generatedName bool, o *runOptions, s streams) error {
	if err := createContainer(store, cfg, generatedName); err != nil {
		return err
	}
	id := cfg.ID
	warn := func(err error) {
		if err != nil && !errors.Is(err, container.ErrNotFound) {
			fmt.Fprintf(s.err, "gocker: warning: %v\n", err)
		}
	}
	finish := func(code int, failure error) {
		msg := ""
		if failure != nil {
			msg = failure.Error()
		}
		warn(markStopped(store, id, code, msg))
		if o.autoRemove {
			warn(store.Delete(id))
		}
	}

	// Catch signals before the child exists so none is lost; they are
	// forwarded once the container program runs.
	sigCh := make(chan os.Signal, 32)
	signal.Notify(sigCh, forwardedSignals...)
	defer signal.Stop(sigCh)

	var stdin io.Reader
	if o.interactive {
		stdin = s.in
	}
	proc, err := startContainer(runtime.StartOptions{Config: cfg, Stdin: stdin, Stdout: s.out, Stderr: s.err})
	if err != nil {
		code, _ := exitStatus(err)
		finish(code, err)
		return fmt.Errorf("start container: %w", err)
	}

	pid, self := proc.Pid(), os.Getpid()
	pidStart, _ := container.ProcessStartTime(pid)
	selfStart, _ := container.ProcessStartTime(self)
	if _, err := store.UpdateState(id, func(st *types.ContainerState) error {
		st.Status = types.StatusRunning
		st.Pid = pid
		st.PidStartTime = pidStart
		st.ShimPid = self
		st.ShimStartTime = selfStart
		st.StartedAt = time.Now().UTC()
		st.ExitCode = nil
		st.Error = ""
		return nil
	}); err != nil {
		proc.Abort()
		finish(exitCodeError, err)
		return fmt.Errorf("mark container running: %w", err)
	}

	if err := proc.Resume(); err != nil {
		reap(proc)
		code, _ := exitStatus(err)
		finish(code, err)
		return err
	}

	code, err := waitForwarding(proc, sigCh, s.err)
	if err != nil {
		if code < 0 {
			code = exitCodeError
		}
		err = fmt.Errorf("wait for container: %w", err)
		finish(code, err)
		return &exitError{code: code, err: err}
	}
	finish(code, nil)
	return &exitError{code: code}
}

// markStopped records the end of the container.
func markStopped(store *container.Store, id string, code int, msg string) error {
	_, err := store.UpdateState(id, func(st *types.ContainerState) error {
		st.Status = types.StatusStopped
		st.ExitCode = &code
		st.Error = msg
		st.FinishedAt = time.Now().UTC()
		st.Pid, st.PidStartTime = 0, 0
		st.ShimPid, st.ShimStartTime = 0, 0
		return nil
	})
	return err
}

// reap collects a child whose setup failed, without blocking for long.
func reap(proc containerProcess) {
	done := make(chan struct{})
	go func() {
		proc.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
	}
}

// waitForwarding waits for the container to exit while forwarding the
// signals received by the CLI. PID 1 ignores signals it has no handler
// for, so a third SIGINT sends SIGKILL as an escape hatch.
func waitForwarding(proc containerProcess, sigCh <-chan os.Signal, stderr io.Writer) (int, error) {
	type result struct {
		code int
		err  error
	}
	done := make(chan result, 1)
	go func() {
		code, err := proc.Wait()
		done <- result{code, err}
	}()
	interrupts := 0
	for {
		select {
		case r := <-done:
			return r.code, r.err
		case sig := <-sigCh:
			if sig == os.Interrupt {
				interrupts++
				if interrupts == 3 {
					fmt.Fprintln(stderr, "gocker: got 3 interrupts, killing the container")
					proc.Signal(syscall.SIGKILL)
					continue
				}
			}
			// The container may already be gone: errors are irrelevant.
			proc.Signal(sig)
		}
	}
}

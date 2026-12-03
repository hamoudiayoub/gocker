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

	"github.com/hamoudiayoub/gocker/internal/cgroups"
	"github.com/hamoudiayoub/gocker/internal/container"
	"github.com/hamoudiayoub/gocker/internal/runtime"
	"github.com/hamoudiayoub/gocker/internal/shim"
	"github.com/hamoudiayoub/gocker/internal/types"
)

// defaultPath is the container PATH when -e PATH=... is not given (Docker's default).
const defaultPath = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"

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
	detach      bool
	init        bool
	memory      string
	cpus        string
	pidsLimit   int64
	resources   types.Resources
	args        []string
}

// laterFlags are accepted by the parser (hidden) only to reject them with a
// clear message instead of "unknown flag".
var laterFlags = []struct {
	name, short, phase string
	isBool             bool
}{
	{"publish", "p", "phase 4", false},
	{"tty", "t", "phase 5", true},
	{"volume", "v", "phase 5", false},
	{"user", "u", "phase 5", false},
}

func addRunFlags(fs *pflag.FlagSet, o *runOptions) {
	fs.SetInterspersed(false) // flags after <cmd> belong to the command
	fs.StringVar(&o.rootfs, "rootfs", "", "Host directory used as the container root filesystem (required until images arrive in phase 3)")
	fs.StringVar(&o.name, "name", "", "Assign a name to the container")
	fs.StringVar(&o.hostname, "hostname", "", "Container hostname (default: the short container ID)")
	fs.StringArrayVarP(&o.env, "env", "e", nil, "Set an environment variable (KEY=VALUE, or KEY to copy the host value)")
	fs.StringVarP(&o.workdir, "workdir", "w", "", "Working directory inside the container (absolute)")
	fs.StringVar(&o.network, "network", types.NetworkNone, "Network mode: none or host")
	fs.BoolVarP(&o.detach, "detach", "d", false, "Run the container in the background and print its ID")
	fs.BoolVar(&o.autoRemove, "rm", false, "Remove the container when it exits")
	fs.BoolVarP(&o.interactive, "interactive", "i", false, "Keep stdin attached to the container (not with -d)")
	fs.StringVarP(&o.memory, "memory", "m", "", "Memory limit, e.g. 256m or 1g (b, k, m, g; at least 6m; no swap)")
	fs.StringVar(&o.cpus, "cpus", "", "CPU quota in CPUs, e.g. 0.5 or 2")
	fs.Int64Var(&o.pidsLimit, "pids-limit", 0, "Maximum number of processes in the container (> 0)")
	fs.BoolVar(&o.init, "init", false, "Keep an init as PID 1 that relays signals and reaps zombies")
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
		Short: "Run a command in a new container",
		Long: "Run a command in a new container.\n\n" +
			"In the foreground, gocker relays the container's output and signals and exits\n" +
			"with its exit code (Ctrl-C three times kills it). With -d, a detached shim\n" +
			"supervises the container and gocker prints its full ID. Either way the output\n" +
			"is recorded for 'gocker logs'.\n\n" +
			"The root filesystem is a host directory (--rootfs); images arrive in phase 3.\n" +
			"Flags after <cmd> are passed to the command.",
		Example: "  gocker run --rootfs /tmp/alpine --hostname box /bin/sh -c 'hostname; ls /'\n" +
			"  gocker run -d --name web -m 256m --cpus 0.5 --pids-limit 64 --rootfs /tmp/alpine sleep 1000",
		Args: cobra.ArbitraryArgs,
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
			if err := createContainer(newStore(), cfg, o.name == ""); err != nil {
				return err
			}
			if cfg.Detach {
				return runDetached(cfg.ID, s)
			}
			return runForeground(cfg, s)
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
	if o.detach && o.interactive {
		return errors.New("-d/--detach and -i/--interactive cannot be used together: a detached container has no stdin")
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
	return o.completeResources(fs)
}

// completeResources parses -m, --cpus and --pids-limit into o.resources.
func (o *runOptions) completeResources(fs *pflag.FlagSet) error {
	o.resources = types.Resources{}
	if fs.Changed("memory") {
		v, err := cgroups.ParseMemory(o.memory)
		if err != nil {
			return fmt.Errorf("-m/--memory: %w", err) // "invalid memory limit ..."
		}
		o.resources.MemoryBytes = v
	}
	if fs.Changed("cpus") {
		v, err := cgroups.ParseCPUs(o.cpus) // its errors name --cpus
		if err != nil {
			return err
		}
		if v <= 0 {
			return fmt.Errorf("invalid --cpus value %q: must be greater than 0", o.cpus)
		}
		o.resources.NanoCPUs = v
	}
	if fs.Changed("pids-limit") {
		if o.pidsLimit <= 0 {
			return fmt.Errorf("invalid --pids-limit value %d: must be greater than 0", o.pidsLimit)
		}
		o.resources.PidsLimit = o.pidsLimit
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
		Detach:      o.detach,
		Init:        o.init,
		AutoRemove:  o.autoRemove,
		Resources:   o.resources,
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

// runDetached hands the created container to a detached shim and prints
// its full ID once it runs.
func runDetached(id string, s streams) error {
	if err := shimSpawn(id); err != nil {
		return err
	}
	fmt.Fprintln(s.out, id)
	return nil
}

// runForeground runs the created container through shim.Run, which records
// the state, writes container.log, cleans up and honours --rm. The CLI only
// relays the terminal and the signals it receives.
func runForeground(cfg *types.ContainerConfig, s streams) error {
	// Catch signals before the container exists so none is lost; the shim
	// forwards them once the container program runs.
	sigCh := make(chan os.Signal, 32)
	signal.Notify(sigCh, forwardedSignals...)
	defer signal.Stop(sigCh)

	fwd := make(chan os.Signal, 32)
	stop := make(chan struct{})
	relayed := make(chan struct{})
	go func() {
		relaySignals(sigCh, fwd, stop, s.err)
		close(relayed)
	}()

	var stdin io.Reader
	if cfg.Interactive {
		stdin = s.in
	}
	code, err := shimRun(shim.Options{ID: cfg.ID, Stdin: stdin, Stdout: s.out, Stderr: s.err, Signals: fwd})
	close(stop)
	<-relayed
	return runResult(code, err)
}

// runResult turns the result of shim.Run into the error returned by the
// run command: the container's exit code, an *runtime.InitError's code, or
// 125 for any other failure (or the code shim.Run returned with its error,
// when it is a valid one).
func runResult(code int, err error) error {
	if err != nil {
		var ie *runtime.InitError
		if errors.As(err, &ie) {
			return err
		}
		if code > 0 && code < 256 {
			return &exitError{code: code, err: err}
		}
		return err
	}
	if code < 0 || code > 255 {
		return &exitError{code: exitCodeError, err: fmt.Errorf("container exited with invalid status %d", code)}
	}
	return &exitError{code: code}
}

// relaySignals forwards the signals received on in to out until stop is
// closed. PID 1 ignores the signals it has no handler for, so from the
// third SIGINT on, SIGKILL is sent instead as an escape hatch.
func relaySignals(in <-chan os.Signal, out chan<- os.Signal, stop <-chan struct{}, stderr io.Writer) {
	interrupts := 0
	for {
		var sig os.Signal
		select {
		case <-stop:
			return
		case sig = <-in:
		}
		if sig == os.Interrupt {
			interrupts++
			if interrupts >= 3 {
				if interrupts == 3 {
					fmt.Fprintln(stderr, "gocker: got 3 interrupts, killing the container")
				}
				sig = syscall.SIGKILL
			}
		}
		select {
		case out <- sig:
		case <-stop:
			return
		}
	}
}

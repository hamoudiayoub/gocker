package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	"github.com/hamoudiayoub/gocker/internal/cgroups"
	"github.com/hamoudiayoub/gocker/internal/container"
	"github.com/hamoudiayoub/gocker/internal/firewall"
	"github.com/hamoudiayoub/gocker/internal/image"
	"github.com/hamoudiayoub/gocker/internal/runtime"
	"github.com/hamoudiayoub/gocker/internal/security"
	"github.com/hamoudiayoub/gocker/internal/shim"
	"github.com/hamoudiayoub/gocker/internal/tty"
	"github.com/hamoudiayoub/gocker/internal/types"
	"github.com/hamoudiayoub/gocker/internal/volume"
)

// defaultPath is the container PATH when neither -e nor the image sets one (Docker's default).
const defaultPath = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"

// runOptions are the parsed flags and arguments of `gocker run`.
type runOptions struct {
	rootfs             string
	image              string // the reference as typed; empty with --rootfs
	name               string
	hostname           string
	env                []string
	workdir            string
	user               string
	entrypoint         string
	hasEntry           bool // --entrypoint was given (possibly empty)
	network            string
	publish            []string            // -p values as typed
	ports              []types.PortMapping // parsed -p values
	autoRemove         bool
	interactive        bool
	tty                bool
	detach             bool
	init               bool
	memory             string
	cpus               string
	pidsLimit          int64
	resources          types.Resources
	volumes            []string            // -v values as typed
	mounts             []types.VolumeMount // parsed -v values (Source empty for named volumes)
	capAdd             []string            // --cap-add, then normalised ("CAP_NET_ADMIN", "ALL")
	capDrop            []string            // --cap-drop, then normalised
	securityOpt        []string            // --security-opt values as typed
	seccomp            string              // "" or "unconfined"
	allowNewPrivileges bool                // --security-opt no-new-privileges=false
	args               []string            // the user command: CMD [ARG...], or <cmd> [args...] with --rootfs
}

// Hooks replaced by unit tests (the volume and security packages are
// exercised by their own tests).
var (
	parseVolumeSpec = volume.ParseSpec
	resolveVolume   = func(m *types.VolumeMount) error { return volume.Default().Resolve(m) }
	parseCapability = security.ParseCapability
)

func addRunFlags(fs *pflag.FlagSet, o *runOptions) {
	fs.SetInterspersed(false) // flags after IMAGE (or <cmd>) belong to the command
	fs.StringVar(&o.rootfs, "rootfs", "", "Host directory used as the root filesystem instead of an image (the first argument is then the command)")
	fs.StringVar(&o.name, "name", "", "Assign a name to the container")
	fs.StringVar(&o.hostname, "hostname", "", "Container hostname (default: the short container ID)")
	fs.StringArrayVarP(&o.env, "env", "e", nil, "Set an environment variable (KEY=VALUE, or KEY to copy the host value); overrides the image's")
	fs.StringVarP(&o.workdir, "workdir", "w", "", "Working directory inside the container (absolute; default: the image's, else /)")
	fs.StringVarP(&o.user, "user", "u", "", "User to run as: name, uid, name:group or uid:gid (default: the image's, else root)")
	fs.StringVar(&o.entrypoint, "entrypoint", "", "Overwrite the image ENTRYPOINT (the image CMD is then dropped unless a command is given)")
	fs.StringVar(&o.network, "network", types.NetworkBridge, "Network mode: bridge (eth0 on the gocker0 bridge, 10.88.0.0/16), none (loopback only) or host")
	fs.StringArrayVarP(&o.publish, "publish", "p", nil, "Publish a container port on the host: hostPort:containerPort[/tcp|/udp] (bridge network only; repeatable)")
	fs.BoolVarP(&o.detach, "detach", "d", false, "Run the container in the background and print its ID")
	fs.BoolVar(&o.autoRemove, "rm", false, "Remove the container when it exits")
	fs.BoolVarP(&o.interactive, "interactive", "i", false, "Keep stdin attached to the container (not with -d)")
	fs.BoolVarP(&o.tty, "tty", "t", false, "Allocate a pseudo-terminal: stdout and stderr become one stream; with -i, your terminal is put in raw mode")
	fs.StringArrayVarP(&o.volumes, "volume", "v", nil, "Bind mount a volume: /host/path:/container/path[:ro|:rw] or name:/container/path[:ro|:rw]; a named volume is created if missing (repeatable)")
	fs.StringVarP(&o.memory, "memory", "m", "", "Memory limit, e.g. 256m or 1g (b, k, m, g; at least 6m; no swap)")
	fs.StringVar(&o.cpus, "cpus", "", "CPU quota in CPUs, e.g. 0.5 or 2")
	fs.Int64Var(&o.pidsLimit, "pids-limit", 0, "Maximum number of processes in the container (> 0)")
	fs.BoolVar(&o.init, "init", false, "Keep an init as PID 1 that relays signals and reaps zombies")
	fs.StringArrayVar(&o.capAdd, "cap-add", nil, "Add a Linux capability to the default set, e.g. NET_ADMIN, or ALL (repeatable)")
	fs.StringArrayVar(&o.capDrop, "cap-drop", nil, "Drop a Linux capability from the default set, e.g. CHOWN, or ALL (repeatable)")
	fs.StringArrayVar(&o.securityOpt, "security-opt", nil, "Security option: seccomp=unconfined (no seccomp filter) or no-new-privileges[=true|false] (repeatable)")
}

func newRunCmd(s streams) *cobra.Command {
	o := &runOptions{}
	cmd := &cobra.Command{
		Use:   "run [flags] IMAGE [CMD [ARG...]]",
		Short: "Run a command in a new container",
		Long: "Run a command in a new container.\n\n" +
			"The root filesystem is IMAGE (an OverlayFS mount of its layers plus a writable\n" +
			"layer). An image that is not stored locally is pulled first, with its progress\n" +
			"on stderr. Like Docker, the command is the image ENTRYPOINT followed by\n" +
			"CMD [ARG...] when given, else by the image CMD; --entrypoint replaces the image\n" +
			"ENTRYPOINT and drops the image CMD. The image environment, working directory,\n" +
			"user and stop signal apply unless -e, -w or -u override them.\n\n" +
			"With --rootfs <dir>, a host directory is the root filesystem instead and the\n" +
			"first argument is the command: gocker run --rootfs <dir> [flags] <cmd> [args...].\n\n" +
			"By default the container is attached to the gocker0 bridge: its own eth0 with an\n" +
			"address in 10.88.0.0/16, a default route through 10.88.0.1 and outbound NAT.\n" +
			"-p hostPort:containerPort[/tcp|/udp] publishes a container port on the host,\n" +
			"127.0.0.1 included. --network none leaves only the loopback interface; --network\n" +
			"host shares the host's network (no -p). In every mode the container gets its own\n" +
			"/etc/hosts (its hostname and IP), /etc/hostname and /etc/resolv.conf (the host's\n" +
			"DNS servers, loopback ones replaced by public resolvers), bind-mounted from its\n" +
			"directory in the gocker state; with --rootfs, empty mount targets for them are\n" +
			"created under <dir>/etc if missing.\n\n" +
			"-v /host/path:/container/path bind-mounts a host file or directory, which must\n" +
			"exist; -v name:/container/path mounts the named volume, created on first use and\n" +
			"kept after the container is removed (see 'gocker volume'). Append :ro for a\n" +
			"read-only mount.\n\n" +
			"The container keeps Docker's 14 default capabilities (--cap-add and --cap-drop\n" +
			"adjust them; ALL means every one), runs with no_new_privs set (setuid binaries\n" +
			"gain nothing; --security-opt no-new-privileges=false lifts it) and under a\n" +
			"seccomp filter refusing dangerous system calls (--security-opt seccomp=unconfined\n" +
			"removes it).\n\n" +
			"In the foreground, gocker relays the container's output and signals and exits\n" +
			"with its exit code (Ctrl-C three times kills it). With -d, a detached shim\n" +
			"supervises the container and gocker prints its full ID. Either way the output\n" +
			"is recorded for 'gocker logs'. Flags after IMAGE (or <cmd>) belong to the command.\n\n" +
			"-t gives the container a pseudo-terminal as stdin, stdout and stderr (one output\n" +
			"stream, also in the logs) that follows the size of your terminal. With -it your\n" +
			"terminal is in raw mode while the container runs: keys, Ctrl-C and Ctrl-D\n" +
			"included, go to the container's terminal, which turns Ctrl-C into SIGINT for\n" +
			"the program in its foreground. With -dt the output only goes to the logs.",
		Example: "  gocker run alpine:3.20 cat /etc/alpine-release\n" +
			"  gocker run -it --rm alpine sh\n" +
			"  gocker run -d --name web -p 8080:80 -m 256m --cpus 0.5 --pids-limit 64 nginx:alpine\n" +
			"  gocker run -v data:/data -v /srv/conf:/etc/app:ro --cap-drop ALL alpine ls /data\n" +
			"  gocker run --rm --entrypoint /bin/sh -u nobody -w /tmp alpine -c 'id; pwd'\n" +
			"  gocker run --rootfs /tmp/alpine --hostname box /bin/sh -c 'hostname; ls /'",
		Args: cobra.ArbitraryArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := o.complete(cmd.Flags(), args); err != nil {
				return newUsageError(cmd, err)
			}
			if euid := geteuid(); euid != 0 {
				return fmt.Errorf("gocker run requires root (euid 0, got %d): try sudo", euid)
			}
			var img *types.Image
			if o.rootfs != "" {
				rootfs, err := checkRootfs(o.rootfs)
				if err != nil {
					return err
				}
				o.rootfs = rootfs
			} else {
				var err error
				if img, err = findImage(o.image, s.err); err != nil {
					return err
				}
			}
			cfg, err := o.buildConfig(time.Now(), os.LookupEnv, img)
			if err != nil {
				return newUsageError(cmd, err)
			}
			if err := resolveVolumes(cfg.Volumes); err != nil {
				return err
			}
			var term *os.File
			if !cfg.Detach {
				// Before the container exists, so that a failure leaves
				// nothing behind; restored on every way out.
				t, restore, err := setupTerminal(cfg.TTY, cfg.Interactive, s)
				if err != nil {
					return err
				}
				defer restore()
				term = t
			}
			if err := createContainer(newStore(), cfg, o.name == ""); err != nil {
				return err
			}
			if cfg.Detach {
				return runDetached(cfg.ID, s)
			}
			return runForeground(cfg, s, term)
		},
	}
	addRunFlags(cmd.Flags(), o)
	return cmd
}

// findImage returns the stored image ref, pulling it first when it is not
// stored, like `docker run`: "Unable to find image '<ref>' locally", then
// the pull progress, both on progress (stderr: stdout carries only the
// container output, or the ID with -d). Ctrl-C cancels the pull.
func findImage(ref string, progress io.Writer) (*types.Image, error) {
	img, err := imageGet(ref)
	if err == nil {
		return img, nil
	}
	if !errors.Is(err, image.ErrNotFound) {
		return nil, err
	}
	fmt.Fprintf(progress, "Unable to find image '%s' locally\n", familiarRef(ref))
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return imagePull(ctx, ref, image.PullOptions{Progress: progress})
}

// familiarRef is the short form Docker prints for ref ("alpine:latest"),
// or ref itself when it does not parse.
func familiarRef(ref string) string {
	r, err := image.ParseReference(ref)
	if err != nil {
		return ref
	}
	if f := r.Familiar(); f != "" {
		return f
	}
	return ref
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

// complete validates the parsed flags and stores the positional arguments:
// IMAGE [CMD [ARG...]], or <cmd> [args...] with --rootfs. It does not touch
// the file system.
func (o *runOptions) complete(fs *pflag.FlagSet, args []string) error {
	if o.detach && o.interactive {
		return errors.New("-d/--detach and -i/--interactive cannot be used together: a detached container has no stdin")
	}
	o.hasEntry = fs.Changed("entrypoint")
	if o.rootfs == "" {
		if len(args) == 0 {
			return errors.New(`"gocker run" requires an image: gocker run [flags] IMAGE [CMD [ARG...]] (or --rootfs <dir> <cmd>)`)
		}
		if args[0] == "" {
			return errors.New("the image name must not be empty")
		}
		o.image = args[0]
		args = args[1:]
	} else if !o.hasEntry {
		// Without an image, the first argument is the program (an image
		// entrypoint may take an empty first argument: checked by command).
		if len(args) == 0 {
			return errors.New(`"gocker run --rootfs" requires a command: gocker run --rootfs <dir> <cmd> [args...]`)
		}
		if args[0] == "" {
			return errors.New("the command must not be empty")
		}
	}
	o.args = append([]string(nil), args...)

	switch o.network {
	case "", types.NetworkBridge:
		o.network = types.NetworkBridge
	case types.NetworkNone, types.NetworkHost:
	default:
		return fmt.Errorf("invalid --network %q: use bridge, none or host", o.network)
	}
	if err := o.completePorts(); err != nil {
		return err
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
	if o.user != "" && !validUser(o.user) {
		return fmt.Errorf("invalid -u/--user %q: use name, uid, name:group or uid:gid", o.user)
	}
	if strings.IndexByte(o.entrypoint, 0) >= 0 {
		return errors.New("invalid --entrypoint: contains a NUL byte")
	}
	if err := o.completeVolumes(); err != nil {
		return err
	}
	if err := o.completeSecurity(); err != nil {
		return err
	}
	return o.completeResources(fs)
}

// completeVolumes parses the -v values into o.mounts (volume.ParseSpec:
// syntax only, nothing is created). A container path may be mounted once.
func (o *runOptions) completeVolumes() error {
	o.mounts = nil
	seen := map[string]bool{}
	for _, spec := range o.volumes {
		m, err := parseVolumeSpec(spec)
		if err != nil {
			return fmt.Errorf("-v/--volume: %w", err) // the error quotes spec
		}
		dst := path.Clean(m.Destination)
		if seen[dst] {
			return fmt.Errorf("-v/--volume %q: duplicate mount point %s", spec, dst)
		}
		seen[dst] = true
		o.mounts = append(o.mounts, m)
	}
	return nil
}

// completeSecurity normalises --cap-add and --cap-drop (security.ParseCapability)
// and parses --security-opt: "seccomp=unconfined", and "no-new-privileges"
// with an optional "=true" or "=false" (Docker's older ":" separator is
// accepted too). A later option overrides an earlier one.
func (o *runOptions) completeSecurity() error {
	var err error
	if o.capAdd, err = parseCapabilities("--cap-add", o.capAdd); err != nil {
		return err
	}
	if o.capDrop, err = parseCapabilities("--cap-drop", o.capDrop); err != nil {
		return err
	}
	o.seccomp, o.allowNewPrivileges = "", false
	for _, opt := range o.securityOpt {
		key, val, hasVal := opt, "", false
		if i := strings.IndexAny(opt, "=:"); i >= 0 {
			key, val, hasVal = opt[:i], opt[i+1:], true
		}
		switch key {
		case "seccomp":
			if val != "unconfined" {
				return fmt.Errorf("invalid --security-opt %q: only seccomp=unconfined is supported (no seccomp profiles)", opt)
			}
			o.seccomp = "unconfined"
		case "no-new-privileges":
			on := true
			if hasVal {
				b, err := strconv.ParseBool(val)
				if err != nil {
					return fmt.Errorf("invalid --security-opt %q: no-new-privileges takes true or false", opt)
				}
				on = b
			}
			o.allowNewPrivileges = !on
		default:
			return fmt.Errorf("invalid --security-opt %q: use seccomp=unconfined or no-new-privileges[=true|false]", opt)
		}
	}
	return nil
}

// parseCapabilities normalises the values of flag ("CAP_NET_ADMIN", "ALL").
func parseCapabilities(flag string, values []string) ([]string, error) {
	if len(values) == 0 {
		return nil, nil
	}
	out := make([]string, 0, len(values))
	for _, v := range values {
		c, err := parseCapability(v)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", flag, err) // the error quotes v
		}
		out = append(out, c)
	}
	return out, nil
}

// resolveVolumes fills the Source of every mount (volume.Store.Resolve): a
// named volume is created if missing, a host path must exist.
func resolveVolumes(mounts []types.VolumeMount) error {
	for i := range mounts {
		if err := resolveVolume(&mounts[i]); err != nil {
			return fmt.Errorf("-v/--volume %s: %w", mountLabel(mounts[i]), err)
		}
	}
	return nil
}

// mountLabel describes a -v mount as typed (without options).
func mountLabel(m types.VolumeMount) string {
	src := m.Name
	if src == "" {
		src = m.Source
	}
	return src + ":" + m.Destination
}

// completePorts parses the -p values into o.ports. Ports are only published
// on the bridge network, and a host port/protocol can be published once.
func (o *runOptions) completePorts() error {
	o.ports = nil
	if len(o.publish) == 0 {
		return nil
	}
	if o.network != types.NetworkBridge {
		return fmt.Errorf("-p/--publish needs the bridge network: ports cannot be published with --network %s", o.network)
	}
	seen := map[types.PortMapping]bool{}
	for _, spec := range o.publish {
		pm, err := firewall.ParsePort(spec)
		if err != nil {
			return fmt.Errorf("-p/--publish: %w", err)
		}
		key := types.PortMapping{HostPort: pm.HostPort, Protocol: pm.Protocol}
		if seen[key] {
			return fmt.Errorf("-p/--publish: host port %d/%s is published twice", pm.HostPort, pm.Protocol)
		}
		seen[key] = true
		o.ports = append(o.ports, pm)
	}
	return nil
}

// validUser checks the syntax of -u: "user" or "user:group", both parts
// non-empty, without NUL bytes or blanks. Names and IDs are resolved by
// init against the container's /etc/passwd and /etc/group.
func validUser(u string) bool {
	parts := strings.Split(u, ":")
	if len(parts) > 2 {
		return false
	}
	for _, p := range parts {
		if p == "" || strings.ContainsAny(p, "\x00 \t\n") {
			return false
		}
	}
	return true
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
// name (generated if absent), default hostname, and the command,
// environment, working directory, user and stop signal merged with img's
// config like Docker. img is nil with --rootfs.
func (o *runOptions) buildConfig(now time.Time, lookup func(string) (string, bool), img *types.Image) (*types.ContainerConfig, error) {
	var ic types.ImageConfig
	if img != nil {
		ic = img.Config
	}
	args, err := o.command(ic)
	if err != nil {
		return nil, err
	}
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
	env, err := buildEnv(ic.Env, o.env, hostname, lookup)
	if err != nil {
		return nil, err
	}
	workdir := o.workdir
	if workdir == "" && ic.WorkingDir != "" {
		workdir = path.Join("/", ic.WorkingDir) // absolute and clean
	}
	user := o.user
	if user == "" {
		user = ic.User
	}
	cfg := &types.ContainerConfig{
		ID:          id,
		Name:        name,
		RootfsDir:   o.rootfs,
		Args:        args,
		Env:         env,
		WorkingDir:  workdir,
		User:        user,
		Hostname:    hostname,
		StopSignal:  ic.StopSignal,
		NetworkMode: o.network,
		Ports:       append([]types.PortMapping(nil), o.ports...),
		Volumes:     append([]types.VolumeMount(nil), o.mounts...),
		TTY:         o.tty,
		Interactive: o.interactive,
		Detach:      o.detach,
		Init:        o.init,
		AutoRemove:  o.autoRemove,
		Resources:   o.resources,
		CapAdd:      append([]string(nil), o.capAdd...),
		CapDrop:     append([]string(nil), o.capDrop...),
		Seccomp:     o.seccomp,
		// The zero value is the secure default (no_new_privs set).
		AllowNewPrivileges: o.allowNewPrivileges,
		CreatedAt:          now.UTC(),
	}
	if img != nil {
		cfg.Image = o.image
		cfg.ImageDigest = img.ManifestDigest
		cfg.DiffIDs = append([]string(nil), img.DiffIDs...)
	}
	return cfg, nil
}

// command returns the container's argv like Docker: the entrypoint (the
// image's, or --entrypoint, which also drops the image Cmd; an empty
// --entrypoint clears it) followed by the user command when given, else by
// the image Cmd.
func (o *runOptions) command(ic types.ImageConfig) ([]string, error) {
	entrypoint, cmd := ic.Entrypoint, ic.Cmd
	if o.hasEntry {
		entrypoint, cmd = nil, nil
		if o.entrypoint != "" {
			entrypoint = []string{o.entrypoint}
		}
	}
	if len(o.args) > 0 {
		cmd = o.args
	}
	args := make([]string, 0, len(entrypoint)+len(cmd))
	args = append(append(args, entrypoint...), cmd...)
	if len(args) == 0 {
		return nil, errors.New("no command specified")
	}
	if args[0] == "" {
		return nil, errors.New("the command must not be empty")
	}
	return args, nil
}

// buildEnv merges the image environment with the -e flags like Docker. The
// image's KEY=VALUE entries come first, in order (malformed ones are
// skipped). A "KEY=VALUE" flag overrides a variable in place or adds it; a
// bare "KEY" copies the host value (and is skipped when unset); a later
// flag overrides an earlier one. The result starts with PATH (default
// defaultPath) and HOSTNAME (default hostname), then the other variables.
// HOME is left to init, which sets it from the container's /etc/passwd
// when absent.
func buildEnv(imageEnv, flags []string, hostname string, lookup func(string) (string, bool)) ([]string, error) {
	vals := map[string]string{}
	var order []string
	set := func(k, v string) {
		if _, seen := vals[k]; !seen {
			order = append(order, k)
		}
		vals[k] = v
	}
	for _, kv := range imageEnv {
		k, v, ok := strings.Cut(kv, "=")
		if !ok || k == "" || strings.IndexByte(kv, 0) >= 0 {
			continue
		}
		set(k, v)
	}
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
		set(k, v)
	}
	env := make([]string, 0, len(order)+2)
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

// setupTerminal prepares the user's terminal for a foreground process
// with a pty (-t; `exec -t` may use it too). It returns the terminal whose
// window size the pty follows (stdout if it is a terminal, else stdin; nil
// if neither is or without a pty) and, with interactive (-i) and a terminal
// on stdin, puts stdin in raw mode: every key, Ctrl-C and Ctrl-D included,
// then reaches the pty, whose line discipline turns them into signals or
// EOF for the program. restore undoes that; it is never nil.
func setupTerminal(withTTY, interactive bool, s streams) (term *os.File, restore func(), err error) {
	restore = func() {}
	if !withTTY {
		return nil, restore, nil
	}
	in, _ := s.in.(*os.File)
	out, _ := s.out.(*os.File)
	switch {
	case tty.IsTerminal(out):
		term = out
	case tty.IsTerminal(in):
		term = in
	}
	if interactive && tty.IsTerminal(in) {
		r, err := tty.MakeRaw(in)
		if err != nil {
			return nil, restore, err
		}
		restore = r
	}
	return term, restore, nil
}

// runForeground runs the created container through shim.Run, which records
// the state, writes container.log, cleans up and honours --rm. The CLI only
// relays the terminal and the signals it receives. term is the user's
// terminal with -t (see setupTerminal), nil otherwise.
//
// Signals: the ones the CLI receives are forwarded to the container's PID 1
// (from the third SIGINT on, SIGKILL instead). With -t, SIGWINCH is not
// forwarded: the shim resizes the pty instead, and the kernel signals the
// program in the pty's foreground. With -it, Ctrl-C does not make the
// terminal send SIGINT to gocker (raw mode): the ^C byte goes through the
// pty, whose line discipline sends SIGINT to the container's foreground
// process group, so it is delivered once; a SIGINT sent to gocker itself
// (kill -INT) is still forwarded.
func runForeground(cfg *types.ContainerConfig, s streams, term *os.File) error {
	// Catch signals before the container exists so none is lost; the shim
	// forwards them once the container program runs.
	sigs := forwardedSignals
	if cfg.TTY {
		sigs = ttyForwardedSignals
	}
	sigCh := make(chan os.Signal, 32)
	signal.Notify(sigCh, sigs...)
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
	opts := shim.Options{ID: cfg.ID, Stdin: stdin, Stdout: s.out, Stderr: s.err, Signals: fwd}
	if cfg.TTY {
		opts.Terminal = term
	}
	code, err := shimRun(opts)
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

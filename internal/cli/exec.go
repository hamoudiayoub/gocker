package cli

// PHASE 5 — owned by the "exec" track: `gocker exec [-i] [-t] [-e K=V]
// [-w DIR] [-u USER] <container> <cmd> [args...]` on top of nsenter.Exec.

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"strings"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	"github.com/hamoudiayoub/gocker/internal/nsenter"
	"github.com/hamoudiayoub/gocker/internal/runtime"
	"github.com/hamoudiayoub/gocker/internal/tty"
)

// execInContainer runs a process in a container; replaced by unit tests.
var execInContainer = nsenter.Exec

// execOptions are the parsed flags and arguments of `gocker exec`.
type execOptions struct {
	interactive bool
	tty         bool
	env         []string // -e values as typed
	workdir     string
	user        string
	container   string   // the reference as typed
	args        []string // the command and its arguments
}

func execAddFlags(fs *pflag.FlagSet, o *execOptions) {
	fs.SetInterspersed(false) // flags after <container> belong to the command
	fs.BoolVarP(&o.interactive, "interactive", "i", false, "Keep stdin attached to the process")
	fs.BoolVarP(&o.tty, "tty", "t", false, "Allocate a pseudo-terminal")
	fs.StringArrayVarP(&o.env, "env", "e", nil, "Set an environment variable (KEY=VALUE, or KEY to copy the host value); overrides the container's")
	fs.StringVarP(&o.workdir, "workdir", "w", "", "Working directory inside the container (absolute; default: the container's)")
	fs.StringVarP(&o.user, "user", "u", "", "User to run as: name, uid, name:group or uid:gid (default: the container's)")
}

func newExecCmd(s streams) *cobra.Command {
	o := &execOptions{}
	cmd := &cobra.Command{
		Use:   "exec [flags] CONTAINER COMMAND [ARG...]",
		Short: "Run a command in a running container",
		Long: "Run a command in a running container.\n\n" +
			"The command joins the container's namespaces and cgroup and gets the container's\n" +
			"security settings (capabilities, no_new_privs, seccomp). COMMAND is looked up in\n" +
			"the container's PATH; the container's environment, working directory and user\n" +
			"apply unless -e, -w or -u override them. CONTAINER is a name, an ID or a unique\n" +
			"ID prefix. Flags after CONTAINER belong to the command.\n\n" +
			"gocker exits with the command's exit code: 125 when gocker itself fails (unknown\n" +
			"or stopped container...), 126 when the command cannot be executed, 127 when it\n" +
			"is not found. Without -i the command's stdin is empty; with -t it runs on a new\n" +
			"pseudo-terminal (use -it from a terminal for an interactive shell).",
		Example: "  gocker exec web cat /etc/hostname\n" +
			"  gocker exec -it web /bin/sh\n" +
			"  gocker exec -e DEBUG=1 -w /tmp -u nobody web env",
		Args: wrapArgs(cobra.MinimumNArgs(2)),
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := o.complete(args, os.LookupEnv); err != nil {
				return newUsageError(cmd, err)
			}
			if euid := geteuid(); euid != 0 {
				return fmt.Errorf("gocker exec requires root (euid 0, got %d): try sudo", euid)
			}
			if o.interactive && o.tty && !execIsTerminal(s.in) {
				return errors.New("the input device is not a TTY: drop -t, or -i, to exec without a terminal")
			}
			id, err := newStore().Resolve(o.container)
			if err != nil {
				return err
			}
			return execResult(execInContainer(o.nsenterOptions(id, s)))
		},
	}
	execAddFlags(cmd.Flags(), o)
	return cmd
}

// execParseArgs parses `gocker exec` arguments without cobra (tests; the
// command itself goes through the same execAddFlags and complete).
func execParseArgs(argv []string, lookup func(string) (string, bool)) (*execOptions, error) {
	o := &execOptions{}
	fs := pflag.NewFlagSet("exec", pflag.ContinueOnError)
	fs.SetOutput(io.Discard)
	execAddFlags(fs, o)
	if err := fs.Parse(argv); err != nil {
		return nil, err
	}
	if err := o.complete(fs.Args(), lookup); err != nil {
		return nil, err
	}
	return o, nil
}

// complete validates the flags, resolves bare -e KEY with lookup (the host
// environment; unset keys are skipped) and stores CONTAINER COMMAND [ARG...].
func (o *execOptions) complete(args []string, lookup func(string) (string, bool)) error {
	if len(args) < 2 {
		return errors.New(`"gocker exec" requires a container and a command: gocker exec [flags] CONTAINER COMMAND [ARG...]`)
	}
	if args[0] == "" {
		return errors.New("the container name must not be empty")
	}
	if args[1] == "" {
		return errors.New("the command must not be empty")
	}
	o.container = args[0]
	o.args = append([]string(nil), args[1:]...)
	for _, a := range o.args {
		if strings.IndexByte(a, 0) >= 0 {
			return fmt.Errorf("invalid argument %q: contains a NUL byte", a)
		}
	}

	env := make([]string, 0, len(o.env))
	for _, f := range o.env {
		if strings.IndexByte(f, 0) >= 0 {
			return fmt.Errorf("invalid environment variable %q: contains a NUL byte", f)
		}
		k, _, hasValue := strings.Cut(f, "=")
		if k == "" {
			return fmt.Errorf("invalid environment variable %q: empty name", f)
		}
		if !hasValue {
			v, ok := lookup(k)
			if !ok {
				continue
			}
			f = k + "=" + v
		}
		env = append(env, f)
	}
	o.env = env

	if o.workdir != "" {
		if !path.IsAbs(o.workdir) || strings.IndexByte(o.workdir, 0) >= 0 {
			return fmt.Errorf("invalid working directory %q: it must be an absolute path", o.workdir)
		}
		o.workdir = path.Clean(o.workdir)
	}
	if o.user != "" && !validUser(o.user) {
		return fmt.Errorf("invalid -u/--user %q: use name, uid, name:group or uid:gid", o.user)
	}
	return nil
}

// nsenterOptions returns the nsenter options for container id: stdin only
// with -i.
func (o *execOptions) nsenterOptions(id string, s streams) nsenter.ExecOptions {
	opts := nsenter.ExecOptions{
		ID:         id,
		Args:       o.args,
		Env:        o.env,
		WorkingDir: o.workdir,
		User:       o.user,
		TTY:        o.tty,
		Stdout:     s.out,
		Stderr:     s.err,
	}
	if o.interactive {
		opts.Stdin = s.in
	}
	return opts
}

// execResult turns the result of nsenter.Exec into the command's error:
// the process's exit code, an *runtime.InitError's code (127, 126, 125,
// printed), or 125 for gocker's own failures.
func execResult(code int, err error) error {
	if err != nil {
		var ie *runtime.InitError
		if errors.As(err, &ie) {
			return err
		}
		return &exitError{code: exitCodeError, err: err}
	}
	if code < 0 || code > 255 {
		return &exitError{code: exitCodeError, err: fmt.Errorf("process exited with invalid status %d", code)}
	}
	if code == 0 {
		return nil
	}
	return &exitError{code: code}
}

// execIsTerminal reports whether r is a terminal.
func execIsTerminal(r io.Reader) bool {
	f, ok := r.(*os.File)
	return ok && f != nil && tty.IsTerminal(f)
}

// Package cli implements the gocker command line with cobra. It parses and
// validates arguments, calls the engine packages (container store, image
// store, shim, cgroups, logs) and prints results; it holds no system logic
// of its own.
//
// Commands: run (foreground through shim.Run, or -d through shim.Spawn; an
// image is pulled first when it is not stored; the bridge network by
// default, ports published with -p; -t/-i for a terminal, -v for volumes,
// --cap-add/--cap-drop and --security-opt), exec (a process in a running
// container, through internal/nsenter), pull, images, ps (with Docker's
// PORTS column), logs, stop, rm, stats, inspect and volume
// (create/ls/inspect/rm of named volumes).
//
// Exit codes follow Docker: `run` exits with the container's exit code;
// errors of gocker itself and usage errors exit 125; a container program
// that cannot be found or executed exits 127 or 126 (*runtime.InitError).
// pull, images, logs, stop, rm, stats and inspect exit 1 when they fail or
// a container cannot be found or handled (stop, rm and inspect go on with
// the other containers first).
//
// PHASE 3 CONTRACT — owned by the "cli" track. cmd/gocker/main.go calls Execute.
package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/spf13/cobra"

	"github.com/hamoudiayoub/gocker/internal/cgroups"
	"github.com/hamoudiayoub/gocker/internal/container"
	"github.com/hamoudiayoub/gocker/internal/image"
	"github.com/hamoudiayoub/gocker/internal/paths"
	"github.com/hamoudiayoub/gocker/internal/runtime"
	"github.com/hamoudiayoub/gocker/internal/shim"
	"github.com/hamoudiayoub/gocker/internal/types"
)

// exitCodeError is the exit code of gocker's own failures and usage errors.
const exitCodeError = 125

// Hooks replaced by unit tests: no unit test may start a container, signal
// a process, touch /sys/fs/cgroup, mount anything or reach a registry.
var (
	geteuid       = os.Geteuid
	shimRun       = shim.Run
	shimSpawn     = shim.Spawn
	shimStop      = shim.Stop
	shimReconcile = shim.Reconcile
	shimRemove    = shim.Remove
	readStats     = func(id string) (*types.Stats, error) { return cgroups.Default().Stats(id) }
	hostMemTotal  = readHostMemTotal
	imageGet      = func(ref string) (*types.Image, error) { return image.Default().Get(ref) }
	imagePull     = func(ctx context.Context, ref string, opts image.PullOptions) (*types.Image, error) {
		return image.Default().Pull(ctx, ref, opts)
	}
	imageList = func() ([]types.Image, error) { return image.Default().List() }
)

// Execute runs the root command and returns the process exit code. For
// `run` in the foreground this is the container's exit code.
func Execute() int {
	return execute(os.Args[1:], streams{in: os.Stdin, out: os.Stdout, err: os.Stderr})
}

// streams are the standard streams of the CLI. In production they are the
// process's own *os.File, which run hands unchanged to the container.
type streams struct {
	in  io.Reader
	out io.Writer
	err io.Writer
}

func execute(args []string, s streams) int {
	root := newRootCmd(s)
	root.SetArgs(args)
	err := root.Execute()
	if err == nil {
		return 0
	}
	code, msg := exitStatus(err)
	if msg != nil {
		fmt.Fprintf(s.err, "gocker: %v\n", msg)
	}
	return code
}

// exitError makes Execute exit with code. err, when non-nil, is printed.
type exitError struct {
	code int
	err  error
}

func (e *exitError) Error() string {
	if e.err == nil {
		return fmt.Sprintf("exit status %d", e.code)
	}
	return e.err.Error()
}

func (e *exitError) Unwrap() error { return e.err }

// exitStatus maps an error returned by a command to an exit code and the
// error to print (nil when there is nothing to print).
func exitStatus(err error) (int, error) {
	var ee *exitError
	if errors.As(err, &ee) {
		return ee.code, ee.err
	}
	var ie *runtime.InitError
	if errors.As(err, &ie) && ie.ExitCode > 0 && ie.ExitCode < 256 {
		return ie.ExitCode, err
	}
	return exitCodeError, err
}

// usageError marks a command-line mistake; it prints a hint to --help.
type usageError struct {
	cmd string
	err error
}

func (e *usageError) Error() string {
	return fmt.Sprintf("%v\nSee '%s --help'.", e.err, e.cmd)
}

func (e *usageError) Unwrap() error { return e.err }

func newUsageError(cmd *cobra.Command, err error) error {
	return &usageError{cmd: cmd.CommandPath(), err: err}
}

// wrapArgs turns a cobra positional-argument validator's error into a usage error.
func wrapArgs(v cobra.PositionalArgs) cobra.PositionalArgs {
	return func(cmd *cobra.Command, args []string) error {
		if err := v(cmd, args); err != nil {
			return newUsageError(cmd, err)
		}
		return nil
	}
}

func newRootCmd(s streams) *cobra.Command {
	root := &cobra.Command{
		Use:               "gocker",
		Short:             "A container runtime written in Go from scratch",
		SilenceUsage:      true,
		SilenceErrors:     true,
		CompletionOptions: cobra.CompletionOptions{DisableDefaultCmd: true},
	}
	root.SetIn(s.in)
	root.SetOut(s.out)
	root.SetErr(s.err)
	root.SetFlagErrorFunc(func(cmd *cobra.Command, err error) error {
		return newUsageError(cmd, err)
	})
	root.AddCommand(newRunCmd(s), newPullCmd(), newImagesCmd(), newPsCmd(), newLogsCmd(),
		newStopCmd(), newRmCmd(), newStatsCmd(), newInspectCmd(),
		newExecCmd(s),   // phase 5, exec.go ("exec" track)
		newVolumeCmd(s), // phase 5, volume.go ("volumes" track)
		newVersionCmd(s),
		newDaemonCmd(s), // phase 7, daemon.go
		newBuildCmd(s),  // phase 7, build.go
	)
	return root
}

// newStore returns the container store under GOCKER_ROOT (or /var/lib/gocker).
func newStore() *container.Store { return container.NewStore(paths.ContainersDir()) }

// isUp reports whether a state says the container runs (possibly paused).
func isUp(st *types.ContainerState) bool {
	return st.Status == types.StatusRunning || st.Status == types.StatusPaused
}

// currentState returns st, or, when st says the container is up, the state
// repaired by shim.Reconcile (its shim may have died). A container removed
// meanwhile yields an error matching container.ErrNotFound.
func currentState(id string, st *types.ContainerState) (*types.ContainerState, error) {
	if !isUp(st) {
		return st, nil
	}
	rst, err := shimReconcile(id)
	if err != nil {
		return nil, err
	}
	if rst == nil {
		return st, nil
	}
	return rst, nil
}

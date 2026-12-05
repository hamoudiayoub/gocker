package cli

import (
	"fmt"
	"io"
	"time"

	"github.com/spf13/cobra"

	"github.com/hamoudiayoub/gocker/internal/container"
)

// defaultStopSeconds is the grace period of `stop` before SIGKILL.
const defaultStopSeconds = 10

func newStopCmd() *cobra.Command {
	var seconds int
	cmd := &cobra.Command{
		Use:   "stop [-t seconds] <container>...",
		Short: "Stop one or more running containers (the image stop signal, SIGTERM by default, then SIGKILL after a grace period)",
		Args:  wrapArgs(cobra.MinimumNArgs(1)),
		RunE: func(cmd *cobra.Command, args []string) error {
			if seconds < 0 {
				return newUsageError(cmd, fmt.Errorf("invalid --time %d: it must not be negative", seconds))
			}
			timeout := time.Duration(seconds) * time.Second
			return stopContainers(newStore(), cmd.OutOrStdout(), cmd.ErrOrStderr(), args, timeout)
		},
	}
	cmd.Flags().IntVarP(&seconds, "time", "t", defaultStopSeconds, "Seconds to wait for the container to exit before killing it")
	return cmd
}

// stopContainers stops each reference through shim.Stop, printing it on
// success and the error on failure. Stopping a container that does not run
// is not an error. It goes on after a failure and exits 1 if any failed.
func stopContainers(store *container.Store, out, errOut io.Writer, refs []string, timeout time.Duration) error {
	failed := false
	for _, ref := range refs {
		id, err := store.Resolve(ref)
		if err == nil {
			if err = shimStop(id, timeout); err != nil {
				err = fmt.Errorf("stop container %s: %w", ref, err)
			}
		}
		if err != nil {
			fmt.Fprintf(errOut, "gocker: %v\n", err)
			failed = true
			continue
		}
		fmt.Fprintln(out, ref)
	}
	if failed {
		return &exitError{code: 1}
	}
	return nil
}

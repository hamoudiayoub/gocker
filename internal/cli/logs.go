package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strconv"
	"syscall"

	"github.com/spf13/cobra"

	"github.com/hamoudiayoub/gocker/internal/container"
	"github.com/hamoudiayoub/gocker/internal/logs"
	"github.com/hamoudiayoub/gocker/internal/paths"
)

func newLogsCmd() *cobra.Command {
	var follow, timestamps bool
	var tail string
	cmd := &cobra.Command{
		Use:   "logs [-f] [-n N|all] [-t] <container>",
		Short: "Print the output of a container (stdout entries to stdout, stderr entries to stderr)",
		Args:  wrapArgs(cobra.ExactArgs(1)),
		RunE: func(cmd *cobra.Command, args []string) error {
			n, err := parseTail(tail)
			if err != nil {
				return newUsageError(cmd, err)
			}
			ctx := context.Background()
			if follow {
				var stop context.CancelFunc
				ctx, stop = signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM)
				defer stop()
			}
			opts := logs.ReadOptions{Follow: follow, Tail: n, Timestamps: timestamps}
			return showLogs(ctx, newStore(), args[0], opts, cmd.OutOrStdout(), cmd.ErrOrStderr())
		},
	}
	f := cmd.Flags()
	f.BoolVarP(&follow, "follow", "f", false, "Follow the output until the container stops")
	f.StringVarP(&tail, "tail", "n", "all", `Number of lines to show from the end of the logs, or "all"`)
	f.BoolVarP(&timestamps, "timestamps", "t", false, "Prefix each line with its timestamp (RFC 3339, nanoseconds)")
	return cmd
}

// parseTail parses the value of --tail: "all" or a number (negative means all).
func parseTail(s string) (int, error) {
	if s == "all" {
		return -1, nil
	}
	n, err := strconv.Atoi(s)
	if err != nil {
		return 0, fmt.Errorf(`invalid --tail %q: want a number or "all"`, s)
	}
	if n < 0 {
		return -1, nil
	}
	return n, nil
}

// showLogs prints the log of container ref. With opts.Follow it keeps
// printing until the container no longer runs (according to
// shim.Reconcile, which also catches a dead shim) or ctx is cancelled.
func showLogs(ctx context.Context, store *container.Store, ref string, opts logs.ReadOptions, out, errOut io.Writer) error {
	id, err := store.Resolve(ref)
	if err != nil {
		return &exitError{code: 1, err: err}
	}
	if opts.Follow {
		warned := false
		opts.Done = func() bool {
			st, err := shimReconcile(id)
			if err != nil {
				// Removed, or unreadable: nothing more will be followed.
				if !errors.Is(err, container.ErrNotFound) && !warned {
					fmt.Fprintf(errOut, "gocker: warning: %v\n", err)
					warned = true
				}
				return true
			}
			return st == nil || !isUp(st)
		}
	}
	err = logs.Read(ctx, paths.ContainerLog(id), opts, out, errOut)
	if err != nil && !errors.Is(err, context.Canceled) {
		return &exitError{code: 1, err: err}
	}
	return nil
}

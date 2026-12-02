package cli

import (
	"errors"
	"fmt"
	"io"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"

	"github.com/hamoudiayoub/gocker/internal/container"
	"github.com/hamoudiayoub/gocker/internal/types"
)

// errUnchanged aborts an UpdateState whose re-check found nothing to change.
var errUnchanged = errors.New("state unchanged")

// vanishedError is recorded when a running container's process disappeared
// without anyone recording its exit.
const vanishedError = "process vanished"

func newPsCmd() *cobra.Command {
	var all, quiet bool
	cmd := &cobra.Command{
		Use:   "ps [-a] [-q]",
		Short: "List containers (running ones by default)",
		Args:  wrapArgs(cobra.NoArgs),
		RunE: func(cmd *cobra.Command, args []string) error {
			return listContainers(newStore(), cmd.OutOrStdout(), cmd.ErrOrStderr(), all, quiet, time.Now())
		},
	}
	cmd.Flags().BoolVarP(&all, "all", "a", false, "Show all containers (default shows just running)")
	cmd.Flags().BoolVarP(&quiet, "quiet", "q", false, "Only display container IDs")
	return cmd
}

func listContainers(store *container.Store, out, errOut io.Writer, all, quiet bool, now time.Time) error {
	list, err := store.List()
	if err != nil {
		return err
	}
	var shown []container.Container
	for _, c := range list {
		st, err := reconcile(store, c, now)
		if errors.Is(err, container.ErrNotFound) {
			continue // removed meanwhile
		}
		if err != nil {
			fmt.Fprintf(errOut, "gocker: warning: %v\n", err)
		} else {
			c.State = st
		}
		if all || isUp(c.State) {
			shown = append(shown, c)
		}
	}

	if quiet {
		for _, c := range shown {
			fmt.Fprintln(out, shortID(c.Config.ID))
		}
		return nil
	}
	w := tabwriter.NewWriter(out, 0, 0, 3, ' ', 0)
	fmt.Fprintln(w, "CONTAINER ID\tIMAGE\tCOMMAND\tCREATED\tSTATUS\tNAMES")
	for _, c := range shown {
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\n",
			shortID(c.Config.ID),
			imageColumn(c.Config),
			formatCommand(c.Config.Args),
			ago(createdTime(c), now),
			statusString(c.State, now),
			c.Config.Name)
	}
	return w.Flush()
}

func isUp(st *types.ContainerState) bool {
	return st.Status == types.StatusRunning || st.Status == types.StatusPaused
}

// imageColumn is the image reference, or the rootfs directory for --rootfs containers.
func imageColumn(cfg *types.ContainerConfig) string {
	if cfg.Image != "" {
		return cfg.Image
	}
	return cfg.RootfsDir
}

func createdTime(c container.Container) time.Time {
	if !c.Config.CreatedAt.IsZero() {
		return c.Config.CreatedAt
	}
	return c.State.CreatedAt
}

// isVanished reports whether a container marked running has lost its
// process: the container init is gone (or its PID was reused) and so is the
// process that would have recorded its exit (the foreground CLI in phase 1).
func isVanished(st *types.ContainerState) bool {
	if !isUp(st) || container.ProcessAlive(st.Pid, st.PidStartTime) {
		return false
	}
	return st.ShimPid <= 0 || !container.ProcessAlive(st.ShimPid, st.ShimStartTime)
}

// reconcile marks a running container whose processes vanished as stopped
// (minimal phase-1 reconciliation). It returns the up-to-date state.
func reconcile(store *container.Store, c container.Container, now time.Time) (*types.ContainerState, error) {
	if !isVanished(c.State) {
		return c.State, nil
	}
	st, err := store.UpdateState(c.Config.ID, func(st *types.ContainerState) error {
		if !isVanished(st) { // re-check under the lock
			return errUnchanged
		}
		st.Status = types.StatusStopped
		st.Error = vanishedError
		st.FinishedAt = now.UTC()
		st.Pid, st.PidStartTime = 0, 0
		st.ShimPid, st.ShimStartTime = 0, 0
		return nil
	})
	if errors.Is(err, errUnchanged) {
		return store.LoadState(c.Config.ID)
	}
	if err != nil {
		return nil, fmt.Errorf("reconcile container %s: %w", shortID(c.Config.ID), err)
	}
	return st, nil
}

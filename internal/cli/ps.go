package cli

import (
	"errors"
	"fmt"
	"io"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"

	"github.com/hamoudiayoub/gocker/internal/container"
	"github.com/hamoudiayoub/gocker/internal/firewall"
	"github.com/hamoudiayoub/gocker/internal/types"
)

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

// listContainers prints the containers, newest first, with Docker's
// columns: CONTAINER ID, IMAGE, COMMAND, CREATED, STATUS, PORTS, NAMES.
// Containers recorded as running go through shim.Reconcile first, so that
// one whose shim died shows as stopped.
func listContainers(store *container.Store, out, errOut io.Writer, all, quiet bool, now time.Time) error {
	list, err := store.List()
	if err != nil {
		return err
	}
	var shown []container.Container
	for _, c := range list {
		st, err := currentState(c.Config.ID, c.State)
		switch {
		case errors.Is(err, container.ErrNotFound):
			continue // removed meanwhile
		case err != nil:
			fmt.Fprintf(errOut, "gocker: warning: reconcile container %s: %v\n", shortID(c.Config.ID), err)
		default:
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
	fmt.Fprintln(w, "CONTAINER ID\tIMAGE\tCOMMAND\tCREATED\tSTATUS\tPORTS\tNAMES")
	for _, c := range shown {
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\t%s\n",
			shortID(c.Config.ID),
			imageColumn(c.Config),
			formatCommand(c.Config.Args),
			ago(createdTime(c), now),
			statusString(c.State, now),
			portsColumn(c),
			c.Config.Name)
	}
	return w.Flush()
}

// portsColumn renders the published ports of a running (or paused)
// container like Docker ("0.0.0.0:8080->80/tcp, ..."); a container that is
// not up publishes nothing.
func portsColumn(c container.Container) string {
	if !isUp(c.State) {
		return ""
	}
	return firewall.FormatPorts(c.Config.Ports)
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

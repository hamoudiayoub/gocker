package cli

import (
	"errors"
	"fmt"
	"io"

	"github.com/spf13/cobra"

	"github.com/hamoudiayoub/gocker/internal/container"
)

func newRmCmd() *cobra.Command {
	var force bool
	cmd := &cobra.Command{
		Use:   "rm [-f] <container>...",
		Short: "Remove one or more containers (by ID, ID prefix or name)",
		Args:  wrapArgs(cobra.MinimumNArgs(1)),
		RunE: func(cmd *cobra.Command, args []string) error {
			return removeContainers(newStore(), cmd.OutOrStdout(), cmd.ErrOrStderr(), args, force)
		},
	}
	cmd.Flags().BoolVarP(&force, "force", "f", false, "Kill a running container (SIGKILL) before removing it")
	return cmd
}

// removeContainers removes each reference, printing it on success and the
// error on failure. It goes on after a failure and exits 1 if any failed.
func removeContainers(store *container.Store, out, errOut io.Writer, refs []string, force bool) error {
	failed := false
	for _, ref := range refs {
		if err := removeContainer(store, ref, force); err != nil {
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

// removeContainer removes one container: a running one only with force
// (shim.Stop without grace period), then shim.Cleanup releases what it
// still holds on the host and the store forgets it. A container that
// disappears meanwhile (e.g. its shim honoured --rm) counts as removed.
func removeContainer(store *container.Store, ref string, force bool) error {
	id, err := store.Resolve(ref)
	if err != nil {
		return err
	}
	st, err := store.LoadState(id)
	if err == nil {
		st, err = currentState(id, st)
	}
	if errors.Is(err, container.ErrNotFound) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("remove container %s: %w", ref, err)
	}
	if isUp(st) {
		if !force {
			return fmt.Errorf("cannot remove running container %s: stop it first or use -f", ref)
		}
		if err := shimStop(id, 0); err != nil && !errors.Is(err, container.ErrNotFound) {
			return fmt.Errorf("kill container %s: %w", ref, err)
		}
	}
	if err := shimCleanup(id); err != nil {
		return fmt.Errorf("remove container %s: %w", ref, err)
	}
	if err := store.Delete(id); err != nil && !errors.Is(err, container.ErrNotFound) {
		return fmt.Errorf("remove container %s: %w", ref, err)
	}
	return nil
}

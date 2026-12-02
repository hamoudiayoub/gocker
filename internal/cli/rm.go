package cli

import (
	"errors"
	"fmt"
	"io"
	"syscall"
	"time"

	"github.com/spf13/cobra"

	"github.com/hamoudiayoub/gocker/internal/container"
)

// killTimeout bounds how long `rm -f` waits for a killed container to exit.
const killTimeout = 5 * time.Second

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
	cmd.Flags().BoolVarP(&force, "force", "f", false, "Kill (SIGKILL) a running container before removing it")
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

func removeContainer(store *container.Store, ref string, force bool) error {
	id, err := store.Resolve(ref)
	if err != nil {
		return err
	}
	st, err := store.LoadState(id)
	if err != nil {
		return err
	}
	if isUp(st) && container.ProcessAlive(st.Pid, st.PidStartTime) {
		if !force {
			return fmt.Errorf("cannot remove running container %s: use rm -f to kill it first", ref)
		}
		err := container.SignalProcess(st.Pid, st.PidStartTime, syscall.SIGKILL)
		if err != nil && !errors.Is(err, container.ErrProcessGone) {
			return fmt.Errorf("kill container %s: %w", ref, err)
		}
		if !container.WaitProcessGone(st.Pid, st.PidStartTime, killTimeout) {
			return fmt.Errorf("container %s still running %s after SIGKILL", ref, killTimeout)
		}
	}
	if err := store.Delete(id); err != nil {
		return fmt.Errorf("remove container %s: %w", ref, err)
	}
	return nil
}

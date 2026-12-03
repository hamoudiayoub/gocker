package cli

import (
	"encoding/json"
	"fmt"
	"io"

	"github.com/spf13/cobra"

	"github.com/hamoudiayoub/gocker/internal/container"
	"github.com/hamoudiayoub/gocker/internal/types"
)

func newInspectCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "inspect <container>...",
		Short: "Print the configuration and state of containers as JSON",
		Args:  wrapArgs(cobra.MinimumNArgs(1)),
		RunE: func(cmd *cobra.Command, args []string) error {
			return inspectContainers(newStore(), cmd.OutOrStdout(), cmd.ErrOrStderr(), args)
		},
	}
}

// inspected is one element of the output of `inspect`: config.json and
// state.json as stored (their own JSON field names).
type inspected struct {
	Config *types.ContainerConfig `json:"Config"`
	State  *types.ContainerState  `json:"State"`
}

// inspectContainers prints a JSON array (indented by 4 spaces) with one
// element per reference found, in order, and the errors on errOut. It exits
// 1 if any reference failed; the array is printed anyway, possibly empty.
func inspectContainers(store *container.Store, out, errOut io.Writer, refs []string) error {
	list := []inspected{}
	failed := false
	for _, ref := range refs {
		c, err := inspectOne(store, ref)
		if err != nil {
			fmt.Fprintf(errOut, "gocker: %v\n", err)
			failed = true
			continue
		}
		list = append(list, c)
	}
	enc := json.NewEncoder(out)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "    ")
	if err := enc.Encode(list); err != nil {
		return &exitError{code: 1, err: fmt.Errorf("write output: %w", err)}
	}
	if failed {
		return &exitError{code: 1}
	}
	return nil
}

// inspectOne loads a container; a running one goes through shim.Reconcile.
func inspectOne(store *container.Store, ref string) (inspected, error) {
	id, err := store.Resolve(ref)
	if err != nil {
		return inspected{}, err
	}
	cfg, err := store.LoadConfig(id)
	if err != nil {
		return inspected{}, err
	}
	st, err := store.LoadState(id)
	if err != nil {
		return inspected{}, err
	}
	if st, err = currentState(id, st); err != nil {
		return inspected{}, fmt.Errorf("inspect container %s: %w", ref, err)
	}
	return inspected{Config: cfg, State: st}, nil
}

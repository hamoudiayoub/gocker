package cli

// PHASE 5 — owned by the "volumes" track: `gocker volume create|ls|inspect|rm`
// on top of internal/volume. Every subcommand exits 1 when it fails (rm and
// inspect go on with the other names first), 125 on a usage error.

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"

	"github.com/hamoudiayoub/gocker/internal/volume"
)

// volumeDriver is the only volume driver: a directory of the gocker state.
const volumeDriver = "local"

func newVolumeCmd(s streams) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "volume",
		Short: "Manage named volumes",
		Long: "Manage named volumes: directories of the gocker state (<state>/volumes/<name>/_data)\n" +
			"that containers mount with -v <name>:<path>[:ro] and that outlive them.\n\n" +
			"gocker run -v creates a named volume that does not exist yet. A volume that a\n" +
			"container still mounts (running or stopped, until gocker rm) cannot be removed.",
		Args: cobra.ArbitraryArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			if len(args) > 0 {
				return newUsageError(cmd, fmt.Errorf("unknown command %q for %q", args[0], cmd.CommandPath()))
			}
			return cmd.Help()
		},
	}
	cmd.AddCommand(newVolumeCreateCmd(), newVolumeLsCmd(), newVolumeInspectCmd(), newVolumeRmCmd())
	return cmd
}

func newVolumeCreateCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "create [name]",
		Short: "Create a named volume",
		Long: "Create a named volume and print its name. Without a name, a random 64-character\n" +
			"hexadecimal one is chosen. Names match [a-zA-Z0-9][a-zA-Z0-9_.-]*; creating a\n" +
			"volume that exists is not an error.",
		Args: wrapArgs(cobra.MaximumNArgs(1)),
		RunE: func(cmd *cobra.Command, args []string) error {
			name := ""
			if len(args) == 1 {
				name = args[0]
			}
			return volumeCreate(volume.Default(), cmd.OutOrStdout(), name)
		},
	}
}

// volumeCreate creates name (a random one if empty) and prints it.
func volumeCreate(store *volume.Store, out io.Writer, name string) error {
	if name == "" {
		var err error
		if name, err = volumeRandomName(); err != nil {
			return &exitError{code: 1, err: err}
		}
	}
	v, err := store.Create(name)
	if err != nil {
		return &exitError{code: 1, err: err}
	}
	fmt.Fprintln(out, v.Name)
	return nil
}

// volumeRandomName returns 64 random lowercase hex characters, like Docker's
// anonymous volume names.
func volumeRandomName() (string, error) {
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("generate volume name: %w", err)
	}
	return hex.EncodeToString(b[:]), nil
}

func newVolumeLsCmd() *cobra.Command {
	var quiet bool
	cmd := &cobra.Command{
		Use:     "ls [-q]",
		Aliases: []string{"list"},
		Short:   "List named volumes",
		Long:    "List named volumes, sorted by name, with their driver (always local).",
		Args:    wrapArgs(cobra.NoArgs),
		RunE: func(cmd *cobra.Command, args []string) error {
			list, err := volume.Default().List()
			if err != nil {
				return &exitError{code: 1, err: err}
			}
			return volumeList(cmd.OutOrStdout(), list, quiet)
		},
	}
	cmd.Flags().BoolVarP(&quiet, "quiet", "q", false, "Only display volume names")
	return cmd
}

// volumeList prints list in its order: Docker's DRIVER and VOLUME NAME
// columns, or with quiet the names alone.
func volumeList(out io.Writer, list []volume.Volume, quiet bool) error {
	if quiet {
		for _, v := range list {
			fmt.Fprintln(out, v.Name)
		}
		return nil
	}
	w := tabwriter.NewWriter(out, 0, 0, 3, ' ', 0)
	fmt.Fprintln(w, "DRIVER\tVOLUME NAME")
	for _, v := range list {
		fmt.Fprintf(w, "%s\t%s\n", volumeDriver, v.Name)
	}
	return w.Flush()
}

func newVolumeInspectCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "inspect <name>...",
		Short: "Print named volumes as JSON",
		Long: "Print a JSON array with, for each volume found, its creation time (RFC 3339,\n" +
			"UTC), driver, host mountpoint and name. Unknown names are reported on stderr\n" +
			"and make the command exit 1; the array is printed anyway.",
		Args: wrapArgs(cobra.MinimumNArgs(1)),
		RunE: func(cmd *cobra.Command, args []string) error {
			return volumeInspect(volume.Default(), cmd.OutOrStdout(), cmd.ErrOrStderr(), args)
		},
	}
}

// volumeInspected is one element of the output of `volume inspect`, with
// Docker's field names.
type volumeInspected struct {
	CreatedAt  string `json:"CreatedAt"`
	Driver     string `json:"Driver"`
	Mountpoint string `json:"Mountpoint"`
	Name       string `json:"Name"`
}

func volumeInspectedOf(v *volume.Volume) volumeInspected {
	return volumeInspected{
		CreatedAt:  v.CreatedAt.UTC().Format(time.RFC3339),
		Driver:     volumeDriver,
		Mountpoint: v.Mountpoint,
		Name:       v.Name,
	}
}

// volumeInspect prints a JSON array (indented by 4 spaces, like `inspect`)
// with one element per name found, in order, and the errors on errOut. It
// exits 1 if any name failed.
func volumeInspect(store *volume.Store, out, errOut io.Writer, names []string) error {
	list := []volumeInspected{}
	failed := false
	for _, name := range names {
		v, err := store.Get(name)
		if err != nil {
			fmt.Fprintf(errOut, "gocker: %v\n", err)
			failed = true
			continue
		}
		list = append(list, volumeInspectedOf(v))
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

func newVolumeRmCmd() *cobra.Command {
	return &cobra.Command{
		Use:     "rm <name>...",
		Aliases: []string{"remove"},
		Short:   "Remove named volumes and their data",
		Long: "Remove named volumes and their data, printing each name removed. A volume that\n" +
			"a container still mounts (running or stopped) is refused: remove the container\n" +
			"first. The command goes on with the other names and exits 1 if any failed.",
		Args: wrapArgs(cobra.MinimumNArgs(1)),
		RunE: func(cmd *cobra.Command, args []string) error {
			return volumeRemove(volume.Default(), cmd.OutOrStdout(), cmd.ErrOrStderr(), args)
		},
	}
}

// volumeRemove removes each name, printing it on success and the error on
// failure. It goes on after a failure and exits 1 if any failed.
func volumeRemove(store *volume.Store, out, errOut io.Writer, names []string) error {
	failed := false
	for _, name := range names {
		if err := store.Remove(name); err != nil {
			fmt.Fprintf(errOut, "gocker: %v\n", err)
			failed = true
			continue
		}
		fmt.Fprintln(out, name)
	}
	if failed {
		return &exitError{code: 1}
	}
	return nil
}

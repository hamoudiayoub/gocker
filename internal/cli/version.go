package cli

import (
	"fmt"
	"runtime"

	"github.com/spf13/cobra"
)

// Version is gocker's version, set at build time:
//
//	go build -ldflags "-X github.com/hamoudiayoub/gocker/internal/cli.Version=$(git describe --tags --always --dirty)" ./cmd/gocker
var Version = "dev"

func newVersionCmd(s streams) *cobra.Command {
	return &cobra.Command{
		Use:   "version",
		Short: "Show the gocker version",
		Args:  wrapArgs(cobra.NoArgs),
		RunE: func(cmd *cobra.Command, args []string) error {
			_, err := fmt.Fprintf(s.out, "gocker %s (%s, %s/%s)\n", Version, runtime.Version(), runtime.GOOS, runtime.GOARCH)
			return err
		},
	}
}

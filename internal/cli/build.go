package cli

// Phase 7: `gocker build -t name:tag [-f Dockerfile] [--build-arg K=V]
// [--network MODE] CONTEXT`, on top of internal/build.

import (
	"context"
	"fmt"
	"os/signal"
	"strings"
	"syscall"

	"github.com/spf13/cobra"

	"github.com/hamoudiayoub/gocker/internal/build"
	"github.com/hamoudiayoub/gocker/internal/types"
)

func newBuildCmd(s streams) *cobra.Command {
	var (
		tag, file, network string
		buildArgs          []string
	)
	cmd := &cobra.Command{
		Use:   "build -t NAME:TAG [flags] CONTEXT",
		Short: "Build an image from a Dockerfile",
		Long: "Build an image from a Dockerfile subset: FROM, RUN, COPY, ADD (local files), ENV, ARG,\n" +
			"WORKDIR, USER, CMD, ENTRYPOINT, STOPSIGNAL (EXPOSE, LABEL, MAINTAINER and VOLUME are ignored).\n" +
			"Every RUN step runs in a temporary container; its changes become a layer.",
		Example: "  gocker build -t hello:1 .",
		Args:    wrapArgs(cobra.ExactArgs(1)),
		RunE: func(cmd *cobra.Command, args []string) error {
			if tag == "" {
				return newUsageError(cmd, fmt.Errorf("a tag is required: -t name:tag"))
			}
			switch network {
			case types.NetworkBridge, types.NetworkNone, types.NetworkHost:
			default:
				return newUsageError(cmd, fmt.Errorf("invalid --network %q: use bridge, none or host", network))
			}
			bargs := map[string]string{}
			for _, kv := range buildArgs {
				k, v, ok := strings.Cut(kv, "=")
				if !ok || k == "" {
					return newUsageError(cmd, fmt.Errorf("invalid --build-arg %q: want KEY=VALUE", kv))
				}
				bargs[k] = v
			}
			if euid := geteuid(); euid != 0 {
				return fmt.Errorf("gocker build requires root (euid 0, got %d): try sudo", euid)
			}
			ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
			defer stop()
			_, err := build.Build(ctx, build.Options{
				ContextDir: args[0], Dockerfile: file, Tag: tag, Network: network,
				BuildArgs: bargs, Out: s.out,
			})
			return err
		},
	}
	f := cmd.Flags()
	f.StringVarP(&tag, "tag", "t", "", "Name and tag of the image (name:tag)")
	f.StringVarP(&file, "file", "f", "", "Dockerfile path (default: CONTEXT/Dockerfile)")
	f.StringVar(&network, "network", types.NetworkBridge, "Network mode of RUN steps: bridge, none or host")
	f.StringArrayVar(&buildArgs, "build-arg", nil, "Set a build argument (KEY=VALUE)")
	return cmd
}

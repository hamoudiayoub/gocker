package cli

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"

	"github.com/hamoudiayoub/gocker/internal/image"
	"github.com/hamoudiayoub/gocker/internal/types"
)

func newPullCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "pull <image>",
		Short: "Download an image from a registry",
		Long: "Download an image from a registry and store it locally.\n\n" +
			"The reference is normalised like Docker (alpine → docker.io/library/alpine:latest);\n" +
			"layers already stored are not downloaded again. Registries on localhost,\n" +
			"127.0.0.1 or [::1] are reached over plain HTTP, all others over HTTPS.\n" +
			"gocker prints the progress, then the full reference.",
		Example: "  gocker pull alpine:3.20\n" +
			"  gocker pull nginx@sha256:<digest>\n" +
			"  gocker pull localhost:5000/app:1",
		Args: wrapArgs(cobra.ExactArgs(1)),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
			defer stop()
			return pullImage(ctx, args[0], cmd.OutOrStdout())
		},
	}
}

// pullImage pulls ref with its progress on out, then prints its full
// reference (e.g. docker.io/library/alpine:3.20) on its own line. Any
// failure exits 1.
func pullImage(ctx context.Context, ref string, out io.Writer) error {
	r, err := image.ParseReference(ref)
	if err != nil {
		return &exitError{code: 1, err: err}
	}
	if _, err := imagePull(ctx, ref, image.PullOptions{Progress: out}); err != nil {
		return &exitError{code: 1, err: err}
	}
	fmt.Fprintln(out, r.String())
	return nil
}

func newImagesCmd() *cobra.Command {
	var quiet bool
	cmd := &cobra.Command{
		Use:   "images [-q]",
		Short: "List the images stored locally",
		Long: "List the images stored locally, one line per repository and tag.\n\n" +
			"IMAGE ID is the start of the image config digest; SIZE is the sum of the\n" +
			"compressed layers, in decimal units. An image pulled by digest only has the\n" +
			"tag <none>.",
		Args: wrapArgs(cobra.NoArgs),
		RunE: func(cmd *cobra.Command, args []string) error {
			list, err := imageList()
			if err != nil {
				return &exitError{code: 1, err: fmt.Errorf("list images: %w", err)}
			}
			return listImages(cmd.OutOrStdout(), list, quiet, time.Now())
		},
	}
	cmd.Flags().BoolVarP(&quiet, "quiet", "q", false, "Only display image IDs (each once)")
	return cmd
}

// listImages prints list in its order (image.Store.List sorts it by
// repository then tag): a table, or with quiet each image ID once.
func listImages(out io.Writer, list []types.Image, quiet bool, now time.Time) error {
	if quiet {
		seen := map[string]bool{}
		for _, img := range list {
			id := imageID(img.ConfigDigest)
			if !seen[id] {
				seen[id] = true
				fmt.Fprintln(out, id)
			}
		}
		return nil
	}
	w := tabwriter.NewWriter(out, 0, 0, 3, ' ', 0)
	fmt.Fprintln(w, "REPOSITORY\tTAG\tIMAGE ID\tCREATED\tSIZE")
	for _, img := range list {
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\n",
			familiarRepository(img.Repository),
			imageTag(img.Tag),
			imageID(img.ConfigDigest),
			imageCreated(img.Created, now),
			decimalSize(img.Size))
	}
	return w.Flush()
}

// familiarRepository is the repository as Docker shows it: without the
// docker.io/ domain, and without library/ for official images
// ("docker.io/library/alpine" → "alpine", "docker.io/bitnami/redis" →
// "bitnami/redis"); other registries keep their domain.
func familiarRepository(repo string) string {
	rest, ok := strings.CutPrefix(repo, "docker.io/")
	if !ok {
		return repo
	}
	if name, ok := strings.CutPrefix(rest, "library/"); ok && !strings.Contains(name, "/") {
		return name
	}
	return rest
}

// imageTag is tag, or "<none>" for an image stored without one (pulled by
// digest). Tags never contain ':', digests do.
func imageTag(tag string) string {
	if tag == "" || strings.Contains(tag, ":") {
		return "<none>"
	}
	return tag
}

// imageID is the short image ID: the first 12 hex characters of the config digest.
func imageID(configDigest string) string {
	_, hex, ok := strings.Cut(configDigest, ":")
	if !ok {
		hex = configDigest
	}
	if len(hex) > 12 {
		return hex[:12]
	}
	return hex
}

// imageCreated renders the CREATED column: "3 weeks ago", or "N/A" when unknown.
func imageCreated(t, now time.Time) string {
	if t.IsZero() {
		return "N/A"
	}
	return ago(t, now)
}

var sizeUnits = []string{"B", "kB", "MB", "GB", "TB", "PB", "EB"}

// decimalSize renders a byte count like Docker: decimal units and three
// significant digits ("7.8MB", "123MB", "512B"). Unlike Docker, a value
// that rounds up to 1000 moves to the next unit ("1MB", not "1e+03kB").
func decimalSize(n int64) string {
	size := float64(n)
	i := 0
	for (size >= 1000 || size <= -1000) && i < len(sizeUnits)-1 {
		size /= 1000
		i++
	}
	s := strconv.FormatFloat(size, 'g', 3, 64)
	if v, _ := strconv.ParseFloat(s, 64); (v >= 1000 || v <= -1000) && i < len(sizeUnits)-1 {
		size /= 1000
		i++
		s = strconv.FormatFloat(size, 'g', 3, 64)
	}
	return s + sizeUnits[i]
}

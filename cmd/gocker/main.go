// Command gocker is a container runtime written in Go from scratch.
package main

import (
	"os"

	"github.com/hamoudiayoub/gocker/internal/cli"
	"github.com/hamoudiayoub/gocker/internal/initproc"
	"github.com/hamoudiayoub/gocker/internal/nsenter"
	"github.com/hamoudiayoub/gocker/internal/shim"
)

func main() {
	// Special case: we are the re-executed child, already inside the new
	// namespaces. This must run before cobra or anything else starts.
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "init":
			initproc.Main(os.Args[2:]) // never returns
		case "shim":
			// Detached supervisor started by `run -d` (shim.Spawn).
			shim.Main(os.Args[2:]) // never returns
		case nsenter.ChildCommand:
			// `gocker exec` helper, already inside the container's namespaces.
			nsenter.ChildMain(os.Args[2:]) // never returns
		}
	}
	os.Exit(cli.Execute())
}

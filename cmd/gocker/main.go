// Command gocker is a container runtime written in Go from scratch.
package main

import (
	"os"

	"gocker/internal/cli"
	"gocker/internal/initproc"
)

func main() {
	// Special case: we are the re-executed child, already inside the new
	// namespaces. This must run before cobra or anything else starts.
	if len(os.Args) > 1 && os.Args[1] == "init" {
		initproc.Main(os.Args[2:]) // never returns
	}
	os.Exit(cli.Execute())
}

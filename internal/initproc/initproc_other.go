//go:build !linux

package initproc

import (
	"fmt"
	"os"
)

func hostSystem() system { return system{} }

func run(args []string, sys system) int {
	fmt.Fprintln(os.Stderr, "gocker init: containers are only supported on Linux")
	return 1
}

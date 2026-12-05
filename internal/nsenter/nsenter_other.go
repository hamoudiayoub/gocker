//go:build !linux

package nsenter

import (
	"errors"
	"fmt"
	"os"
)

func execContainer(ExecOptions) (int, error) {
	return -1, errors.New("exec: gocker only runs on Linux")
}

func childMain([]string) {
	fmt.Fprintln(os.Stderr, "gocker exec-init: gocker only runs on Linux")
	os.Exit(125)
}

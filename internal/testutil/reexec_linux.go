// Package testutil holds helpers shared by unit tests.
package testutil

import (
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
)

// reexecEnv marks the re-executed copy, so that it does not copy itself again.
const reexecEnv = "_GOCKER_TEST_ACCESSIBLE_COPY"

// ReexecFromAccessibleCopy makes the test binary executable by every user
// for tests that switch to another uid (e.g. 1000) and then execute it.
//
// `sudo go test` builds test binaries in a private (0700) directory of root,
// so a helper that has become uid 1000 cannot execute them. When running as
// root from such a place, this copies the binary into a world-readable
// temporary directory, runs the copy with the same arguments and exits with
// its status; otherwise it returns at once. Call it first in TestMain, after
// dispatching helper modes.
func ReexecFromAccessibleCopy() {
	if os.Geteuid() != 0 || os.Getenv(reexecEnv) != "" {
		return
	}
	exe, err := os.Executable()
	if err != nil || othersCanExec(exe) {
		return
	}
	base := "/tmp"
	if !othersCanExec(base) {
		base = os.TempDir()
	}
	dir, err := os.MkdirTemp(base, "gocker-test-bin-")
	if err != nil {
		return
	}
	dst := filepath.Join(dir, filepath.Base(exe))
	if os.Chmod(dir, 0o755) != nil || copyFile(exe, dst) != nil || !othersCanExec(dst) {
		os.RemoveAll(dir)
		return
	}
	cmd := exec.Command(dst, os.Args[1:]...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	cmd.Env = append(os.Environ(), reexecEnv+"=1")
	err = cmd.Run()
	os.RemoveAll(dir)
	var exitErr *exec.ExitError
	switch {
	case err == nil:
		os.Exit(0)
	case errors.As(err, &exitErr) && exitErr.ExitCode() >= 0:
		os.Exit(exitErr.ExitCode())
	default:
		os.Exit(1)
	}
}

// othersCanExec reports whether a user other than the owner can reach and
// execute p: every directory above it and p itself have the x bit for others.
func othersCanExec(p string) bool {
	fi, err := os.Stat(p)
	if err != nil || fi.Mode().Perm()&0o001 == 0 {
		return false
	}
	for dir := filepath.Dir(p); ; dir = filepath.Dir(dir) {
		fi, err := os.Stat(dir)
		if err != nil || fi.Mode().Perm()&0o001 == 0 {
			return false
		}
		if dir == filepath.Dir(dir) {
			return true
		}
	}
}

func copyFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o755)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		return err
	}
	return out.Close()
}

package shim

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/hamoudiayoub/gocker/internal/container"
)

// ShimEnv is set to "1" in the environment of the shim started by Spawn so
// that Main refuses to run when invoked by hand. Main removes it before
// starting the container.
const ShimEnv = "_GOCKER_SHIM"

// rootEnv is the variable that moves the state root (see internal/paths).
const rootEnv = "GOCKER_ROOT"

// Spawn starts a detached shim ("gocker shim <id>": own session, stdio on
// /dev/null) for a created container and waits for its report: nil once the
// container is running, or the start error (*runtime.InitError keeps its
// exit code). The shim keeps running after the caller exits.
//
// Every failure the shim reports is a *runtime.InitError (125 when it had
// no specific code). A shim that dies before reporting gives "shim exited
// before reporting: <state.Error or its exit status>". A shim that does not
// report within 30 s is killed, and Reconcile repairs the state.
func Spawn(id string) error {
	if !container.ValidID(id) {
		return fmt.Errorf("spawn shim: invalid container ID %q", id)
	}
	r, w, err := os.Pipe()
	if err != nil {
		return fmt.Errorf("spawn shim: report pipe: %w", err)
	}
	cmd, err := shimCommand(id, w)
	if err == nil {
		err = cmd.Start()
	}
	// Close our copy of the write end at once, or a dead shim would never
	// give EOF.
	w.Close()
	if err != nil {
		r.Close()
		return fmt.Errorf("start the shim of container %s: %w", short(id), err)
	}

	done := make(chan error, 1)
	go func() { done <- readReport(r) }()
	timer := time.NewTimer(spawnTimeout)
	defer timer.Stop()

	select {
	case rerr := <-done:
		r.Close()
		if errors.Is(rerr, errNoReport) {
			status := waitShim(cmd, 2*time.Second)
			detail := status
			if st, err := Reconcile(id); err == nil && st.Error != "" {
				detail = st.Error
			}
			return fmt.Errorf("shim exited before reporting: %s", detail)
		}
		// The shim is a daemon from now on: never wait for it.
		cmd.Process.Release()
		return rerr
	case <-timer.C:
		cmd.Process.Kill()
		r.Close() // unblocks the reader
		<-done
		waitShim(cmd, 5*time.Second)
		Reconcile(id)
		return fmt.Errorf("the shim of container %s did not report within %v and was killed", short(id), spawnTimeout)
	}
}

// waitShim reaps a shim that is expected to be dead and describes how it
// ended, waiting at most d.
func waitShim(cmd *exec.Cmd, d time.Duration) string {
	done := make(chan string, 1)
	go func() {
		err := cmd.Wait()
		switch {
		case err == nil:
			done <- "exit status 0"
		default:
			done <- err.Error()
		}
	}()
	select {
	case s := <-done:
		return s
	case <-time.After(d):
		return "it closed the report pipe without reporting"
	}
}

// shimEnviron returns the shim's environment: the caller's, plus ShimEnv,
// with GOCKER_ROOT made absolute (the shim runs in /).
func shimEnviron(environ []string) []string {
	out := make([]string, 0, len(environ)+1)
	for _, kv := range environ {
		k, v, _ := strings.Cut(kv, "=")
		switch {
		case k == ShimEnv:
			continue
		case k == rootEnv && v != "" && !filepath.IsAbs(v):
			if abs, err := filepath.Abs(v); err == nil {
				kv = rootEnv + "=" + abs
			}
		}
		out = append(out, kv)
	}
	return append(out, ShimEnv+"=1")
}

// Main is the entry point of the hidden "gocker shim <id>" command started
// by Spawn. It never returns.
//
// It refuses to run without ShimEnv or with anything but one valid ID
// (exit 1). Otherwise it marks fd 3 close-on-exec, moves to /, catches
// SIGHUP, SIGINT and SIGPIPE (dropped), forwards SIGTERM to the container,
// and runs Run with Started writing the report on fd 3 and closing it.
// It exits 0 once the container has stopped; errors after the start are
// in the state's Error.
func Main(args []string) {
	os.Exit(shimMain(args))
}

func shimMain(args []string) (code int) {
	id, err := checkInvocation(args)
	if err != nil {
		fmt.Fprintf(os.Stderr, "gocker shim: %v\n", err)
		return 1
	}
	os.Unsetenv(ShimEnv) // the init child inherits our environment
	rep := openReportFD()
	var once sync.Once
	report := func(err error) {
		once.Do(func() {
			if rep == nil {
				return
			}
			// The caller may be gone (EPIPE): the container runs anyway.
			writeReport(rep, err)
			rep.Close()
		})
	}
	defer func() {
		if r := recover(); r != nil {
			report(fmt.Errorf("gocker shim: panic: %v", r))
			code = 2
		}
	}()
	os.Chdir("/") // do not pin the caller's working directory
	Run(Options{ID: id, Signals: shimSignals(), Started: report})
	report(errors.New("gocker shim: the container ended without a start report"))
	return 0
}

// checkInvocation returns the container ID if Main was started by Spawn.
func checkInvocation(args []string) (string, error) {
	if os.Getenv(ShimEnv) != "1" {
		return "", errors.New("internal command, started by gocker run -d")
	}
	if len(args) != 1 || !container.ValidID(args[0]) {
		return "", errors.New("usage: gocker shim <64-hex container ID>")
	}
	return args[0], nil
}

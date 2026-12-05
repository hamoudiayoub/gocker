//go:build integration && linux

package integration

// Phase 5 hardening of the `run` path, found while reviewing `exec`:
// descriptors gocker inherits without close-on-exec must not reach the
// container (CVE-2024-21626 class), and init must not run from gocker's
// binary file on the host (CVE-2019-5736 class).

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

// runWithFiles runs gocker with extra descriptors (ExtraFiles[i] is fd 3+i
// in gocker; nil entries are left closed) and returns its stdout.
func runWithFiles(t *testing.T, e *env, extra []*os.File, args ...string) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), commandTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, gockerBin, args...)
	cmd.Env = append(hostEnv(), "GOCKER_ROOT="+e.root)
	cmd.ExtraFiles = extra
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		t.Fatalf("gocker %s: %v\nstdout: %q\nstderr: %q", strings.Join(args, " "), err, stdout.String(), stderr.String())
	}
	return stdout.String()
}

// TestNoInheritedDescriptors starts gocker with a host directory open on
// fd 7 without close-on-exec, like a leaky parent process would, and checks
// that the container sees exactly the descriptors of a normal run (its
// stdio plus those the probe opens itself).
func TestNoInheritedDescriptors(t *testing.T) {
	e := newEnv(t)
	args := []string{"run", "--rm", "--rootfs", e.rootfs, "/probe", "ls", "/proc/self/fd"}
	baseline := lines(runWithFiles(t, e, nil, args...))

	hostRoot, err := os.Open("/")
	if err != nil {
		t.Fatal(err)
	}
	defer hostRoot.Close()
	leaky := lines(runWithFiles(t, e, []*os.File{nil, nil, nil, nil, hostRoot}, args...)) // fd 7
	if !reflect.DeepEqual(leaky, baseline) {
		t.Errorf("a descriptor inherited by gocker reached the container: fds %q, a normal run has %q", leaky, baseline)
	}
}

// TestInitRunsFromSealedCopy checks, from the host, that gocker init (kept
// as PID 1 with --init) runs from a sealed memfd copy of gocker, and that a
// container process cannot open it.
func TestInitRunsFromSealedCopy(t *testing.T) {
	e := newEnv(t)
	r := e.mustRun("run", "-d", "--init", "--rootfs", e.rootfs, "/probe", "sleep", "30")
	id := strings.TrimSpace(r.stdout)
	t.Cleanup(func() { e.gocker("", "rm", "-f", id) })

	var st struct {
		Pid int `json:"pid"`
	}
	deadline := time.Now().Add(10 * time.Second)
	for st.Pid == 0 && time.Now().Before(deadline) {
		if data, err := os.ReadFile(filepath.Join(e.root, "containers", id, "state.json")); err == nil {
			json.Unmarshal(data, &st)
		}
		if st.Pid == 0 {
			time.Sleep(50 * time.Millisecond)
		}
	}
	if st.Pid == 0 {
		t.Fatal("state.json never recorded the container's pid")
	}
	exe, err := os.Readlink(fmt.Sprintf("/proc/%d/exe", st.Pid))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(exe, "/memfd:gocker-init") {
		t.Errorf("init runs from %q, want the sealed memfd copy /memfd:gocker-init", exe)
	}

	// init is non-dumpable: container processes can neither read nor open
	// its /proc entries, so its binary cannot be reached at all.
	if r := e.runProbe([]string{"--rm", "--init"}, "write", "/proc/1/exe", "overwritten"); r.code == 0 {
		t.Errorf("writing init's binary through /proc/1/exe must fail\n%s", r)
	}
}

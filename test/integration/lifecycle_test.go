//go:build integration && linux

package integration

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// Phase 2 lifecycle: detached containers under a shim (run -d), stop, rm -f,
// logs, --rm, and the reconciliation of a shim killed with SIGKILL.

// lcCgroupRoot is the parent cgroup of every container (paths.CgroupRoot).
const lcCgroupRoot = "/sys/fs/cgroup/gocker"

var lcFullIDRe = regexp.MustCompile(`^[0-9a-f]{64}$`)

// lcState is the part of state.json these tests read.
type lcState struct {
	Status        string `json:"status"`
	Pid           int    `json:"pid"`
	PidStartTime  uint64 `json:"pidStartTime"`
	ShimPid       int    `json:"shimPid"`
	ShimStartTime uint64 `json:"shimStartTime"`
	ExitCode      *int   `json:"exitCode"`
	OOMKilled     bool   `json:"oomKilled"`
	Error         string `json:"error"`
}

// lcNewEnv is newEnv plus a cleanup that force-removes every container
// left behind (it runs before newEnv's own cleanup).
func lcNewEnv(t *testing.T) *env {
	t.Helper()
	e := newEnv(t)
	t.Cleanup(func() {
		r := e.gocker("", "ps", "-a", "-q")
		if ids := lines(r.stdout); len(ids) > 0 {
			if r := e.gocker("", append([]string{"rm", "-f"}, ids...)...); r.code != 0 {
				t.Errorf("cleanup: rm -f failed\n%s", r)
			}
		}
	})
	return e
}

// lcRunDetached runs `gocker run -d <flags> --rootfs <rootfs> /probe <args>`
// and returns the full container ID it prints.
func lcRunDetached(e *env, flags []string, probeArgs ...string) string {
	e.t.Helper()
	args := append([]string{"run", "-d"}, flags...)
	args = append(args, "--rootfs", e.rootfs, "/probe")
	start := time.Now()
	r := e.mustRun(append(args, probeArgs...)...)
	if d := time.Since(start); d > 10*time.Second {
		e.t.Errorf("run -d took %v: it must return once the container runs", d)
	}
	id := strings.TrimSpace(r.stdout)
	if !lcFullIDRe.MatchString(id) {
		e.t.Fatalf("run -d must print the 64-hex container ID, got %q\n%s", id, r)
	}
	return id
}

// lcReadState reads <GOCKER_ROOT>/containers/<id>/state.json.
func lcReadState(e *env, id string) (*lcState, error) {
	data, err := os.ReadFile(filepath.Join(e.root, "containers", id, "state.json"))
	if err != nil {
		return nil, err
	}
	var st lcState
	if err := json.Unmarshal(data, &st); err != nil {
		return nil, fmt.Errorf("state.json of %s: %w", id, err)
	}
	return &st, nil
}

func lcMustState(e *env, id string) *lcState {
	e.t.Helper()
	st, err := lcReadState(e, id)
	if err != nil {
		e.t.Fatal(err)
	}
	return st
}

// lcWaitStopped waits until the state of id says stopped.
func lcWaitStopped(e *env, id string, timeout time.Duration) *lcState {
	e.t.Helper()
	deadline := time.Now().Add(timeout)
	for {
		st := lcMustState(e, id)
		if st.Status == "stopped" {
			return st
		}
		if time.Now().After(deadline) {
			e.t.Fatalf("container %s still %s after %v: %+v", id[:12], st.Status, timeout, st)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// lcWaitFor polls cond until it is true or timeout elapses.
func lcWaitFor(timeout time.Duration, cond func() bool) bool {
	deadline := time.Now().Add(timeout)
	for !cond() {
		if time.Now().After(deadline) {
			return false
		}
		time.Sleep(50 * time.Millisecond)
	}
	return true
}

// lcExitCode formats a state's exit code.
func lcExitCode(st *lcState) string {
	if st.ExitCode == nil {
		return "nil"
	}
	return strconv.Itoa(*st.ExitCode)
}

// lcPsLine returns the line of `gocker ps -a` showing the container whose
// full ID is id ("" if none).
func lcPsLine(out, id string) string {
	for _, l := range lines(out) {
		if strings.Contains(l, id[:12]) {
			return l
		}
	}
	return ""
}

// lcProcAlive reports whether pid still runs with the given start time
// (field 22 of /proc/<pid>/stat), zombies counting as dead.
func lcProcAlive(pid int, startTime uint64) bool {
	if pid <= 0 {
		return false
	}
	data, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat")
	if err != nil {
		return false
	}
	s := string(data)
	i := strings.LastIndexByte(s, ')')
	if i < 0 {
		return false
	}
	f := strings.Fields(s[i+1:])
	if len(f) < 20 || f[0] == "Z" || f[0] == "X" {
		return false
	}
	start, err := strconv.ParseUint(f[19], 10, 64)
	return err == nil && (startTime == 0 || start == startTime)
}

// lcCgroupExists reports whether the cgroup directory of id exists.
func lcCgroupExists(t *testing.T, id string) bool {
	t.Helper()
	_, err := os.Stat(filepath.Join(lcCgroupRoot, id))
	if errors.Is(err, fs.ErrNotExist) {
		return false
	}
	if err != nil {
		t.Fatal(err)
	}
	return true
}

// lcLogs returns the output of `gocker logs <id>` (stdout and stderr).
func lcLogs(e *env, id string) result {
	e.t.Helper()
	return e.gocker("", "logs", id)
}

func TestLifecycleDetachedRun(t *testing.T) {
	e := lcNewEnv(t)
	id := lcRunDetached(e, nil, "sleep", "30")

	st := lcMustState(e, id)
	if st.Status != "running" || st.Pid <= 0 || st.ShimPid <= 0 || st.ShimPid == st.Pid {
		t.Errorf("state after run -d = %+v, want running with a PID and a separate shim", st)
	}
	if !lcProcAlive(st.ShimPid, st.ShimStartTime) || !lcProcAlive(st.Pid, st.PidStartTime) {
		t.Errorf("shim %d or container %d is not running", st.ShimPid, st.Pid)
	}
	r := e.mustRun("ps")
	if l := lcPsLine(r.stdout, id); !strings.Contains(l, "Up") {
		t.Errorf("ps: want %s Up, got line %q\n%s", id[:12], l, r)
	}
	if ids := e.psIDs(false); len(ids) != 1 || ids[0] != id[:12] {
		t.Errorf("ps -q = %q, want [%s]", ids, id[:12])
	}
	if !lcCgroupExists(t, id) {
		t.Errorf("cgroup %s/%s missing while the container runs", lcCgroupRoot, id)
	}
}

func TestLifecycleExitCodeAndLogs(t *testing.T) {
	e := lcNewEnv(t)
	id := lcRunDetached(e, nil, "exit", "7")
	st := lcWaitStopped(e, id, 10*time.Second)
	if lcExitCode(st) != "7" || st.Pid != 0 || st.ShimPid != 0 || st.Error != "" {
		t.Errorf("state = %+v (exit %s), want exit 7", st, lcExitCode(st))
	}
	r := e.mustRun("ps", "-a")
	if l := lcPsLine(r.stdout, id); !strings.Contains(l, "Exited (7)") {
		t.Errorf("ps -a: want Exited (7), got %q\n%s", l, r)
	}
	if !lcWaitFor(5*time.Second, func() bool { return !lcCgroupExists(t, id) }) {
		t.Errorf("cgroup of the stopped container %s was not removed", id[:12])
	}

	// The output of a detached container ends up in container.log.
	id = lcRunDetached(e, nil, "ticker", "3", "20")
	lcWaitStopped(e, id, 10*time.Second)
	r = lcLogs(e, id)
	if r.code != 0 {
		t.Fatalf("logs failed\n%s", r)
	}
	if got := lines(r.stdout); strings.Join(got, ",") != "tick 1,tick 2,tick 3" {
		t.Errorf("logs stdout = %q, want the three ticks", got)
	}
	if !strings.Contains(r.stderr, "tock 3") {
		t.Errorf("logs stderr = %q, want tock 3", r.stderr)
	}
}

func TestLifecycleDetachedMissingCommand(t *testing.T) {
	e := lcNewEnv(t)
	r := e.gocker("", "run", "-d", "--rootfs", e.rootfs, "/does-not-exist")
	if r.code != 127 {
		t.Fatalf("run -d of a missing command: want exit 127\n%s", r)
	}
	ps := e.mustRun("ps", "-a")
	if !strings.Contains(ps.stdout, "Exited (127)") {
		t.Errorf("ps -a: want the container Exited (127)\n%s", ps)
	}
	if ids := e.psIDs(false); len(ids) != 0 {
		t.Errorf("ps -q: want nothing running, got %q", ids)
	}
}

func TestLifecycleStopGraceful(t *testing.T) {
	e := lcNewEnv(t)
	id := lcRunDetached(e, nil, "trap")
	// PID 1 only gets SIGTERM once its handler is installed: wait for "ready".
	if !lcWaitFor(10*time.Second, func() bool { return strings.Contains(lcLogs(e, id).stdout, "ready") }) {
		t.Fatalf("probe trap never printed ready")
	}
	start := time.Now()
	r := e.mustRun("stop", id)
	elapsed := time.Since(start)
	if strings.TrimSpace(r.stdout) != id {
		t.Errorf("stop must print the reference it stopped, got %q", r.stdout)
	}
	if elapsed > 5*time.Second {
		t.Errorf("stop took %v for a container that handles SIGTERM", elapsed)
	}
	st := lcMustState(e, id)
	if st.Status != "stopped" || lcExitCode(st) != "0" || st.OOMKilled {
		t.Errorf("state = %+v (exit %s), want stopped with exit 0", st, lcExitCode(st))
	}
	if out := lcLogs(e, id).stdout; !strings.Contains(out, "got SIGTERM") {
		t.Errorf("logs = %q, want got SIGTERM", out)
	}
}

func TestLifecycleStopTimeoutKills(t *testing.T) {
	e := lcNewEnv(t)
	// PID 1 ignores SIGTERM (SIG_IGN, like a shell `sleep` with no handler):
	// stop must wait for the timeout, then kill the cgroup. A plain Go PID 1
	// would exit at once instead, because the Go runtime handles SIGTERM.
	id := lcRunDetached(e, nil, "ignore-term", "60")
	if !lcWaitFor(5*time.Second, func() bool {
		return strings.Contains(e.gocker("", "logs", id).stdout, "ready")
	}) {
		t.Fatalf("probe ignore-term never printed ready")
	}
	before := lcMustState(e, id)
	start := time.Now()
	r := e.mustRun("stop", "-t", "1", id[:12])
	elapsed := time.Since(start)
	if strings.TrimSpace(r.stdout) != id[:12] {
		t.Errorf("stop must print the reference it stopped, got %q", r.stdout)
	}
	if elapsed < 900*time.Millisecond || elapsed > 5*time.Second {
		t.Errorf("stop -t 1 took %v, want about 1-3 s", elapsed)
	}
	st := lcMustState(e, id)
	if st.Status != "stopped" || lcExitCode(st) != "137" {
		t.Errorf("state = %+v (exit %s), want stopped with 137", st, lcExitCode(st))
	}
	if !lcWaitFor(5*time.Second, func() bool { return !lcProcAlive(before.Pid, before.PidStartTime) }) {
		t.Errorf("container process %d still alive after stop", before.Pid)
	}
	ps := e.mustRun("ps", "-a")
	if l := lcPsLine(ps.stdout, id); !strings.Contains(l, "Exited (137)") {
		t.Errorf("ps -a: want Exited (137), got %q", l)
	}
	// Stopping a stopped container is not an error.
	e.mustRun("stop", id)
}

func TestLifecycleRmForceRunning(t *testing.T) {
	e := lcNewEnv(t)
	id := lcRunDetached(e, nil, "sleep", "60")
	st := lcMustState(e, id)
	if !lcCgroupExists(t, id) {
		t.Fatalf("cgroup of %s missing while it runs", id[:12])
	}
	if r := e.gocker("", "rm", id); r.code == 0 {
		t.Errorf("rm without -f removed a running container\n%s", r)
	}
	e.mustRun("rm", "-f", id)
	if ids := e.psIDs(true); len(ids) != 0 {
		t.Errorf("ps -a -q after rm -f: want nothing, got %q", ids)
	}
	e.checkContainersDirEmpty()
	if lcCgroupExists(t, id) {
		t.Errorf("cgroup %s/%s left behind by rm -f", lcCgroupRoot, id)
	}
	if !lcWaitFor(5*time.Second, func() bool {
		return !lcProcAlive(st.Pid, st.PidStartTime) && !lcProcAlive(st.ShimPid, st.ShimStartTime)
	}) {
		t.Errorf("container %d or shim %d still alive after rm -f", st.Pid, st.ShimPid)
	}
}

func TestLifecycleDetachedAutoRemove(t *testing.T) {
	e := lcNewEnv(t)
	id := lcRunDetached(e, []string{"--rm"}, "sleep", "0.5")
	dir := filepath.Join(e.root, "containers", id)
	if !lcWaitFor(10*time.Second, func() bool {
		_, err := os.Stat(dir)
		return errors.Is(err, fs.ErrNotExist)
	}) {
		t.Fatalf("container %s not removed after it exited (--rm)", id[:12])
	}
	if ids := e.psIDs(true); len(ids) != 0 {
		t.Errorf("ps -a -q: want nothing, got %q", ids)
	}
	e.checkContainersDirEmpty()
	if lcCgroupExists(t, id) {
		t.Errorf("cgroup of %s left behind", id[:12])
	}
}

// TestLifecycleShimKilled is the phase 2 demo: 20 detached containers, one
// shim killed with SIGKILL; ps stays consistent and rm -f cleans up.
func TestLifecycleShimKilled(t *testing.T) {
	e := lcNewEnv(t)
	const n = 20
	ids := make([]string, n)
	for i := range ids {
		ids[i] = lcRunDetached(e, nil, "sleep", "300")
	}
	victim := ids[n/2]
	st := lcMustState(e, victim)
	if st.Status != "running" || st.ShimPid <= 0 {
		t.Fatalf("victim state = %+v", st)
	}
	if err := syscall.Kill(st.ShimPid, syscall.SIGKILL); err != nil {
		t.Fatalf("kill -9 shim %d: %v", st.ShimPid, err)
	}
	if !lcWaitFor(5*time.Second, func() bool { return !lcProcAlive(st.ShimPid, st.ShimStartTime) }) {
		t.Fatalf("shim %d survived SIGKILL", st.ShimPid)
	}

	r := e.mustRun("ps", "-a")
	for _, id := range ids {
		l := lcPsLine(r.stdout, id)
		switch {
		case id == victim && !strings.Contains(l, "Exited (unknown)"):
			t.Errorf("ps -a: the container of the killed shim must be Exited (unknown), got %q", l)
		case id != victim && !strings.Contains(l, "Up"):
			t.Errorf("ps -a: container %s must still be Up, got %q", id[:12], l)
		}
	}
	if !lcWaitFor(5*time.Second, func() bool { return !lcProcAlive(st.Pid, st.PidStartTime) }) {
		t.Errorf("the container process %d of the killed shim is still alive", st.Pid)
	}
	after := lcMustState(e, victim)
	if after.Status != "stopped" || after.ExitCode != nil || after.Error == "" {
		t.Errorf("victim state after ps = %+v, want stopped, exit code null, an error", after)
	}
	if lcCgroupExists(t, victim) {
		t.Errorf("cgroup of the reconciled container left behind")
	}
	if running := e.psIDs(false); len(running) != n-1 {
		t.Errorf("ps -q: want %d running containers, got %d", n-1, len(running))
	}

	e.mustRun(append([]string{"rm", "-f"}, ids...)...)
	e.checkContainersDirEmpty()
	for _, id := range ids {
		if lcCgroupExists(t, id) {
			t.Errorf("cgroup %s/%s left behind", lcCgroupRoot, id)
		}
	}
}

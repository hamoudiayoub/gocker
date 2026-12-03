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
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

// cgParent is the parent cgroup of every container (paths.CgroupRoot).
const cgParent = "/sys/fs/cgroup/gocker"

var cgIDRe = regexp.MustCompile(`^[0-9a-f]{64}$`)

// cgEnv is an env whose containers are tracked: at the end of the test, no
// cgroup of theirs may be left under cgParent.
type cgEnv struct {
	*env
	ids map[string]bool
}

func cgNewEnv(t *testing.T) *cgEnv {
	t.Helper()
	cgRequireV2(t)
	e := &cgEnv{env: newEnv(t), ids: map[string]bool{}}
	// Registered after newEnv's cleanups, so it runs before them.
	t.Cleanup(e.cgCheckNoLeak)
	return e
}

// cgRequireV2 skips the test unless /sys/fs/cgroup is a cgroup v2 hierarchy
// offering cpu, memory and pids.
func cgRequireV2(t *testing.T) {
	t.Helper()
	data, err := os.ReadFile("/sys/fs/cgroup/cgroup.controllers")
	if err != nil {
		t.Skipf("no cgroup v2 hierarchy at /sys/fs/cgroup: %v", err)
	}
	have := strings.Fields(string(data))
	for _, c := range []string{"cpu", "memory", "pids"} {
		if !slices.Contains(have, c) {
			t.Skipf("cgroup v2 controller %s not available (cgroup.controllers: %q)", c, data)
		}
	}
}

// cgIDs returns the full IDs of the containers on disk and remembers them.
func (e *cgEnv) cgIDs() []string {
	e.t.Helper()
	entries, err := os.ReadDir(filepath.Join(e.root, "containers"))
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		e.t.Fatal(err)
	}
	var ids []string
	for _, de := range entries {
		if de.IsDir() && cgIDRe.MatchString(de.Name()) {
			ids = append(ids, de.Name())
			e.ids[de.Name()] = true
		}
	}
	return ids
}

// cgRunProbe runs the probe in the foreground and returns the result and the
// ID of the container it created ("" if none).
func (e *cgEnv) cgRunProbe(flags []string, probeArgs ...string) (result, string) {
	e.t.Helper()
	before := e.cgIDs()
	r := e.runProbe(flags, probeArgs...)
	id := ""
	for _, x := range e.cgIDs() {
		if !slices.Contains(before, x) {
			if id != "" {
				e.t.Fatalf("one run created several containers\n%s", r)
			}
			id = x
		}
	}
	return r, id
}

// cgState is the part of state.json (types.ContainerState) these tests read.
type cgState struct {
	Status    string `json:"status"`
	Pid       int    `json:"pid"`
	ExitCode  *int   `json:"exitCode"`
	OOMKilled bool   `json:"oomKilled"`
}

func (s cgState) String() string {
	code := "null"
	if s.ExitCode != nil {
		code = strconv.Itoa(*s.ExitCode)
	}
	return fmt.Sprintf("{status %s, pid %d, exitCode %s, oomKilled %t}", s.Status, s.Pid, code, s.OOMKilled)
}

func (e *cgEnv) cgReadState(id string) (cgState, error) {
	var st cgState
	data, err := os.ReadFile(filepath.Join(e.root, "containers", id, "state.json"))
	if err != nil {
		return st, err
	}
	if err := json.Unmarshal(data, &st); err != nil {
		return st, fmt.Errorf("state.json of %s: %w", id, err)
	}
	return st, nil
}

// cgWaitState polls state.json for up to 5 s until ok accepts it, and
// returns the last state read.
func (e *cgEnv) cgWaitState(id string, ok func(cgState) bool) cgState {
	e.t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		st, err := e.cgReadState(id)
		if err == nil && ok(st) {
			return st
		}
		if time.Now().After(deadline) {
			if err != nil {
				e.t.Fatal(err)
			}
			return st
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// cgDir is the host cgroup of container id.
func cgDir(id string) string { return filepath.Join(cgParent, id) }

// cgExists reports whether the cgroup of id is there.
func cgExists(id string) bool {
	_, err := os.Stat(cgDir(id))
	return !errors.Is(err, fs.ErrNotExist)
}

// cgWaitGone waits up to timeout for the cgroup of id to disappear.
func cgWaitGone(id string, timeout time.Duration) bool {
	deadline := time.Now().Add(timeout)
	for cgExists(id) {
		if time.Now().After(deadline) {
			return false
		}
		time.Sleep(50 * time.Millisecond)
	}
	return true
}

// cgReadControl returns the trimmed content of a control file of id.
func cgReadControl(t *testing.T, id, name string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(cgDir(id), name))
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(data))
}

// cgCheckNoLeak runs at the end of each test. A stopped container must
// already have lost its cgroup (the shim cleans up when the container
// stops); the containers left are removed with rm -f, after which no cgroup
// of the test's containers may remain.
func (e *cgEnv) cgCheckNoLeak() {
	e.t.Helper()
	e.cgIDs()
	for id := range e.ids {
		st, err := e.cgReadState(id)
		if err != nil {
			continue // already removed
		}
		if st.Status == "stopped" && !cgWaitGone(id, 2*time.Second) {
			e.t.Errorf("container %s is stopped but its cgroup %s is still there", id, cgDir(id))
		}
		if r := e.gocker("", "rm", "-f", id); r.code != 0 {
			e.t.Errorf("cleanup: rm -f failed\n%s", r)
		}
	}
	for id := range e.ids {
		if !cgWaitGone(id, 5*time.Second) {
			e.t.Errorf("cgroup leaked: %s", cgDir(id))
		}
	}
}

func TestCgroupMemoryOOM(t *testing.T) {
	e := cgNewEnv(t)

	r, id := e.cgRunProbe([]string{"-m", "32m"}, "alloc", "200")
	if id == "" {
		t.Fatalf("no container created\n%s", r)
	}
	if r.code != 137 {
		t.Errorf("-m 32m alloc 200: want exit 137 (SIGKILL by the OOM killer)\n%s", r)
	}
	if strings.Contains(r.stdout, "allocated") {
		t.Errorf("allocated 200 MiB under -m 32m: is memory.swap.max 0 (or does the host swap without swap accounting?)\n%s", r)
	}
	st := e.cgWaitState(id, func(s cgState) bool { return s.ExitCode != nil })
	if !st.OOMKilled {
		t.Errorf("state.json after an OOM kill: want oomKilled true, got %s", st)
	}
	if st.ExitCode == nil || *st.ExitCode != 137 {
		t.Errorf("state.json after an OOM kill: want exitCode 137, got %s", st)
	}

	r, id = e.cgRunProbe([]string{"-m", "64m"}, "alloc", "16")
	if id == "" {
		t.Fatalf("no container created\n%s", r)
	}
	if r.code != 0 || !strings.Contains(r.stdout, "allocated 16") {
		t.Errorf("-m 64m alloc 16: want \"allocated 16\" and exit 0\n%s", r)
	}
	st = e.cgWaitState(id, func(s cgState) bool { return s.ExitCode != nil })
	if st.OOMKilled || st.ExitCode == nil || *st.ExitCode != 0 {
		t.Errorf("state.json without OOM: want exitCode 0 and oomKilled false, got %s", st)
	}
}

func TestCgroupPidsLimit(t *testing.T) {
	e := cgNewEnv(t)
	r, id := e.cgRunProbe([]string{"--pids-limit", "24"}, "spawn", "100")
	if id == "" {
		t.Fatalf("no container created\n%s", r)
	}
	m := regexp.MustCompile(`(?m)^started (\d+)$`).FindStringSubmatch(r.stdout)
	if m == nil {
		// pids.max counts threads: the Go runtime of the probe may die when
		// it cannot create one, before printing anything. That is the limit
		// at work too, but it must not look like a success.
		if r.code == 0 {
			t.Errorf("no \"started <k>\" line, yet exit 0\n%s", r)
		}
		t.Logf("the probe died before reporting (exit %d): the limit stopped it", r.code)
		return
	}
	k, err := strconv.Atoi(m[1])
	if err != nil {
		t.Fatal(err)
	}
	if k >= 24 {
		t.Errorf("--pids-limit 24: started %d children, want fewer than 24\n%s", k, r)
	}
}

func TestCgroupCPULimit(t *testing.T) {
	e := cgNewEnv(t)
	r, _ := e.cgRunProbe([]string{"--cpus", "0.5"}, "spin", "2")
	if r.code != 0 {
		t.Fatalf("want exit 0\n%s", r)
	}
	m := regexp.MustCompile(`(?m)^cpu_ms (\d+)$`).FindStringSubmatch(r.stdout)
	if m == nil {
		t.Fatalf("no \"cpu_ms <n>\" line\n%s", r)
	}
	ms, err := strconv.Atoi(m[1])
	if err != nil {
		t.Fatal(err)
	}
	// 0.5 CPU for 2 s of wall time is about 1000 ms of CPU time.
	if ms >= 1400 || ms <= 300 {
		t.Errorf("--cpus 0.5, spin 2 s: cpu_ms = %d, want between 300 and 1400\n%s", ms, r)
	}
}

func TestCgroupHostView(t *testing.T) {
	e := cgNewEnv(t)
	r := e.mustRun("run", "-d", "-m", "48m", "--pids-limit", "30", "--rootfs", e.rootfs, "/probe", "sleep", "30")
	out := lines(r.stdout)
	if len(out) == 0 || !cgIDRe.MatchString(out[len(out)-1]) {
		t.Fatalf("run -d: want the 64-hex container ID on stdout\n%s", r)
	}
	id := out[len(out)-1]
	e.ids[id] = true

	if !cgExists(id) {
		t.Fatalf("no cgroup %s for the running container", cgDir(id))
	}
	for _, c := range []struct{ file, want string }{
		{"memory.max", "50331648"},
		{"pids.max", "30"},
		{"cpu.max", "max 100000"},
	} {
		if got := cgReadControl(t, id, c.file); got != c.want {
			t.Errorf("%s = %q, want %q", c.file, got, c.want)
		}
	}
	if data, err := os.ReadFile(filepath.Join(cgDir(id), "memory.swap.max")); err == nil {
		if got := strings.TrimSpace(string(data)); got != "0" {
			t.Errorf("memory.swap.max = %q, want 0", got)
		}
	}

	st := e.cgWaitState(id, func(s cgState) bool { return s.Pid > 0 })
	if st.Pid <= 0 {
		t.Fatalf("state.json: no pid for the running container: %s", st)
	}
	procs := lines(cgReadControl(t, id, "cgroup.procs"))
	if !slices.Contains(procs, strconv.Itoa(st.Pid)) {
		t.Errorf("cgroup.procs = %q does not hold the container's PID 1 (%d)", procs, st.Pid)
	}

	e.mustRun("rm", "-f", id)
	if cgExists(id) {
		t.Errorf("cgroup %s still there after rm -f returned", cgDir(id))
	}
}

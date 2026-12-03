//go:build integration && linux

package integration

// Phase 2: --init (a tini-like PID 1 that relays signals and reaps orphans)
// and the cgroup namespace rooted at the container's own cgroup, with
// cgroup2 mounted read-only on /sys/fs/cgroup.

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestInitReapsOrphans(t *testing.T) {
	e := newEnv(t)
	tests := []struct {
		flags []string
		want  string
	}{
		// The probe is PID 1 and never waits for the orphans it inherits.
		{nil, "zombies 3"},
		// gocker init is PID 1 and reaps them.
		{[]string{"--init"}, "zombies 0"},
	}
	for _, tt := range tests {
		r := e.runProbe(tt.flags, "orphans", "3")
		if r.code != 0 || strings.TrimSpace(r.stdout) != tt.want {
			t.Errorf("flags %q: want %q and exit 0\n%s", tt.flags, tt.want, r)
		}
	}
}

func TestInitIsPIDOne(t *testing.T) {
	e := newEnv(t)
	r := e.runProbe([]string{"--init"}, "pid")
	if pid := strings.TrimSpace(r.stdout); r.code != 0 || pid == "" || pid == "1" {
		t.Errorf("--init: want the program not to be PID 1, exit 0\n%s", r)
	}
	// Exactly two processes: init (1) and the program. The program's PID is
	// not 2: the Go runtime threads of init take the first PIDs of the
	// namespace (/proc lists only thread-group leaders).
	r = e.runProbe([]string{"--init"}, "ps")
	if got := lines(r.stdout); r.code != 0 || len(got) != 2 || got[0] != "1" {
		t.Errorf("--init: /proc must list init (1) and the program only, got %q\n%s", got, r)
	}
}

func TestInitExitCodes(t *testing.T) {
	e := newEnv(t)
	for _, want := range []int{0, 7, 42} {
		if r := e.runProbe([]string{"--init"}, "exit", strconv.Itoa(want)); r.code != want {
			t.Errorf("--init: want exit %d\n%s", want, r)
		}
	}
	for _, cmd := range []string{"does-not-exist", "/does-not-exist"} {
		r := e.gocker("", "run", "--rootfs", e.rootfs, "--init", cmd)
		if r.code != 127 {
			t.Errorf("--init %s: want exit 127\n%s", cmd, r)
		}
		if r.stdout != "" {
			t.Errorf("--init %s: stdout must carry only the container's output\n%s", cmd, r)
		}
	}
}

// `stop` sends SIGTERM to PID 1; with --init it reaches the program, which
// exits at once instead of waiting for the SIGKILL after the grace period.
func TestInitStopRelaysSIGTERM(t *testing.T) {
	e := newEnv(t)
	tests := []struct {
		probeArgs []string
		ready     string // log line to wait for before stopping
		wantCode  int
		wantLog   string
	}{
		// A program with a handler: exits 0 by itself.
		{[]string{"trap"}, "ready", 0, "got SIGTERM"},
		// A program without one dies of the relayed signal (as PID 1 it
		// would ignore it and be killed after the grace period: 137).
		{[]string{"sleep", "30"}, "", 128 + 15, ""},
	}
	for _, tt := range tests {
		id := e.inRunDetached([]string{"--init"}, tt.probeArgs...)
		if tt.ready != "" {
			e.inWaitLog(id, tt.ready)
		} else {
			e.inWaitRunning(id)
		}
		start := time.Now()
		e.mustRun("stop", "-t", "5", id)
		if d := time.Since(start); d > 4*time.Second {
			t.Errorf("%q: stop took %v, want well under the 5 s grace period", tt.probeArgs, d)
		}
		st := e.inWaitStopped(id)
		if st.ExitCode == nil || *st.ExitCode != tt.wantCode {
			t.Errorf("%q: exit code %v, want %d", tt.probeArgs, inCode(st.ExitCode), tt.wantCode)
		}
		if tt.wantLog != "" {
			if r := e.mustRun("logs", id); !strings.Contains(r.stdout, tt.wantLog) {
				t.Errorf("%q: logs lack %q\n%s", tt.probeArgs, tt.wantLog, r)
			}
		}
	}
}

// The container's cgroup namespace is rooted at its own cgroup, with or
// without --init (the --init program is forked from the thread that
// unshared the namespace).
func TestCgroupNamespaceRoot(t *testing.T) {
	e := newEnv(t)
	for _, flags := range [][]string{nil, {"--init"}, {"-m", "64m"}, {"-m", "64m", "--init"}} {
		r := e.runProbe(flags, "cat", "/proc/self/cgroup")
		if r.code != 0 || r.stdout != "0::/\n" {
			t.Errorf("flags %q: /proc/self/cgroup = %q, want %q\n%s", flags, r.stdout, "0::/\n", r)
		}
	}
}

// /sys/fs/cgroup shows the container's own cgroup, read-only.
func TestCgroupMount(t *testing.T) {
	e := newEnv(t)
	for _, flags := range [][]string{{"-m", "64m"}, {"-m", "64m", "--init"}} {
		r := e.runProbe(flags, "cat", "/sys/fs/cgroup/memory.max")
		if r.code != 0 || strings.TrimSpace(r.stdout) != "67108864" {
			t.Errorf("flags %q: memory.max = %q, want 67108864\n%s", flags, r.stdout, r)
		}
	}

	r := e.runProbe([]string{"-m", "64m"}, "cat", "/proc/self/mountinfo")
	if r.code != 0 {
		t.Fatalf("want exit 0\n%s", r)
	}
	found := false
	for _, line := range lines(r.stdout) {
		// id parent maj:min root mountpoint options [optional...] - fstype source superoptions
		f := strings.Fields(line)
		sep := slices.Index(f, "-")
		if len(f) < 6 || f[4] != "/sys/fs/cgroup" || sep < 0 || sep+1 >= len(f) {
			continue
		}
		found = true
		if fstype := f[sep+1]; fstype != "cgroup2" {
			t.Errorf("/sys/fs/cgroup is %s, want cgroup2: %s", fstype, line)
		}
		if !slices.Contains(strings.Split(f[5], ","), "ro") {
			t.Errorf("/sys/fs/cgroup is not read-only: %s", line)
		}
		if f[3] != "/" {
			t.Errorf("/sys/fs/cgroup root = %s, want / (the cgroup namespace root): %s", f[3], line)
		}
	}
	if !found {
		t.Errorf("/sys/fs/cgroup is not mounted in the container\n%s", r)
	}
}

// inState is the part of state.json these tests read.
type inState struct {
	Status   string `json:"status"`
	ExitCode *int   `json:"exitCode"`
}

// inRunDetached runs `gocker run -d --rootfs <rootfs> <flags...> /probe
// <probeArgs...>` and returns the container ID it prints. The container is
// force-removed when the test ends.
func (e *env) inRunDetached(flags []string, probeArgs ...string) string {
	e.t.Helper()
	args := append([]string{"run", "-d", "--rootfs", e.rootfs}, flags...)
	args = append(append(args, "/probe"), probeArgs...)
	r := e.mustRun(args...)
	id := strings.TrimSpace(r.stdout)
	if id == "" || strings.ContainsAny(id, " \n") {
		e.t.Fatalf("run -d: want the container ID alone on stdout\n%s", r)
	}
	e.t.Cleanup(func() { e.gocker("", "rm", "-f", id) })
	return id
}

// inReadState reads <GOCKER_ROOT>/containers/<id>/state.json; id may be a
// prefix of the full ID.
func (e *env) inReadState(id string) (*inState, error) {
	matches, err := filepath.Glob(filepath.Join(e.root, "containers", id+"*", "state.json"))
	if err != nil {
		return nil, err
	}
	if len(matches) != 1 {
		return nil, os.ErrNotExist
	}
	data, err := os.ReadFile(matches[0])
	if err != nil {
		return nil, err
	}
	var st inState
	if err := json.Unmarshal(data, &st); err != nil {
		return nil, err
	}
	return &st, nil
}

// inWaitState polls state.json until ok accepts it (10 s at most).
func (e *env) inWaitState(id, what string, ok func(*inState) bool) *inState {
	e.t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		st, err := e.inReadState(id)
		if err == nil && ok(st) {
			return st
		}
		if time.Now().After(deadline) {
			e.t.Fatalf("container %s: not %s after 10 s (state %+v, %v)", id, what, st, err)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func (e *env) inWaitRunning(id string) *inState {
	e.t.Helper()
	return e.inWaitState(id, "running", func(st *inState) bool { return st.Status == "running" })
}

func (e *env) inWaitStopped(id string) *inState {
	e.t.Helper()
	return e.inWaitState(id, "stopped", func(st *inState) bool { return st.Status == "stopped" })
}

// inWaitLog polls `gocker logs <id>` until its stdout contains want.
func (e *env) inWaitLog(id, want string) {
	e.t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		r := e.gocker("", "logs", id)
		if r.code == 0 && strings.Contains(r.stdout, want) {
			return
		}
		if time.Now().After(deadline) {
			e.t.Fatalf("container %s: %q not in the logs after 10 s\n%s", id, want, r)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// inCode formats an optional exit code.
func inCode(c *int) any {
	if c == nil {
		return nil
	}
	return *c
}

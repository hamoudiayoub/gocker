//go:build integration && linux

package integration

import (
	"encoding/json"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

// Phase 2 CLI: run -d, logs, stats, inspect, stop, rm -f, usage errors.

// cli2Wait bounds every wait for a container to change state.
const cli2Wait = 20 * time.Second

var (
	cli2FullIDRe    = regexp.MustCompile(`^[0-9a-f]{64}$`)
	cli2TimestampRe = regexp.MustCompile(`^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{9}Z `)
)

// cli2Inspected is the part of one `gocker inspect` element the tests read
// (config.json and state.json as stored).
type cli2Inspected struct {
	Config struct {
		ID         string `json:"id"`
		Name       string `json:"name"`
		AutoRemove bool   `json:"autoRemove"`
		Detach     bool   `json:"detach"`
		Resources  struct {
			MemoryBytes int64 `json:"memoryBytes"`
		} `json:"resources"`
	} `json:"Config"`
	State struct {
		Status   string `json:"status"`
		Pid      int    `json:"pid"`
		ExitCode *int   `json:"exitCode"`
		Error    string `json:"error"`
	} `json:"State"`
}

// cli2Detach runs `gocker run --rootfs <rootfs> -d <flags...> /probe
// <probeArgs...>`, checks that it printed only the full ID, and makes sure
// the container is gone (rm -f) when the test ends.
func cli2Detach(e *env, flags []string, probeArgs ...string) string {
	e.t.Helper()
	r := e.runProbe(append([]string{"-d"}, flags...), probeArgs...)
	if r.code != 0 {
		e.t.Fatalf("run -d: want exit 0\n%s", r)
	}
	id := strings.TrimSuffix(r.stdout, "\n")
	if !cli2FullIDRe.MatchString(id) || r.stdout != id+"\n" || r.stderr != "" {
		e.t.Fatalf("run -d: want the full 64-hex ID alone on stdout, nothing on stderr\n%s", r)
	}
	e.t.Cleanup(func() { e.gocker("", "rm", "-f", id) })
	return id
}

// cli2Inspect returns `gocker inspect <ref>`, which must succeed.
func cli2Inspect(e *env, ref string) cli2Inspected {
	e.t.Helper()
	r := e.mustRun("inspect", ref)
	var list []cli2Inspected
	if err := json.Unmarshal([]byte(r.stdout), &list); err != nil || len(list) != 1 {
		e.t.Fatalf("inspect %s: want a JSON array of one element (%v)\n%s", ref, err, r)
	}
	return list[0]
}

// cli2WaitStatus polls inspect until the container has status want.
func cli2WaitStatus(e *env, ref, want string) cli2Inspected {
	e.t.Helper()
	deadline := time.Now().Add(cli2Wait)
	for {
		c := cli2Inspect(e, ref)
		if c.State.Status == want {
			return c
		}
		if time.Now().After(deadline) {
			e.t.Fatalf("container %s still %q after %v, want %q", ref, c.State.Status, cli2Wait, want)
		}
		time.Sleep(200 * time.Millisecond)
	}
}

// cli2WaitLog polls `gocker logs <ref>` until its stdout contains want.
func cli2WaitLog(e *env, ref, want string) {
	e.t.Helper()
	deadline := time.Now().Add(cli2Wait)
	for {
		if r := e.mustRun("logs", ref); strings.Contains(r.stdout, want) {
			return
		}
		if time.Now().After(deadline) {
			e.t.Fatalf("logs %s: no %q after %v", ref, want, cli2Wait)
		}
		time.Sleep(200 * time.Millisecond)
	}
}

// cli2Ticks is the stdout of `probe ticker n ...`.
func cli2Ticks(n int) string {
	var b strings.Builder
	for i := 1; i <= n; i++ {
		b.WriteString("tick " + strconv.Itoa(i) + "\n")
	}
	return b.String()
}

func TestCLI2LogsOfFinishedContainer(t *testing.T) {
	e := newEnv(t)
	id := cli2Detach(e, []string{"--name", "tick"}, "ticker", "5", "50")
	c := cli2WaitStatus(e, "tick", "stopped")
	if c.State.ExitCode == nil || *c.State.ExitCode != 0 {
		t.Errorf("ticker: want exit code 0, state %+v", c.State)
	}

	r := e.mustRun("logs", "tick")
	if r.stdout != cli2Ticks(5) || r.stderr != "tock 3\n" {
		t.Errorf("logs: want tick 1..5 on stdout and tock 3 on stderr\n%s", r)
	}
	r = e.mustRun("logs", "--tail", "2", id[:12])
	if r.stdout != "tick 4\ntick 5\n" || r.stderr != "" {
		t.Errorf("logs --tail 2: want the last two entries\n%s", r)
	}
	r = e.mustRun("logs", "-t", id)
	out := lines(r.stdout)
	if len(out) != 5 {
		t.Fatalf("logs -t: want 5 stdout lines\n%s", r)
	}
	for i, l := range out {
		if !cli2TimestampRe.MatchString(l) || !strings.HasSuffix(l, " tick "+strconv.Itoa(i+1)) {
			t.Errorf("logs -t: line %q, want \"<RFC 3339 nano time> tick %d\"", l, i+1)
		}
	}
	if errLines := lines(r.stderr); len(errLines) != 1 || !cli2TimestampRe.MatchString(errLines[0]) || !strings.HasSuffix(errLines[0], " tock 3") {
		t.Errorf("logs -t: want one timestamped tock 3 on stderr\n%s", r)
	}
}

func TestCLI2LogsFollow(t *testing.T) {
	e := newEnv(t)
	id := cli2Detach(e, nil, "ticker", "5", "200")
	// Returns by itself once the container has stopped.
	r := e.mustRun("logs", "-f", id)
	if r.stdout != cli2Ticks(5) || r.stderr != "tock 3\n" {
		t.Errorf("logs -f: want every tick and tock 3\n%s", r)
	}
	if c := cli2Inspect(e, id); c.State.Status != "stopped" {
		t.Errorf("logs -f returned while the container is %q", c.State.Status)
	}
}

func TestCLI2ForegroundOutputInLogs(t *testing.T) {
	e := newEnv(t)
	r := e.runProbe([]string{"--name", "fg"}, "ticker", "3", "10")
	if r.code != 0 || r.stdout != cli2Ticks(3) || r.stderr != "tock 3\n" {
		t.Fatalf("foreground ticker: want exit 0, the ticks on stdout, tock 3 on stderr\n%s", r)
	}
	if l := e.mustRun("logs", "fg"); l.stdout != r.stdout || l.stderr != r.stderr {
		t.Errorf("logs fg: want the same output as the foreground run\n%s", l)
	}
	if c := cli2Inspect(e, "fg"); c.State.Status != "stopped" || c.State.ExitCode == nil || *c.State.ExitCode != 0 {
		t.Errorf("foreground container state: %+v", c.State)
	}
}

func TestCLI2StatsNoStream(t *testing.T) {
	e := newEnv(t)
	id := cli2Detach(e, []string{"-m", "64m", "--name", "statsbox"}, "sleep", "30")
	if c := cli2Inspect(e, id); c.Config.Resources.MemoryBytes != 64<<20 {
		t.Errorf("config: memoryBytes %d, want %d", c.Config.Resources.MemoryBytes, 64<<20)
	}
	for _, args := range [][]string{{"stats", "--no-stream", "statsbox"}, {"stats", "--no-stream"}} {
		r := e.mustRun(args...)
		out := lines(r.stdout)
		if len(out) < 2 || !strings.HasPrefix(out[0], "CONTAINER ID") || !strings.Contains(out[0], "MEM USAGE / LIMIT") {
			t.Errorf("%q: want a header and a row\n%s", args, r)
			continue
		}
		row := ""
		for _, l := range out[1:] {
			if strings.HasPrefix(l, id[:12]) {
				row = l
			}
		}
		if row == "" {
			t.Errorf("%q: no row for %s\n%s", args, id[:12], r)
			continue
		}
		if !strings.Contains(row, "statsbox") || !strings.Contains(row, "/ 64MiB") {
			t.Errorf("%q: row %q, want the name and the 64MiB limit", args, row)
		}
		f := strings.Fields(row)
		if pids, err := strconv.Atoi(f[len(f)-1]); err != nil || pids < 1 {
			t.Errorf("%q: row %q, want PIDS >= 1", args, row)
		}
	}
}

func TestCLI2InspectAndStop(t *testing.T) {
	e := newEnv(t)
	id := cli2Detach(e, []string{"--name", "insp"}, "trap")
	c := cli2Inspect(e, "insp")
	if c.Config.ID != id || c.Config.Name != "insp" || !c.Config.Detach || c.State.Status != "running" ||
		c.State.Pid <= 0 || c.State.ExitCode != nil {
		t.Errorf("running container: %+v", c)
	}
	if ids := e.psIDs(false); !slices.Contains(ids, id[:12]) {
		t.Errorf("ps: want %s among the running containers, got %q", id[:12], ids)
	}
	// Stop only once the probe handles SIGTERM.
	cli2WaitLog(e, "insp", "ready")
	if r := e.mustRun("stop", "insp"); r.stdout != "insp\n" {
		t.Errorf("stop: want the reference echoed\n%s", r)
	}
	c = cli2Inspect(e, "insp")
	if c.State.Status != "stopped" || c.State.ExitCode == nil || *c.State.ExitCode != 0 {
		t.Errorf("after stop: want stopped with exit code 0, got %+v", c.State)
	}
	if r := e.mustRun("logs", "insp"); !strings.Contains(r.stdout, "got SIGTERM") {
		t.Errorf("logs: want the probe's \"got SIGTERM\"\n%s", r)
	}
	if ids := e.psIDs(false); slices.Contains(ids, id[:12]) {
		t.Errorf("ps still lists the stopped container: %q", ids)
	}
	// Stopping a stopped container is not an error.
	e.mustRun("stop", "insp")

	r := e.gocker("", "inspect", "insp", "nope")
	var list []cli2Inspected
	if err := json.Unmarshal([]byte(r.stdout), &list); r.code != 1 || err != nil || len(list) != 1 || list[0].Config.ID != id {
		t.Errorf("inspect with an unknown reference: want exit 1 and the known container only\n%s", r)
	}
}

func TestCLI2StopTimeoutKills(t *testing.T) {
	e := newEnv(t)
	// PID 1 ignores SIGTERM (SIG_IGN), so only the SIGKILL after the timeout
	// stops it. A plain Go PID 1 would exit at once: the Go runtime handles
	// SIGTERM. Wait for "ready" so the disposition is set before stop.
	id := cli2Detach(e, nil, "ignore-term", "30")
	for deadline := time.Now().Add(cli2Wait); !strings.Contains(e.gocker("", "logs", id).stdout, "ready"); {
		if time.Now().After(deadline) {
			t.Fatalf("probe ignore-term never printed ready")
		}
		time.Sleep(50 * time.Millisecond)
	}
	start := time.Now()
	if r := e.mustRun("stop", "-t", "1", id[:12]); r.stdout != id[:12]+"\n" {
		t.Errorf("stop -t 1: want the reference echoed\n%s", r)
	}
	if d := time.Since(start); d > 10*time.Second {
		t.Errorf("stop -t 1 took %v", d)
	}
	c := cli2Inspect(e, id)
	if c.State.Status != "stopped" || c.State.ExitCode == nil || *c.State.ExitCode != 137 {
		t.Errorf("after stop -t 1: want stopped with exit code 137 (SIGKILL), got %+v", c.State)
	}
}

func TestCLI2RunDetachRm(t *testing.T) {
	e := newEnv(t)
	id := cli2Detach(e, []string{"--rm"}, "sleep", "0.5")
	deadline := time.Now().Add(cli2Wait)
	for slices.Contains(e.psIDs(true), id[:12]) {
		if time.Now().After(deadline) {
			t.Fatalf("run -d --rm: container %s still listed after %v", id[:12], cli2Wait)
		}
		time.Sleep(200 * time.Millisecond)
	}
	e.checkContainersDirEmpty()
}

func TestCLI2RmRunning(t *testing.T) {
	e := newEnv(t)
	cli2Detach(e, []string{"--name", "busy"}, "sleep", "30")
	r := e.gocker("", "rm", "busy")
	if r.code != 1 || r.stdout != "" || !strings.Contains(r.stderr, "cannot remove running container busy: stop it first or use -f") {
		t.Errorf("rm of a running container: want exit 1 and an error\n%s", r)
	}
	if c := cli2Inspect(e, "busy"); c.State.Status != "running" {
		t.Errorf("after a refused rm: want running, got %q", c.State.Status)
	}
	if r := e.mustRun("rm", "-f", "busy"); r.stdout != "busy\n" {
		t.Errorf("rm -f: want the reference echoed\n%s", r)
	}
	if ids := e.psIDs(true); len(ids) != 0 {
		t.Errorf("ps -a -q after rm -f: want nothing, got %q", ids)
	}
	e.checkContainersDirEmpty()
}

func TestCLI2DetachedStartError(t *testing.T) {
	e := newEnv(t)
	r := e.gocker("", "run", "-d", "--rootfs", e.rootfs, "/does-not-exist")
	if r.code != 127 || r.stdout != "" {
		t.Errorf("run -d of a missing program: want exit 127 and nothing on stdout\n%s", r)
	}
	for _, id := range e.psIDs(true) {
		e.gocker("", "rm", "-f", id)
	}
}

func TestCLI2UsageErrors(t *testing.T) {
	e := newEnv(t)
	for _, flags := range [][]string{
		{"-m", "bad"},
		{"-m", "1k"},
		{"--cpus", "0"},
		{"--cpus", "-1"},
		{"--pids-limit", "0"},
		{"-d", "-i"},
	} {
		r := e.runProbe(flags, "pid")
		if r.code != 125 || r.stdout != "" || !strings.Contains(r.stderr, "See 'gocker run --help'.") {
			t.Errorf("flags %q: want a usage error (exit 125)\n%s", flags, r)
		}
	}
	if ids := e.psIDs(true); len(ids) != 0 {
		t.Errorf("usage errors created containers: %q", ids)
	}
	for _, args := range [][]string{{"logs", "nope"}, {"stop", "nope"}, {"rm", "nope"}, {"inspect", "nope"}, {"stats", "--no-stream", "nope"}} {
		if r := e.gocker("", args...); r.code != 1 || !strings.Contains(r.stderr, "no such container: nope") {
			t.Errorf("%q: want exit 1 and \"no such container\"\n%s", args, r)
		}
	}
	for _, args := range [][]string{{"logs"}, {"logs", "--tail", "x", "a"}, {"stop", "-t", "-1", "a"}, {"stop"}, {"inspect"}} {
		if r := e.gocker("", args...); r.code != 125 {
			t.Errorf("%q: want a usage error (exit 125)\n%s", args, r)
		}
	}
}

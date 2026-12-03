package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/hamoudiayoub/gocker/internal/container"
	"github.com/hamoudiayoub/gocker/internal/logs"
	"github.com/hamoudiayoub/gocker/internal/paths"
	"github.com/hamoudiayoub/gocker/internal/types"
)

// writeContainerLog appends (stream, text) pairs to the container.log of id.
func writeContainerLog(t *testing.T, id string, pairs ...string) {
	t.Helper()
	w, err := logs.Open(paths.ContainerLog(id))
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i+1 < len(pairs); i += 2 {
		if _, err := w.Stream(pairs[i]).Write([]byte(pairs[i+1])); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestParseTail(t *testing.T) {
	for _, tc := range []struct {
		in   string
		want int
	}{{"all", -1}, {"0", 0}, {"5", 5}, {"-1", -1}, {"-20", -1}} {
		if got, err := parseTail(tc.in); err != nil || got != tc.want {
			t.Errorf("parseTail(%q) = %d, %v; want %d", tc.in, got, err, tc.want)
		}
	}
	for _, bad := range []string{"", "x", "1.5", "ALL"} {
		if _, err := parseTail(bad); err == nil {
			t.Errorf("parseTail(%q) succeeded", bad)
		}
	}
}

func TestLogs(t *testing.T) {
	store := setRoot(t)
	installFakeShim(t)
	id := addContainer(t, store, "a1", "ticker", time.Now(), []string{"probe"}, stoppedWith(0))
	writeContainerLog(t, id, logs.Stdout, "tick 1\n", logs.Stdout, "tick 2\n", logs.Stdout, "tick 3\n",
		logs.Stderr, "tock 3\n", logs.Stdout, "tick 4\n", logs.Stdout, "tick 5\n")

	code, stdout, stderr := runCLI("logs", "ticker")
	if code != 0 || stdout != "tick 1\ntick 2\ntick 3\ntick 4\ntick 5\n" || stderr != "tock 3\n" {
		t.Errorf("logs: code %d, stdout %q, stderr %q", code, stdout, stderr)
	}
	for _, args := range [][]string{{"--tail", "2"}, {"-n", "2"}, {"--tail=2"}} {
		code, stdout, stderr = runCLI(append(append([]string{"logs"}, args...), "a1")...)
		if code != 0 || stdout != "tick 4\ntick 5\n" || stderr != "" {
			t.Errorf("logs %q: code %d, stdout %q, stderr %q", args, code, stdout, stderr)
		}
	}
	if code, stdout, stderr = runCLI("logs", "-n", "all", "ticker"); code != 0 || strings.Count(stdout, "tick") != 5 || stderr != "tock 3\n" {
		t.Errorf("--tail all: code %d, stdout %q, stderr %q", code, stdout, stderr)
	}
	code, stdout, _ = runCLI("logs", "-t", "ticker")
	tsLine := regexp.MustCompile(`^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{9}Z tick \d$`)
	lines := strings.Split(strings.TrimSuffix(stdout, "\n"), "\n")
	if code != 0 || len(lines) != 5 {
		t.Fatalf("-t: code %d, stdout %q", code, stdout)
	}
	for _, l := range lines {
		if !tsLine.MatchString(l) {
			t.Errorf("-t: line %q has no timestamp prefix", l)
		}
	}

	// No log yet (created container): empty output.
	addContainer(t, store, "b1", "fresh", time.Now(), []string{"true"}, nil)
	if code, stdout, stderr = runCLI("logs", "fresh"); code != 0 || stdout != "" || stderr != "" {
		t.Errorf("no log: code %d, stdout %q, stderr %q", code, stdout, stderr)
	}

	code, stdout, stderr = runCLI("logs", "nope")
	if code != 1 || stdout != "" || stderr != "gocker: no such container: nope\n" {
		t.Errorf("unknown: code %d, stdout %q, stderr %q", code, stdout, stderr)
	}
	code, _, stderr = runCLI("logs", "--tail", "x", "ticker")
	if code != 125 || !strings.Contains(stderr, `invalid --tail "x"`) {
		t.Errorf("bad --tail: code %d, stderr %q", code, stderr)
	}
}

func TestLogsFollow(t *testing.T) {
	store := setRoot(t)
	f := installFakeShim(t)
	id := addContainer(t, store, "a1", "ticker", time.Now(), []string{"probe"}, running)
	writeContainerLog(t, id, logs.Stdout, "tick 1\n")

	// Running for the first polls; more output arrives, then the container stops.
	var mu sync.Mutex
	calls := 0
	f.reconcile = func(id string) (*types.ContainerState, error) {
		mu.Lock()
		defer mu.Unlock()
		calls++
		switch calls {
		case 2:
			writeContainerLog(t, id, logs.Stdout, "tick 2\n", logs.Stderr, "tock 2\n")
		case 3:
			writeContainerLog(t, id, logs.Stdout, "tick 3\n")
			return store.UpdateState(id, func(st *types.ContainerState) error {
				st.Status = types.StatusStopped
				return nil
			})
		}
		return store.LoadState(id)
	}
	code, stdout, stderr := runCLI("logs", "-f", "ticker")
	if code != 0 || stdout != "tick 1\ntick 2\ntick 3\n" || stderr != "tock 2\n" {
		t.Errorf("logs -f: code %d, stdout %q, stderr %q", code, stdout, stderr)
	}
	if calls != 3 {
		t.Errorf("Reconcile called %d times, want 3", calls)
	}

	// A container removed while followed ends the command quietly.
	id2 := addContainer(t, store, "b1", "gone", time.Now(), []string{"true"}, running)
	writeContainerLog(t, id2, logs.Stdout, "bye\n")
	f.reconcile = func(string) (*types.ContainerState, error) {
		return nil, fmt.Errorf("load state: %w", container.ErrNotFound)
	}
	if code, stdout, stderr = runCLI("logs", "--follow", "gone"); code != 0 || stdout != "bye\n" || stderr != "" {
		t.Errorf("removed: code %d, stdout %q, stderr %q", code, stdout, stderr)
	}
	// Another Reconcile error also ends it, with a warning.
	f.reconcile = func(string) (*types.ContainerState, error) { return nil, errors.New("flock: interrupted") }
	if code, stdout, stderr = runCLI("logs", "-f", "gone"); code != 0 || stdout != "bye\n" || stderr != "gocker: warning: flock: interrupted\n" {
		t.Errorf("reconcile error: code %d, stdout %q, stderr %q", code, stdout, stderr)
	}
}

func TestLogsFollowCancel(t *testing.T) {
	store := setRoot(t)
	installFakeShim(t) // Reconcile: the stored state, running forever
	id := addContainer(t, store, "a1", "forever", time.Now(), []string{"true"}, running)
	writeContainerLog(t, id, logs.Stdout, "hi\n")
	ctx, cancel := context.WithCancel(context.Background())
	var out, errb strings.Builder
	done := make(chan error, 1)
	go func() {
		done <- showLogs(ctx, store, "forever", logs.ReadOptions{Follow: true, Tail: -1}, &out, &errb)
	}()
	time.Sleep(300 * time.Millisecond)
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Errorf("showLogs after cancel = %v, want nil", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("showLogs did not return after cancel")
	}
	if out.String() != "hi\n" {
		t.Errorf("stdout %q", out.String())
	}
}

// inspectOutput is what the tests decode from `gocker inspect`.
type inspectOutput []struct {
	Config types.ContainerConfig
	State  types.ContainerState
}

func TestInspect(t *testing.T) {
	store := setRoot(t)
	f := installFakeShim(t)
	now := time.Now()
	a := addContainer(t, store, "a1", "web", now, []string{"sh", "-c", "a && b <c>"}, running)
	b := addContainer(t, store, "b1", "db", now.Add(-time.Hour), []string{"true"}, stoppedWith(3))
	f.reconcile = func(id string) (*types.ContainerState, error) {
		st, err := store.LoadState(id)
		if err == nil {
			st.Error = "reconciled"
		}
		return st, err
	}

	code, stdout, stderr := runCLI("inspect", "web", "b1")
	if code != 0 || stderr != "" {
		t.Fatalf("code %d, stderr %q", code, stderr)
	}
	var got inspectOutput
	if err := json.Unmarshal([]byte(stdout), &got); err != nil {
		t.Fatalf("invalid JSON %q: %v", stdout, err)
	}
	if len(got) != 2 || got[0].Config.ID != a || got[1].Config.ID != b {
		t.Fatalf("inspect = %+v", got)
	}
	if got[0].State.Status != types.StatusRunning || got[0].State.Error != "reconciled" || got[0].State.Pid != 4242 {
		t.Errorf("running state = %+v (want it to go through Reconcile)", got[0].State)
	}
	if got[1].State.Status != types.StatusStopped || got[1].State.ExitCode == nil || *got[1].State.ExitCode != 3 || got[1].State.Error != "" {
		t.Errorf("stopped state = %+v", got[1].State)
	}
	if !strings.HasPrefix(stdout, "[\n    {\n        \"Config\": {\n            \"id\": \""+a+"\"") ||
		!strings.Contains(stdout, `"status": "running"`) || !strings.HasSuffix(stdout, "\n]\n") {
		t.Errorf("layout:\n%s", stdout)
	}
	if !strings.Contains(stdout, `"a && b <c>"`) {
		t.Errorf("HTML characters escaped:\n%s", stdout)
	}

	code, stdout, stderr = runCLI("inspect", "nope")
	if code != 1 || stdout != "[]\n" || stderr != "gocker: no such container: nope\n" {
		t.Errorf("unknown: code %d, stdout %q, stderr %q", code, stdout, stderr)
	}
	code, stdout, stderr = runCLI("inspect", "nope", "db")
	got = nil
	if err := json.Unmarshal([]byte(stdout), &got); err != nil || len(got) != 1 || got[0].Config.Name != "db" {
		t.Errorf("mixed: %+v, %v", got, err)
	}
	if code != 1 || stderr != "gocker: no such container: nope\n" {
		t.Errorf("mixed: code %d, stderr %q", code, stderr)
	}
}

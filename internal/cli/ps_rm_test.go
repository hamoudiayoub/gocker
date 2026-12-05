package cli

import (
	"bytes"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/hamoudiayoub/gocker/internal/container"
	"github.com/hamoudiayoub/gocker/internal/types"
)

func TestPs(t *testing.T) {
	store := setRoot(t)
	f := installFakeShim(t)
	now := time.Now().UTC().Truncate(time.Second)
	zero := 0
	addContainer(t, store, "aaaa", "created_one", now.Add(-4*time.Hour), []string{"true"}, nil)
	addContainer(t, store, "bbbb", "exited_one", now.Add(-3*time.Hour), []string{"/bin/sh", "-c", "echo $$; hostname; ls /"}, func(st *types.ContainerState) {
		st.Status = types.StatusStopped
		st.ExitCode = &zero
		st.FinishedAt = now.Add(-2 * time.Minute)
	})
	addContainer(t, store, "cccc", "running_one", now.Add(-10*time.Minute), []string{"sleep", "1000"}, func(st *types.ContainerState) {
		st.Status = types.StatusRunning
		st.Pid = 4242
		st.StartedAt = now.Add(-3 * time.Minute)
	})
	addContainer(t, store, "dddd", "shim_died", now.Add(-5*time.Second), []string{"top"}, func(st *types.ContainerState) {
		st.Status = types.StatusRunning
		st.Pid = 4343
		st.StartedAt = now.Add(-5 * time.Second)
	})
	addContainer(t, store, "eeee", "unreadable", now.Add(-time.Minute), []string{"true"}, func(st *types.ContainerState) {
		st.Status = types.StatusRunning
		st.StartedAt = now.Add(-time.Minute)
	})
	addContainer(t, store, "ffff", "vanishing", now.Add(-time.Second), []string{"true"}, running)
	f.reconcile = func(id string) (*types.ContainerState, error) {
		switch id[:4] {
		case "dddd": // its shim died: Reconcile records the stop
			return store.UpdateState(id, func(st *types.ContainerState) error {
				st.Status = types.StatusStopped
				st.ExitCode = nil
				st.Error = "shim died"
				st.FinishedAt = now.Add(-time.Second)
				return nil
			})
		case "eeee":
			return nil, errors.New("permission denied")
		case "ffff": // removed meanwhile
			return nil, fmt.Errorf("load: %w", container.ErrNotFound)
		}
		return store.LoadState(id)
	}

	var out, errb bytes.Buffer
	if err := listContainers(store, &out, &errb, true, false, now); err != nil {
		t.Fatal(err)
	}
	t.Logf("ps -a:\n%s", out.String())
	// Only containers recorded as running are reconciled.
	rec := f.reconciledIDs()
	if len(rec) != 4 {
		t.Errorf("reconciled %d containers, want the 4 running ones", len(rec))
	}
	for _, id := range rec {
		if p := id[:4]; p == "aaaa" || p == "bbbb" {
			t.Errorf("reconciled the non-running container %s", p)
		}
	}
	lines := strings.Split(strings.TrimRight(out.String(), "\n"), "\n")
	if len(lines) != 6 {
		t.Fatalf("ps -a printed %d lines:\n%s", len(lines), out.String())
	}
	if strings.Join(strings.Fields(lines[0]), " ") != "CONTAINER ID IMAGE COMMAND CREATED STATUS PORTS NAMES" {
		t.Errorf("header = %q", lines[0])
	}
	// Columns are aligned: every row has NAMES at the header's NAMES offset
	// (counted in runes: tabwriter pads "…" as one character).
	namesCol := utf8.RuneCountInString(lines[0][:strings.Index(lines[0], "NAMES")])
	wantRows := []struct{ id, name, status, created, command string }{
		{"dddd00000000", "shim_died", "Exited (unknown) 1 second ago", "5 seconds ago", `"top"`},
		{"eeee00000000", "unreadable", "Up About a minute", "About a minute ago", `"true"`},
		{"cccc00000000", "running_one", "Up 3 minutes", "10 minutes ago", `"sleep 1000"`},
		{"bbbb00000000", "exited_one", "Exited (0) 2 minutes ago", "3 hours ago", `"/bin/sh -c echo $$;…"`},
		{"aaaa00000000", "created_one", "Created", "4 hours ago", `"true"`},
	}
	for i, w := range wantRows {
		line := lines[i+1]
		if !strings.HasPrefix(line, w.id+"   /tmp/alpine   ") {
			t.Errorf("row %d = %q, want ID %s and IMAGE /tmp/alpine", i, line, w.id)
		}
		for _, part := range []string{w.command, w.created, w.status} {
			if !strings.Contains(line, part) {
				t.Errorf("row %d = %q, missing %q", i, line, part)
			}
		}
		if got := string([]rune(line)[namesCol:]); got != w.name {
			t.Errorf("row %d NAMES column = %q, want %q", i, got, w.name)
		}
	}
	if !strings.Contains(errb.String(), "gocker: warning: reconcile container eeee00000000: permission denied") {
		t.Errorf("stderr %q", errb.String())
	}

	// Default: running containers only.
	out.Reset()
	errb.Reset()
	if err := listContainers(store, &out, &errb, false, false, now); err != nil {
		t.Fatal(err)
	}
	lines = strings.Split(strings.TrimRight(out.String(), "\n"), "\n")
	if len(lines) != 3 || !strings.HasPrefix(lines[1], "eeee00000000") || !strings.HasPrefix(lines[2], "cccc00000000") {
		t.Errorf("ps:\n%s", out.String())
	}

	// -q through the real command, with and without -a.
	code, stdout, _ := runCLI("ps", "-a", "-q")
	if code != 0 || stdout != "dddd00000000\neeee00000000\ncccc00000000\nbbbb00000000\naaaa00000000\n" {
		t.Errorf("ps -a -q: code %d, stdout %q", code, stdout)
	}
	code, stdout, _ = runCLI("ps", "-q")
	if code != 0 || stdout != "eeee00000000\ncccc00000000\n" {
		t.Errorf("ps -q: code %d, stdout %q", code, stdout)
	}
}

func TestPsEmpty(t *testing.T) {
	setRoot(t)
	installFakeShim(t)
	code, stdout, stderr := runCLI("ps", "-a")
	if code != 0 || strings.TrimSpace(stdout) != "CONTAINER ID   IMAGE   COMMAND   CREATED   STATUS   PORTS   NAMES" || stderr != "" {
		t.Errorf("code %d, stdout %q, stderr %q", code, stdout, stderr)
	}
}

func TestRm(t *testing.T) {
	store := setRoot(t)
	f := installFakeShim(t)
	now := time.Now()
	one := addContainer(t, store, "a1", "one", now, []string{"true"}, stoppedWith(0))
	two := addContainer(t, store, "a2", "two", now, []string{"true"}, stoppedWith(1))
	three := addContainer(t, store, "b1", "three", now, []string{"true"}, nil)
	alive := addContainer(t, store, "c1", "alive", now, []string{"true"}, running)
	dead := addContainer(t, store, "d1", "dead_shim", now, []string{"true"}, running)
	f.reconcile = func(id string) (*types.ContainerState, error) {
		if id == dead { // its shim died: Reconcile stops it
			return store.UpdateState(id, func(st *types.ContainerState) error {
				st.Status = types.StatusStopped
				return nil
			})
		}
		return store.LoadState(id)
	}

	// Name, unique prefix, created container, dead shim, missing ref.
	code, stdout, stderr := runCLI("rm", "one", "a2", "nope", "b1", "dead_shim")
	if code != 1 {
		t.Errorf("exit code = %d, want 1", code)
	}
	if stdout != "one\na2\nb1\ndead_shim\n" {
		t.Errorf("stdout = %q", stdout)
	}
	if stderr != "gocker: no such container: nope\n" {
		t.Errorf("stderr = %q", stderr)
	}
	if want := []string{one, two, three, dead}; !reflect.DeepEqual(f.removed, want) {
		t.Errorf("removed %q, want %q", f.removed, want)
	}
	if len(f.stops) != 0 {
		t.Errorf("stopped %v without -f", f.stops)
	}
	list, _ := store.List()
	if len(list) != 1 || list[0].Config.Name != "alive" {
		t.Fatalf("remaining: %v", list)
	}

	// A running container needs -f.
	code, stdout, stderr = runCLI("rm", "alive")
	if code != 1 || stdout != "" || stderr != "gocker: cannot remove running container alive: stop it first or use -f\n" {
		t.Errorf("rm running: code %d, stdout %q, stderr %q", code, stdout, stderr)
	}
	if _, err := store.Resolve("alive"); err != nil || len(f.stops) != 0 {
		t.Errorf("running container touched without -f: %v, stops %v", err, f.stops)
	}

	// -f: shim.Stop without grace period, then shim.Remove.
	f.removed = nil
	code, stdout, stderr = runCLI("rm", "-f", "alive")
	if code != 0 || stdout != "alive\n" || stderr != "" {
		t.Errorf("rm -f: code %d, stdout %q, stderr %q", code, stdout, stderr)
	}
	if !reflect.DeepEqual(f.stops, []stopCall{{alive, 0}}) || !reflect.DeepEqual(f.removed, []string{alive}) {
		t.Errorf("stops %v, removed %q", f.stops, f.removed)
	}
	if list, _ := store.List(); len(list) != 0 {
		t.Errorf("%d containers left", len(list))
	}

	// Ambiguity is reported.
	addContainer(t, store, "e1", "x1", now, []string{"true"}, stoppedWith(0))
	addContainer(t, store, "e2", "x2", now, []string{"true"}, stoppedWith(0))
	if code, _, stderr := runCLI("rm", "e"); code != 1 || !strings.Contains(stderr, "ambiguous") {
		t.Errorf("rm ambiguous prefix: code %d, stderr %q", code, stderr)
	}
}

func TestRmFailures(t *testing.T) {
	store := setRoot(t)
	f := installFakeShim(t)
	now := time.Now()
	victim := addContainer(t, store, "a1", "victim", now, []string{"true"}, running)
	addContainer(t, store, "b1", "busy", now, []string{"true"}, stoppedWith(0))

	f.stopErr[victim] = errors.New("cgroup.kill: permission denied")
	code, stdout, stderr := runCLI("rm", "-f", "victim")
	if code != 1 || stdout != "" || stderr != "gocker: kill container victim: cgroup.kill: permission denied\n" {
		t.Errorf("stop failure: code %d, stdout %q, stderr %q", code, stdout, stderr)
	}
	if len(f.removed) != 0 {
		t.Errorf("removed %q after a failed stop", f.removed)
	}

	// A failed Remove keeps the container, so that rm can be retried.
	f.removeErr = errors.New("destroy cgroup: device or resource busy")
	code, stdout, stderr = runCLI("rm", "busy")
	if code != 1 || stdout != "" || stderr != "gocker: remove container busy: destroy cgroup: device or resource busy\n" {
		t.Errorf("cleanup failure: code %d, stdout %q, stderr %q", code, stdout, stderr)
	}
	if list, _ := store.List(); len(list) != 2 {
		t.Errorf("%d containers left, want 2", len(list))
	}

	// A container removed by its own shim (--rm) while being stopped is gone: success.
	f.removeErr = nil
	delete(f.stopErr, victim)
	f.reconcile = func(id string) (*types.ContainerState, error) { return store.LoadState(id) }
	shimStop = func(id string, timeout time.Duration) error { return store.Delete(id) }
	code, stdout, stderr = runCLI("rm", "-f", "victim")
	if code != 0 || stdout != "victim\n" || stderr != "" {
		t.Errorf("auto-removed: code %d, stdout %q, stderr %q", code, stdout, stderr)
	}
}

func TestStop(t *testing.T) {
	store := setRoot(t)
	f := installFakeShim(t)
	now := time.Now()
	a := addContainer(t, store, "a1", "web", now, []string{"true"}, running)
	b := addContainer(t, store, "b1", "db", now, []string{"true"}, stoppedWith(0))

	code, stdout, stderr := runCLI("stop", "-t", "3", "web", "nope", "b1")
	if code != 1 || stdout != "web\nb1\n" || stderr != "gocker: no such container: nope\n" {
		t.Errorf("code %d, stdout %q, stderr %q", code, stdout, stderr)
	}
	if want := []stopCall{{a, 3 * time.Second}, {b, 3 * time.Second}}; !reflect.DeepEqual(f.stops, want) {
		t.Errorf("stops %v, want %v", f.stops, want)
	}

	f.stops = nil
	if code, stdout, _ := runCLI("stop", "web"); code != 0 || stdout != "web\n" {
		t.Errorf("default: code %d, stdout %q", code, stdout)
	}
	if code, _, _ := runCLI("stop", "--time", "0", "web"); code != 0 {
		t.Errorf("--time 0: code %d", code)
	}
	if want := []stopCall{{a, 10 * time.Second}, {a, 0}}; !reflect.DeepEqual(f.stops, want) {
		t.Errorf("stops %v, want %v", f.stops, want)
	}

	f.stopErr[a] = errors.New("timed out")
	code, stdout, stderr = runCLI("stop", "web")
	if code != 1 || stdout != "" || stderr != "gocker: stop container web: timed out\n" {
		t.Errorf("failure: code %d, stdout %q, stderr %q", code, stdout, stderr)
	}
	code, _, stderr = runCLI("stop", "-t", "-1", "web")
	if code != 125 || !strings.Contains(stderr, "invalid --time -1") {
		t.Errorf("negative time: code %d, stderr %q", code, stderr)
	}
}

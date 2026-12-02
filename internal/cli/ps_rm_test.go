package cli

import (
	"bytes"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/hamoudiayoub/gocker/internal/container"
	"github.com/hamoudiayoub/gocker/internal/types"
)

// deadPid returns the PID of a child that has exited and been reaped.
func deadPid(t *testing.T) int {
	t.Helper()
	cmd := exec.Command("true")
	if err := cmd.Run(); err != nil {
		t.Skipf("cannot run true: %v", err)
	}
	return cmd.Process.Pid
}

func selfStart(t *testing.T) uint64 {
	t.Helper()
	st, err := container.ProcessStartTime(os.Getpid())
	if err != nil {
		t.Fatal(err)
	}
	return st
}

// addContainer stores a container with the given name and id prefix, then
// applies mutate to its state.
func addContainer(t *testing.T, store *container.Store, id, name string, created time.Time, args []string, mutate func(*types.ContainerState)) {
	t.Helper()
	if len(id) < 64 {
		id += strings.Repeat("0", 64-len(id))
	}
	cfg := &types.ContainerConfig{
		ID: id, Name: name, RootfsDir: "/tmp/alpine", Args: args,
		Hostname: id[:12], NetworkMode: types.NetworkNone, CreatedAt: created,
	}
	if _, err := store.Create(cfg); err != nil {
		t.Fatal(err)
	}
	if mutate != nil {
		if _, err := store.UpdateState(id, func(st *types.ContainerState) error { mutate(st); return nil }); err != nil {
			t.Fatal(err)
		}
	}
}

func TestPs(t *testing.T) {
	store := setRoot(t)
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
		st.Pid = os.Getpid()
		st.PidStartTime = selfStart(t)
		st.StartedAt = now.Add(-3 * time.Minute)
	})
	dead := deadPid(t)
	addContainer(t, store, "dddd", "vanished_one", now.Add(-5*time.Second), []string{"top"}, func(st *types.ContainerState) {
		st.Status = types.StatusRunning
		st.Pid = dead
		st.StartedAt = now.Add(-5 * time.Second)
	})
	// Container process gone but its shim (here: this test) still alive: the
	// shim records the exit itself, so ps must not touch it.
	addContainer(t, store, "eeee", "exiting_one", now.Add(-time.Minute), []string{"true"}, func(st *types.ContainerState) {
		st.Status = types.StatusRunning
		st.Pid = dead
		st.ShimPid = os.Getpid()
		st.ShimStartTime = selfStart(t)
		st.StartedAt = now.Add(-time.Minute)
	})

	var out, errb bytes.Buffer
	if err := listContainers(store, &out, &errb, true, false, now); err != nil {
		t.Fatal(err)
	}
	t.Logf("ps -a:\n%s", out.String())
	lines := strings.Split(strings.TrimRight(out.String(), "\n"), "\n")
	if len(lines) != 6 {
		t.Fatalf("ps -a printed %d lines:\n%s", len(lines), out.String())
	}
	header := strings.Fields(lines[0])
	if strings.Join(header, " ") != "CONTAINER ID IMAGE COMMAND CREATED STATUS NAMES" {
		t.Errorf("header = %q", lines[0])
	}
	// Columns are aligned: every row has NAMES at the header's NAMES offset
	// (counted in runes: tabwriter pads "…" as one character).
	namesCol := utf8.RuneCountInString(lines[0][:strings.Index(lines[0], "NAMES")])
	wantRows := []struct{ id, name, status, created, command string }{
		{"dddd00000000", "vanished_one", "Exited (unknown) Less than a second ago", "5 seconds ago", `"top"`},
		{"eeee00000000", "exiting_one", "Up About a minute", "About a minute ago", `"true"`},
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
	if errb.Len() != 0 {
		t.Errorf("stderr: %s", errb.String())
	}

	// Reconciliation was persisted.
	st, err := store.LoadState("dddd" + strings.Repeat("0", 60))
	if err != nil {
		t.Fatal(err)
	}
	if st.Status != types.StatusStopped || st.Error != "process vanished" || st.Pid != 0 || st.FinishedAt.IsZero() {
		t.Errorf("vanished container state = %+v", st)
	}
	st, _ = store.LoadState("eeee" + strings.Repeat("0", 60))
	if st.Status != types.StatusRunning {
		t.Errorf("container with a live shim reconciled: %+v", st)
	}

	// Default: running containers only.
	out.Reset()
	if err := listContainers(store, &out, &errb, false, false, now); err != nil {
		t.Fatal(err)
	}
	lines = strings.Split(strings.TrimRight(out.String(), "\n"), "\n")
	if len(lines) != 3 || !strings.HasPrefix(lines[1], "eeee00000000") || !strings.HasPrefix(lines[2], "cccc00000000") {
		t.Errorf("ps:\n%s", out.String())
	}

	// -q through the real command, with and without -a.
	code, stdout, stderr := runCLI("ps", "-a", "-q")
	if code != 0 || stdout != "dddd00000000\neeee00000000\ncccc00000000\nbbbb00000000\naaaa00000000\n" {
		t.Errorf("ps -a -q: code %d, stdout %q, stderr %q", code, stdout, stderr)
	}
	code, stdout, _ = runCLI("ps", "-q")
	if code != 0 || stdout != "eeee00000000\ncccc00000000\n" {
		t.Errorf("ps -q: code %d, stdout %q", code, stdout)
	}
}

func TestPsEmpty(t *testing.T) {
	setRoot(t)
	code, stdout, stderr := runCLI("ps", "-a")
	if code != 0 || strings.TrimSpace(stdout) != "CONTAINER ID   IMAGE   COMMAND   CREATED   STATUS   NAMES" || stderr != "" {
		t.Errorf("code %d, stdout %q, stderr %q", code, stdout, stderr)
	}
}

func TestRm(t *testing.T) {
	store := setRoot(t)
	now := time.Now()
	zero := 0
	stopped := func(st *types.ContainerState) {
		st.Status = types.StatusStopped
		st.ExitCode = &zero
	}
	addContainer(t, store, "a1", "one", now, []string{"true"}, stopped)
	addContainer(t, store, "a2", "two", now, []string{"true"}, stopped)
	addContainer(t, store, "b1", "three", now, []string{"true"}, nil)
	addContainer(t, store, "c1", "alive", now, []string{"true"}, func(st *types.ContainerState) {
		st.Status = types.StatusRunning
		st.Pid = os.Getpid()
		st.PidStartTime = selfStart(t)
	})
	dead := deadPid(t)
	addContainer(t, store, "d1", "gone", now, []string{"true"}, func(st *types.ContainerState) {
		st.Status = types.StatusRunning
		st.Pid = dead
	})

	// Name, unique prefix, created container, vanished process, missing ref.
	code, stdout, stderr := runCLI("rm", "one", "a2", "nope", "b1", "gone")
	if code != 1 {
		t.Errorf("exit code = %d, want 1", code)
	}
	if stdout != "one\na2\nb1\ngone\n" {
		t.Errorf("stdout = %q", stdout)
	}
	if !strings.Contains(stderr, "gocker: no such container: nope\n") {
		t.Errorf("stderr = %q", stderr)
	}
	list, _ := store.List()
	if len(list) != 1 || list[0].Config.Name != "alive" {
		t.Fatalf("remaining: %v", list)
	}

	// A running container needs -f.
	code, stdout, stderr = runCLI("rm", "alive")
	if code != 1 || stdout != "" || !strings.Contains(stderr, "cannot remove running container alive") {
		t.Errorf("rm running: code %d, stdout %q, stderr %q", code, stdout, stderr)
	}
	if _, err := store.Resolve("alive"); err != nil {
		t.Errorf("running container removed without -f: %v", err)
	}
	// Ambiguity is reported.
	addContainer(t, store, "c2", "alive2", now, []string{"true"}, stopped)
	if _, _, stderr := runCLI("rm", "c"); !strings.Contains(stderr, "ambiguous") {
		t.Errorf("rm ambiguous prefix: stderr %q", stderr)
	}
}

func TestRmForceKills(t *testing.T) {
	store := setRoot(t)
	sleep := exec.Command("sleep", "30")
	if err := sleep.Start(); err != nil {
		t.Skipf("cannot start sleep: %v", err)
	}
	defer sleep.Process.Kill()
	start, err := container.ProcessStartTime(sleep.Process.Pid)
	if err != nil {
		t.Fatal(err)
	}
	addContainer(t, store, "f1", "victim", time.Now(), []string{"sleep", "30"}, func(st *types.ContainerState) {
		st.Status = types.StatusRunning
		st.Pid = sleep.Process.Pid
		st.PidStartTime = start
	})
	code, stdout, stderr := runCLI("rm", "-f", "victim")
	if code != 0 || stdout != "victim\n" || stderr != "" {
		t.Fatalf("rm -f: code %d, stdout %q, stderr %q", code, stdout, stderr)
	}
	if err := sleep.Wait(); err == nil || !strings.Contains(err.Error(), "killed") {
		t.Errorf("sleep exit: %v, want killed", err)
	}
	if list, _ := store.List(); len(list) != 0 {
		t.Errorf("%d containers left", len(list))
	}
}

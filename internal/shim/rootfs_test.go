package shim

import (
	"errors"
	"os"
	"reflect"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/hamoudiayoub/gocker/internal/container"
	"github.com/hamoudiayoub/gocker/internal/paths"
	"github.com/hamoudiayoub/gocker/internal/runtime"
	"github.com/hamoudiayoub/gocker/internal/types"
)

var testDiffIDs = []string{"sha256:" + strings.Repeat("1", 64), "sha256:" + strings.Repeat("2", 64)}

// imageContainer makes a config use an image (OverlayFS root) instead of --rootfs.
func imageContainer(c *types.ContainerConfig) {
	c.RootfsDir = ""
	c.Image = "alpine"
	c.ImageDigest = "sha256:" + strings.Repeat("d", 64)
	c.DiffIDs = testDiffIDs
}

// containerDirExists reports whether containers/<id> is still on disk.
func containerDirExists(t *testing.T, id string) bool {
	t.Helper()
	_, err := os.Stat(paths.ContainerDir(id))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
	return err == nil
}

func TestRunImageContainerMountsOverlay(t *testing.T) {
	h := newHarness(t)
	id := h.create(imageContainer)
	var atStart []string
	h.onStart = func(runtime.StartOptions) {
		atStart = h.st.callList()
		if got, want := h.cg.callList(), []string{"setup", "create", "open"}; !reflect.DeepEqual(got, want) {
			t.Errorf("cgroup calls at start = %q, want %q", got, want)
		}
	}
	h.proc.onResume = func(p *fakeProcess) { p.finish(0) }
	if code, err := Run(Options{ID: id}); code != 0 || err != nil {
		t.Fatalf("Run = %d, %v", code, err)
	}
	if want := []string{"prepare"}; !reflect.DeepEqual(atStart, want) {
		t.Errorf("storage calls when the container starts = %q, want %q", atStart, want)
	}
	if !reflect.DeepEqual(h.st.diffIDs, testDiffIDs) {
		t.Errorf("PrepareRootfs got layers %q, want %q", h.st.diffIDs, testDiffIDs)
	}
	// Cleanup unmounts; the writable layer of the stopped container stays.
	if got, want := h.st.callList(), []string{"prepare", "unmount"}; !reflect.DeepEqual(got, want) {
		t.Errorf("storage calls = %q, want %q", got, want)
	}
	if st := h.state(id); st.Status != types.StatusStopped || codeString(st.ExitCode) != "0" || st.Error != "" {
		t.Errorf("state = %+v", st)
	}
}

func TestRunRootfsContainerHasNoOverlay(t *testing.T) {
	h := newHarness(t)
	id := h.create(nil) // RootfsDir: /rootfs
	h.proc.onResume = func(p *fakeProcess) { p.finish(0) }
	if code, err := Run(Options{ID: id}); code != 0 || err != nil {
		t.Fatalf("Run = %d, %v", code, err)
	}
	// Only Cleanup's unmount, which is a no-op without an overlay.
	if got, want := h.st.callList(), []string{"unmount"}; !reflect.DeepEqual(got, want) {
		t.Errorf("storage calls = %q, want %q", got, want)
	}
}

func TestRunPrepareRootfsError(t *testing.T) {
	h := newHarness(t)
	id := h.create(imageContainer)
	h.st.prepareErr = errors.New("layer sha256:111 is not extracted")
	var startedErrs []error
	code, err := Run(Options{ID: id, Started: func(err error) { startedErrs = append(startedErrs, err) }})
	if code != 125 || err == nil || !strings.Contains(err.Error(), "prepare the root filesystem") ||
		!strings.Contains(err.Error(), "not extracted") {
		t.Fatalf("Run = %d, %v; want 125 and the storage error", code, err)
	}
	if h.startCalls != 0 || h.logPath != "" {
		t.Errorf("container started (%d) or log opened (%q) without a root filesystem", h.startCalls, h.logPath)
	}
	if len(startedErrs) != 1 || startedErrs[0] == nil {
		t.Errorf("Started calls = %v", startedErrs)
	}
	if got, want := h.cg.callList(), []string{"setup", "create", "destroy"}; !reflect.DeepEqual(got, want) {
		t.Errorf("cgroup calls = %q, want %q", got, want)
	}
	if got, want := h.st.callList(), []string{"prepare", "unmount"}; !reflect.DeepEqual(got, want) {
		t.Errorf("storage calls = %q, want %q", got, want)
	}
	if st := h.state(id); st.Status != types.StatusStopped || codeString(st.ExitCode) != "125" ||
		!strings.Contains(st.Error, "not extracted") {
		t.Errorf("state = %+v", st)
	}
}

func TestRunAutoRemoveDeletesRootfs(t *testing.T) {
	h := newHarness(t)
	id := h.create(func(c *types.ContainerConfig) {
		imageContainer(c)
		c.AutoRemove = true
	})
	h.st.onCall = func(call, cid string) {
		if (call == "unmount" || call == "remove") && !containerDirExists(t, cid) {
			t.Errorf("%s called after the container directory was deleted", call)
		}
	}
	h.proc.onResume = func(p *fakeProcess) { p.finish(0) }
	if code, err := Run(Options{ID: id}); code != 0 || err != nil {
		t.Fatalf("Run = %d, %v", code, err)
	}
	if got, want := h.st.callList(), []string{"prepare", "unmount", "unmount", "remove"}; !reflect.DeepEqual(got, want) {
		t.Errorf("storage calls = %q, want %q", got, want)
	}
	if containerDirExists(t, id) {
		t.Error("container directory left behind with AutoRemove")
	}
}

func TestRunAutoRemoveFailureKeepsContainer(t *testing.T) {
	h := newHarness(t)
	id := h.create(func(c *types.ContainerConfig) {
		imageContainer(c)
		c.AutoRemove = true
	})
	h.st.removeErr = errors.New("directory not empty")
	h.proc.onResume = func(p *fakeProcess) { p.finish(3) }
	if code, err := Run(Options{ID: id}); code != 3 || err != nil {
		t.Fatalf("Run = %d, %v", code, err)
	}
	st := h.state(id)
	if st.Status != types.StatusStopped || codeString(st.ExitCode) != "3" ||
		!strings.HasPrefix(st.Error, "auto-remove: ") || !strings.Contains(st.Error, "directory not empty") {
		t.Errorf("state = %+v, want stopped, exit 3 and the auto-remove error", st)
	}
}

func TestRemove(t *testing.T) {
	h := newHarness(t)
	id := h.create(imageContainer)
	h.markStoppedAs(id, 0)
	var order []string
	h.st.onCall = func(call, cid string) {
		if cid != id {
			t.Errorf("%s(%s), want %s", call, cid, id)
		}
		if !containerDirExists(t, cid) {
			t.Errorf("%s called after the container directory was deleted", call)
		}
		order = append(order, call)
	}
	if err := Remove(id); err != nil {
		t.Fatal(err)
	}
	// Cleanup (cgroup, unmount) first, then the rootfs, then the store.
	if want := []string{"unmount", "remove"}; !reflect.DeepEqual(order, want) {
		t.Errorf("storage calls = %q, want %q", order, want)
	}
	if got, want := h.cg.callList(), []string{"destroy"}; !reflect.DeepEqual(got, want) {
		t.Errorf("cgroup calls = %q, want %q", got, want)
	}
	if containerDirExists(t, id) {
		t.Error("container directory still exists")
	}
	if _, err := h.store.LoadState(id); !errors.Is(err, container.ErrNotFound) {
		t.Errorf("LoadState after Remove = %v, want ErrNotFound", err)
	}

	// Idempotent: removing it again succeeds.
	h.st.onCall = nil
	if err := Remove(id); err != nil {
		t.Errorf("second Remove = %v", err)
	}
	if err := Remove("../../etc"); err == nil {
		t.Error("Remove of an invalid ID succeeded")
	}
}

func TestRemoveCreatedContainer(t *testing.T) {
	h := newHarness(t)
	id := h.create(imageContainer) // never started
	if err := Remove(id); err != nil {
		t.Fatal(err)
	}
	if containerDirExists(t, id) {
		t.Error("container directory still exists")
	}
}

func TestRemoveRefusesRunningContainer(t *testing.T) {
	for _, status := range []types.Status{types.StatusRunning, types.StatusPaused} {
		h := newHarness(t)
		id := h.create(imageContainer)
		h.setRunning(id, ctrPid, shimPid)
		h.update(id, func(st *types.ContainerState) { st.Status = status })
		err := Remove(id)
		if err == nil || !strings.Contains(err.Error(), "stop it first") {
			t.Errorf("%s: Remove = %v, want a refusal", status, err)
		}
		if calls := h.st.callList(); len(calls) != 0 {
			t.Errorf("%s: storage calls = %q, want none", status, calls)
		}
		if calls := h.cg.callList(); len(calls) != 0 {
			t.Errorf("%s: cgroup calls = %q, want none", status, calls)
		}
		if !containerDirExists(t, id) {
			t.Errorf("%s: container deleted", status)
		}
	}
}

func TestRemoveFailuresKeepContainer(t *testing.T) {
	for _, tc := range []struct {
		name      string
		setup     func(h *harness)
		want      string
		wantCalls []string
	}{
		{"unmount", func(h *harness) { h.st.unmountErr = errors.New("target is busy") },
			"target is busy", []string{"unmount"}},
		{"cgroup", func(h *harness) { h.cg.destroyErr = errors.New("device or resource busy") },
			"device or resource busy", []string{"unmount"}},
		{"rootfs", func(h *harness) { h.st.removeErr = errors.New("permission denied") },
			"delete the root filesystem", []string{"unmount", "remove"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t)
			id := h.create(imageContainer)
			h.markStoppedAs(id, 0)
			tc.setup(h)
			err := Remove(id)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("Remove = %v, want an error containing %q", err, tc.want)
			}
			// Never delete the writable layer or the directory under a mount.
			if got := h.st.callList(); !reflect.DeepEqual(got, tc.wantCalls) {
				t.Errorf("storage calls = %q, want %q", got, tc.wantCalls)
			}
			if !containerDirExists(t, id) {
				t.Error("container deleted despite the failure")
			}
		})
	}
}

func TestCleanupUnmountsRootfs(t *testing.T) {
	h := newHarness(t)
	id := strings.Repeat("b", 64)
	if err := Cleanup(id); err != nil {
		t.Fatal(err)
	}
	if got, want := h.st.callList(), []string{"unmount"}; !reflect.DeepEqual(got, want) {
		t.Errorf("storage calls = %q, want %q", got, want)
	}
	// A cgroup failure does not prevent the unmount; both errors are returned.
	h.cg.destroyErr = errors.New("cgroup busy")
	h.st.unmountErr = errors.New("mount busy")
	err := Cleanup(id)
	if err == nil || !strings.Contains(err.Error(), "cgroup busy") || !strings.Contains(err.Error(), "mount busy") {
		t.Errorf("Cleanup = %v, want both errors", err)
	}
	if got, want := h.st.callList(), []string{"unmount", "unmount"}; !reflect.DeepEqual(got, want) {
		t.Errorf("storage calls = %q, want %q", got, want)
	}
}

func TestReconcileAutoRemoveDeletesRootfs(t *testing.T) {
	h := newHarness(t)
	id := h.create(func(c *types.ContainerConfig) {
		imageContainer(c)
		c.AutoRemove = true
	})
	h.setRunning(id, ctrPid, shimPid) // its shim is dead
	if _, err := Reconcile(id); err != nil {
		t.Fatal(err)
	}
	calls := h.st.callList()
	if len(calls) == 0 || calls[len(calls)-1] != "remove" {
		t.Errorf("storage calls = %q, want the rootfs removed last", calls)
	}
	if containerDirExists(t, id) {
		t.Error("container directory left behind")
	}
}

func TestParseStopSignal(t *testing.T) {
	for _, tc := range []struct {
		in   string
		want syscall.Signal
	}{
		{"", syscall.SIGTERM},
		{"SIGQUIT", syscall.SIGQUIT},
		{"QUIT", syscall.SIGQUIT},
		{"3", syscall.SIGQUIT},
		{"sigint", syscall.SIGINT},
		{"Int", syscall.SIGINT},
		{" SIGHUP ", syscall.SIGHUP},
		{"SIGKILL", syscall.SIGKILL},
		{"SIGUSR1", syscall.Signal(10)},
		{"SIGWINCH", syscall.Signal(28)},
		{"15", syscall.SIGTERM},
		{"64", syscall.Signal(64)},
		{"0", syscall.SIGTERM},
		{"65", syscall.SIGTERM},
		{"-9", syscall.SIGTERM},
		{"SIGBOGUS", syscall.SIGTERM},
		{"SIG", syscall.SIGTERM},
		{"3.5", syscall.SIGTERM},
	} {
		if got := parseStopSignal(tc.in); got != tc.want {
			t.Errorf("parseStopSignal(%q) = %v (%d), want %v (%d)", tc.in, got, int(got), tc.want, int(tc.want))
		}
	}
}

func TestStopSendsStopSignal(t *testing.T) {
	for _, tc := range []struct {
		stopSignal string
		want       os.Signal
	}{
		{"SIGINT", syscall.SIGINT},
		{"QUIT", syscall.SIGQUIT},
		{"1", syscall.SIGHUP},
		{"", syscall.SIGTERM},
		{"NOPE", syscall.SIGTERM},
	} {
		h := newHarness(t)
		id := h.create(func(c *types.ContainerConfig) { c.StopSignal = tc.stopSignal })
		h.setRunning(id, ctrPid, shimPid)
		h.setAlive(shimPid, true)
		h.onSignalProcess = func(pid int, sig os.Signal) error {
			if sig != syscall.SIGKILL {
				h.markStoppedAs(id, 0)
			}
			return nil
		}
		if err := Stop(id, 10*time.Second); err != nil {
			t.Fatalf("StopSignal %q: Stop = %v", tc.stopSignal, err)
		}
		want := []sentSignal{{ctrPid, startTimeOf(ctrPid), tc.want}}
		if got := h.sentSignals(); !reflect.DeepEqual(got, want) {
			t.Errorf("StopSignal %q: signals = %v, want %v", tc.stopSignal, got, want)
		}
	}
}

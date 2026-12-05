package cli

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/hamoudiayoub/gocker/internal/container"
	"github.com/hamoudiayoub/gocker/internal/image"
	"github.com/hamoudiayoub/gocker/internal/shim"
	"github.com/hamoudiayoub/gocker/internal/types"
)

// stopCall records one shim.Stop.
type stopCall struct {
	id      string
	timeout time.Duration
}

// fakeShim replaces every hook of the package: no unit test may start a
// container, signal a process or read a real cgroup.
type fakeShim struct {
	mu sync.Mutex

	run        func(shim.Options) (int, error) // nil: exit 0
	runOpts    []shim.Options
	spawnErr   error
	spawned    []string
	stopErr    map[string]error
	stops      []stopCall
	reconcile  func(id string) (*types.ContainerState, error) // nil: the stored state
	reconciled []string
	removeErr  error
	removed    []string
	stats      func(id string) (*types.Stats, error)
	memTotal   int64
	images     *fakeImages
}

// fakeImages stands for the image store and the registries.
type fakeImages struct {
	mu       sync.Mutex
	stored   map[string]*types.Image // by reference as typed
	remote   map[string]*types.Image // what Pull finds, by reference as typed
	getErr   error
	pullErr  error
	progress string // written to PullOptions.Progress by Pull
	gets     []string
	pulls    []string
	list     []types.Image
	listErr  error
}

func (f *fakeImages) get(ref string) (*types.Image, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.gets = append(f.gets, ref)
	if f.getErr != nil {
		return nil, f.getErr
	}
	if img, ok := f.stored[ref]; ok {
		return img, nil
	}
	return nil, fmt.Errorf("image %s: %w", ref, image.ErrNotFound)
}

func (f *fakeImages) pull(ctx context.Context, ref string, opts image.PullOptions) (*types.Image, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.pulls = append(f.pulls, ref)
	if opts.Progress != nil {
		io.WriteString(opts.Progress, f.progress)
	}
	if f.pullErr != nil {
		return nil, f.pullErr
	}
	img, ok := f.remote[ref]
	if !ok {
		return nil, fmt.Errorf("manifest unknown: %s", ref)
	}
	f.stored[ref] = img
	return img, nil
}

func (f *fakeImages) listAll() ([]types.Image, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.list, f.listErr
}

func installFakeShim(t *testing.T) *fakeShim {
	t.Helper()
	f := &fakeShim{stopErr: map[string]error{}, memTotal: 8 << 30}
	f.images = &fakeImages{stored: map[string]*types.Image{}, remote: map[string]*types.Image{}}
	oldEuid, oldRun, oldSpawn, oldStop := geteuid, shimRun, shimSpawn, shimStop
	oldReconcile, oldRemove, oldStats, oldMem, oldInterval := shimReconcile, shimRemove, readStats, hostMemTotal, statsInterval
	oldGet, oldPull, oldList := imageGet, imagePull, imageList
	t.Cleanup(func() {
		geteuid, shimRun, shimSpawn, shimStop = oldEuid, oldRun, oldSpawn, oldStop
		shimReconcile, shimRemove, readStats, hostMemTotal, statsInterval = oldReconcile, oldRemove, oldStats, oldMem, oldInterval
		imageGet, imagePull, imageList = oldGet, oldPull, oldList
	})
	imageGet, imagePull, imageList = f.images.get, f.images.pull, f.images.listAll
	geteuid = func() int { return 0 }
	shimRun = func(o shim.Options) (int, error) {
		f.mu.Lock()
		f.runOpts = append(f.runOpts, o)
		run := f.run
		f.mu.Unlock()
		if run == nil {
			return 0, nil
		}
		return run(o)
	}
	shimSpawn = func(id string) error {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.spawned = append(f.spawned, id)
		return f.spawnErr
	}
	shimStop = func(id string, timeout time.Duration) error {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.stops = append(f.stops, stopCall{id, timeout})
		return f.stopErr[id]
	}
	shimReconcile = func(id string) (*types.ContainerState, error) {
		f.mu.Lock()
		f.reconciled = append(f.reconciled, id)
		rec := f.reconcile
		f.mu.Unlock()
		if rec != nil {
			return rec(id)
		}
		return newStore().LoadState(id)
	}
	// Like shim.Remove: on success the container is gone from the store.
	shimRemove = func(id string) error {
		f.mu.Lock()
		f.removed = append(f.removed, id)
		err := f.removeErr
		f.mu.Unlock()
		if err != nil {
			return err
		}
		if err := newStore().Delete(id); err != nil && !errors.Is(err, container.ErrNotFound) {
			return err
		}
		return nil
	}
	readStats = func(id string) (*types.Stats, error) {
		f.mu.Lock()
		st := f.stats
		f.mu.Unlock()
		if st == nil {
			return &types.Stats{}, nil
		}
		return st(id)
	}
	hostMemTotal = func() (int64, error) { return f.memTotal, nil }
	statsInterval = 10 * time.Millisecond
	return f
}

func (f *fakeShim) reconciledIDs() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.reconciled...)
}

func setRoot(t *testing.T) *container.Store {
	t.Helper()
	t.Setenv("GOCKER_ROOT", t.TempDir())
	return newStore()
}

func runCLI(args ...string) (code int, stdout, stderr string) {
	var out, errb bytes.Buffer
	code = execute(args, streams{in: strings.NewReader(""), out: &out, err: &errb})
	return code, out.String(), errb.String()
}

func onlyContainer(t *testing.T, store *container.Store) container.Container {
	t.Helper()
	list, err := store.List()
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 1 {
		t.Fatalf("%d containers in store, want 1", len(list))
	}
	return list[0]
}

// fullID pads an ID prefix to 64 hex characters.
func fullID(prefix string) string { return prefix + strings.Repeat("0", 64-len(prefix)) }

// addContainer stores a container with the given name and id prefix, then
// applies mutate to its state.
func addContainer(t *testing.T, store *container.Store, id, name string, created time.Time, args []string, mutate func(*types.ContainerState)) string {
	t.Helper()
	id = fullID(id)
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
	return id
}

func running(st *types.ContainerState) {
	st.Status = types.StatusRunning
	st.Pid = 4242
	st.StartedAt = time.Now().UTC().Add(-time.Minute)
}

func stoppedWith(code int) func(*types.ContainerState) {
	return func(st *types.ContainerState) {
		st.Status = types.StatusStopped
		st.ExitCode = &code
		st.FinishedAt = time.Now().UTC().Add(-time.Minute)
	}
}

func waitFor(t *testing.T, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatal("condition not met in time")
		}
		time.Sleep(2 * time.Millisecond)
	}
}

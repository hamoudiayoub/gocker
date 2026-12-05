package container

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/hamoudiayoub/gocker/internal/paths"
	"github.com/hamoudiayoub/gocker/internal/types"
)

// newTestStore points GOCKER_ROOT at a temp dir and returns a store on
// paths.ContainersDir(), exactly like the CLI does.
func newTestStore(t *testing.T) *Store {
	t.Helper()
	t.Setenv("GOCKER_ROOT", t.TempDir())
	return NewStore(paths.ContainersDir())
}

func testConfig(t *testing.T, id, name string, created time.Time) *types.ContainerConfig {
	t.Helper()
	if id == "" {
		var err error
		if id, err = NewID(); err != nil {
			t.Fatal(err)
		}
	}
	return &types.ContainerConfig{
		ID:          id,
		Name:        name,
		RootfsDir:   "/tmp/rootfs",
		Args:        []string{"/bin/sh", "-c", "echo hi"},
		Hostname:    "box",
		NetworkMode: types.NetworkNone,
		CreatedAt:   created,
	}
}

func mustCreate(t *testing.T, s *Store, cfg *types.ContainerConfig) {
	t.Helper()
	if _, err := s.Create(cfg); err != nil {
		t.Fatalf("Create(%s): %v", cfg.Name, err)
	}
}

func TestNewID(t *testing.T) {
	re := regexp.MustCompile(`^[0-9a-f]{64}$`)
	seen := map[string]bool{}
	for i := 0; i < 100; i++ {
		id, err := NewID()
		if err != nil {
			t.Fatal(err)
		}
		if !re.MatchString(id) {
			t.Fatalf("NewID() = %q, want 64 lowercase hex", id)
		}
		if seen[id] {
			t.Fatalf("duplicate ID %s", id)
		}
		seen[id] = true
	}
}

func TestGenerateName(t *testing.T) {
	re := regexp.MustCompile(`^[a-z]+_[a-z]+$`)
	for i := 0; i < 200; i++ {
		n := GenerateName()
		if !re.MatchString(n) || !ValidName(n) {
			t.Fatalf("GenerateName() = %q", n)
		}
	}
}

func TestValidName(t *testing.T) {
	for _, n := range []string{"a", "web", "Web-1", "my_app.v2", "0abc"} {
		if !ValidName(n) {
			t.Errorf("ValidName(%q) = false, want true", n)
		}
	}
	for _, n := range []string{"", "-a", "_a", ".a", "a b", "a/b", "é", "a:b"} {
		if ValidName(n) {
			t.Errorf("ValidName(%q) = true, want false", n)
		}
	}
}

func TestCreateLoadListDelete(t *testing.T) {
	s := newTestStore(t)
	now := time.Now().UTC().Truncate(time.Second)
	older := testConfig(t, "", "older", now.Add(-time.Minute))
	newer := testConfig(t, "", "newer", now)
	mustCreate(t, s, older)
	st, err := s.Create(newer)
	if err != nil {
		t.Fatal(err)
	}
	if st.Status != types.StatusCreated || st.ID != newer.ID || st.Name != "newer" || !st.CreatedAt.Equal(now) {
		t.Fatalf("Create state = %+v", st)
	}
	if st.ExitCode != nil {
		t.Fatalf("ExitCode = %v, want nil", *st.ExitCode)
	}

	cfg, err := s.LoadConfig(newer.ID)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Name != "newer" || strings.Join(cfg.Args, " ") != "/bin/sh -c echo hi" || cfg.RootfsDir != "/tmp/rootfs" {
		t.Fatalf("LoadConfig = %+v", cfg)
	}
	st2, err := s.LoadState(newer.ID)
	if err != nil {
		t.Fatal(err)
	}
	if st2.Status != types.StatusCreated {
		t.Fatalf("LoadState status = %s", st2.Status)
	}

	list, err := s.List()
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 2 || list[0].Config.Name != "newer" || list[1].Config.Name != "older" {
		t.Fatalf("List order: %+v", names(list))
	}

	if err := s.Delete(newer.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(paths.ContainerDir(newer.ID)); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("container dir still exists: %v", err)
	}
	if _, err := s.LoadState(newer.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("LoadState after Delete: %v, want ErrNotFound", err)
	}
	if err := s.Delete(newer.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("second Delete: %v, want ErrNotFound", err)
	}
	if _, err := s.UpdateState(newer.ID, func(*types.ContainerState) error { return nil }); !errors.Is(err, ErrNotFound) {
		t.Fatalf("UpdateState after Delete: %v, want ErrNotFound", err)
	}
	list, err = s.List()
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 1 || list[0].Config.Name != "older" {
		t.Fatalf("List after Delete: %v", names(list))
	}
	// No tombstone or other leftover in the store directory.
	entries, _ := os.ReadDir(paths.ContainersDir())
	for _, e := range entries {
		if e.Name() != older.ID && e.Name() != ".lock" {
			t.Errorf("unexpected entry %q in store dir", e.Name())
		}
	}
	// The name of a deleted container can be reused.
	mustCreate(t, s, testConfig(t, "", "newer", now))
}

func TestCreateValidation(t *testing.T) {
	s := newTestStore(t)
	if _, err := s.Create(testConfig(t, strings.Repeat("A", 64), "x", time.Now())); err == nil {
		t.Error("uppercase ID accepted")
	}
	if _, err := s.Create(testConfig(t, "abc", "x", time.Now())); err == nil {
		t.Error("short ID accepted")
	}
	if _, err := s.Create(testConfig(t, "", "bad name", time.Now())); err == nil {
		t.Error("invalid name accepted")
	}
	if _, err := s.Create(testConfig(t, "", "", time.Now())); err == nil {
		t.Error("empty name accepted")
	}
	cfg := testConfig(t, "", "dup-id", time.Now())
	mustCreate(t, s, cfg)
	again := *cfg
	again.Name = "other"
	if _, err := s.Create(&again); err == nil {
		t.Error("duplicate ID accepted")
	}
}

func TestNameConflict(t *testing.T) {
	s := newTestStore(t)
	mustCreate(t, s, testConfig(t, "", "web", time.Now()))
	_, err := s.Create(testConfig(t, "", "web", time.Now()))
	if !errors.Is(err, ErrNameInUse) {
		t.Fatalf("Create duplicate name: %v, want ErrNameInUse", err)
	}
	list, _ := s.List()
	if len(list) != 1 {
		t.Fatalf("%d containers after conflict, want 1", len(list))
	}
}

func TestConcurrentCreateSameName(t *testing.T) {
	s := newTestStore(t)
	const n = 20
	var wg sync.WaitGroup
	errs := make([]error, n)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			id, err := NewID()
			if err != nil {
				errs[i] = err
				return
			}
			_, errs[i] = s.Create(&types.ContainerConfig{ID: id, Name: "race", Args: []string{"true"}, CreatedAt: time.Now()})
		}(i)
	}
	wg.Wait()
	ok := 0
	for _, err := range errs {
		switch {
		case err == nil:
			ok++
		case !errors.Is(err, ErrNameInUse):
			t.Errorf("unexpected error: %v", err)
		}
	}
	if ok != 1 {
		t.Fatalf("%d creates succeeded, want exactly 1", ok)
	}
}

func TestResolve(t *testing.T) {
	s := newTestStore(t)
	idA := "abc1" + strings.Repeat("0", 60)
	idB := "abc2" + strings.Repeat("0", 60)
	idC := "fff0" + strings.Repeat("1", 60)
	mustCreate(t, s, testConfig(t, idA, "alpha", time.Now()))
	mustCreate(t, s, testConfig(t, idB, "beta", time.Now()))
	// A container named like the ID prefix of another one: names win over prefixes.
	mustCreate(t, s, testConfig(t, idC, "abc1", time.Now()))

	for _, tc := range []struct {
		ref, want string
		err       error
	}{
		{idA, idA, nil},
		{"alpha", idA, nil},
		{"beta", idB, nil},
		{"abc2", idB, nil},
		{"abc1", idC, nil}, // exact name before prefix
		{"abc10", idA, nil},
		{"fff", idC, nil},
		{"abc", "", ErrAmbiguous},
		{"a", "", ErrAmbiguous},
		{"nope", "", ErrNotFound},
		{"0", "", ErrNotFound},
		{"", "", ErrNotFound},
	} {
		got, err := s.Resolve(tc.ref)
		if tc.err != nil {
			if !errors.Is(err, tc.err) {
				t.Errorf("Resolve(%q) error = %v, want %v", tc.ref, err, tc.err)
			}
			continue
		}
		if err != nil || got != tc.want {
			t.Errorf("Resolve(%q) = %q, %v; want %q", tc.ref, got, err, tc.want)
		}
	}
}

func TestResolveEmptyStore(t *testing.T) {
	s := newTestStore(t)
	if _, err := s.Resolve("x"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Resolve on empty store: %v", err)
	}
	list, err := s.List()
	if err != nil || len(list) != 0 {
		t.Fatalf("List on missing dir = %v, %v", list, err)
	}
}

func TestListSkipsHalfCreated(t *testing.T) {
	s := newTestStore(t)
	mustCreate(t, s, testConfig(t, "", "complete", time.Now()))

	// Directory with config.json only (crash between the two writes).
	half := testConfig(t, "", "half", time.Now())
	dir := paths.ContainerDir(half.ID)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := writeJSONAtomic(dir, "config.json", half); err != nil {
		t.Fatal(err)
	}
	// Empty directory, and unrelated entries.
	empty, _ := NewID()
	os.MkdirAll(paths.ContainerDir(empty), 0o700)
	os.MkdirAll(filepath.Join(paths.ContainersDir(), "not-an-id"), 0o700)
	os.WriteFile(filepath.Join(paths.ContainersDir(), "stray-file"), nil, 0o600)

	list, err := s.List()
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 1 || list[0].Config.Name != "complete" {
		t.Fatalf("List = %v, want [complete]", names(list))
	}
	if _, err := s.Resolve("half"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Resolve(half) = %v, want ErrNotFound", err)
	}
	// The name of a half-created container does not block a new one.
	mustCreate(t, s, testConfig(t, "", "half", time.Now()))
}

func TestUpdateState(t *testing.T) {
	s := newTestStore(t)
	cfg := testConfig(t, "", "upd", time.Now())
	mustCreate(t, s, cfg)

	code := 3
	st, err := s.UpdateState(cfg.ID, func(st *types.ContainerState) error {
		st.Status = types.StatusStopped
		st.ExitCode = &code
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if st.Status != types.StatusStopped || st.ExitCode == nil || *st.ExitCode != 3 {
		t.Fatalf("UpdateState returned %+v", st)
	}
	loaded, err := s.LoadState(cfg.ID)
	if err != nil {
		t.Fatal(err)
	}
	if loaded.Status != types.StatusStopped || *loaded.ExitCode != 3 {
		t.Fatalf("LoadState = %+v", loaded)
	}

	// An error from fn aborts the update.
	boom := errors.New("boom")
	if _, err := s.UpdateState(cfg.ID, func(st *types.ContainerState) error {
		st.Status = types.StatusRunning
		return boom
	}); !errors.Is(err, boom) {
		t.Fatalf("UpdateState error = %v, want boom", err)
	}
	loaded, _ = s.LoadState(cfg.ID)
	if loaded.Status != types.StatusStopped {
		t.Fatalf("state changed despite fn error: %s", loaded.Status)
	}

	if _, err := s.UpdateState("../../etc", func(*types.ContainerState) error { return nil }); err == nil {
		t.Fatal("UpdateState accepted an invalid ID")
	}
}

func TestConcurrentUpdateState(t *testing.T) {
	s := newTestStore(t)
	cfg := testConfig(t, "", "counter", time.Now())
	mustCreate(t, s, cfg)

	const n = 50
	var wg sync.WaitGroup
	errc := make(chan error, n)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := s.UpdateState(cfg.ID, func(st *types.ContainerState) error {
				v := st.Pid
				time.Sleep(time.Millisecond) // widen the race window
				st.Pid = v + 1
				return nil
			})
			if err != nil {
				errc <- err
			}
		}()
	}
	wg.Wait()
	close(errc)
	for err := range errc {
		t.Fatal(err)
	}
	st, err := s.LoadState(cfg.ID)
	if err != nil {
		t.Fatal(err)
	}
	if st.Pid != n {
		t.Fatalf("counter = %d after %d concurrent increments (lost updates)", st.Pid, n)
	}
	assertNoTempFiles(t, paths.ContainerDir(cfg.ID))
}

// TestCreateKilledMidwayLeavesNothing simulates a Create killed before its
// final rename: the hidden directory is invisible to List and Resolve, and
// the next Create removes it.
func TestCreateKilledMidwayLeavesNothing(t *testing.T) {
	s := newTestStore(t)
	cfg := testConfig(t, "", "first", time.Now())
	mustCreate(t, s, cfg)
	leftover := filepath.Join(paths.ContainersDir(), createPrefix+"deadbeef0000-123")
	if err := os.MkdirAll(leftover, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(leftover, configFile), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	list, err := s.List()
	if err != nil || len(list) != 1 {
		t.Fatalf("List = %d containers, %v; want only the complete one", len(list), err)
	}
	mustCreate(t, s, testConfig(t, "", "second", time.Now()))
	if _, err := os.Stat(leftover); !os.IsNotExist(err) {
		t.Errorf("the next Create must remove %s, stat: %v", leftover, err)
	}
}

func TestAtomicWriteLeavesNoTempFiles(t *testing.T) {
	s := newTestStore(t)
	cfg := testConfig(t, "", "atomic", time.Now())
	mustCreate(t, s, cfg)
	for i := 0; i < 20; i++ {
		if _, err := s.UpdateState(cfg.ID, func(st *types.ContainerState) error {
			st.Error = fmt.Sprintf("iteration %d", i)
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	}
	assertNoTempFiles(t, paths.ContainerDir(cfg.ID))

	// A failed write (unencodable value) leaves the target and directory intact.
	dir := paths.ContainerDir(cfg.ID)
	if err := writeJSONAtomic(dir, "state.json", map[string]any{"bad": make(chan int)}); err == nil {
		t.Fatal("writeJSONAtomic encoded a channel")
	}
	assertNoTempFiles(t, dir)
	st, err := s.LoadState(cfg.ID)
	if err != nil || st.Error != "iteration 19" {
		t.Fatalf("state after failed write = %+v, %v", st, err)
	}
	if _, err := os.Stat(paths.ContainerState(cfg.ID)); err != nil {
		t.Fatal(err)
	}
}

func assertNoTempFiles(t *testing.T, dir string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]bool{"config.json": true, "state.json": true, "lock": true}
	for _, e := range entries {
		if !want[e.Name()] {
			t.Errorf("unexpected file %q in %s", e.Name(), dir)
		}
	}
}

func names(list []Container) []string {
	var out []string
	for _, c := range list {
		out = append(out, c.Config.Name)
	}
	return out
}

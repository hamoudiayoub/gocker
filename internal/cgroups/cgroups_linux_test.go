//go:build linux

package cgroups

import (
	"bytes"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/hamoudiayoub/gocker/internal/types"
)

// fakeFS is a fake cgroupfs in a temp dir: control files are plain files.
// parent stands for /sys/fs/cgroup and the manager's root for
// /sys/fs/cgroup/gocker. Its hooks imitate what the kernel does on mkdir,
// rmdir and kill.
type fakeFS struct {
	t      *testing.T
	parent string
	m      *Manager
	// omit lists control files that new container cgroups lack.
	omit map[string]bool

	mu     sync.Mutex
	rmdirs []string
	killed []int
	perms  []os.FileMode
}

const testID = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

func newFake(t *testing.T) *fakeFS {
	t.Helper()
	f := &fakeFS{t: t, parent: t.TempDir(), omit: map[string]bool{}}
	writeTestFile(t, filepath.Join(f.parent, "cgroup.controllers"), "cpuset cpu io memory hugetlb pids rdma misc\n")
	writeTestFile(t, filepath.Join(f.parent, "cgroup.subtree_control"), "\n")
	f.m = New(filepath.Join(f.parent, "gocker"))
	f.m.mkdir = f.mkdir
	f.m.rmdir = f.rmdir
	f.m.kill = func(pid int) error {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.killed = append(f.killed, pid)
		return nil
	}
	f.m.waitTimeout = 2 * time.Second
	f.m.rmdirTimeout = 200 * time.Millisecond
	return f
}

// mkdir creates a cgroup directory with the control files the kernel would
// put in it.
func (f *fakeFS) mkdir(path string, perm os.FileMode) error {
	if err := os.Mkdir(path, perm); err != nil {
		return err
	}
	f.mu.Lock()
	f.perms = append(f.perms, perm)
	f.mu.Unlock()
	files := map[string]string{
		"cgroup.controllers":     "",
		"cgroup.subtree_control": "",
		"cgroup.procs":           "",
		"cgroup.events":          "populated 0\nfrozen 0\n",
	}
	if path == f.m.Root() {
		files["cgroup.controllers"] = "cpu memory pids\n"
	} else {
		for name, content := range map[string]string{
			"cgroup.kill":     "",
			"memory.max":      "",
			"memory.swap.max": "",
			"cpu.max":         "",
			"pids.max":        "",
			"memory.current":  "0\n",
			"memory.events":   "low 0\nhigh 0\nmax 0\noom 0\noom_kill 0\noom_group_kill 0\n",
			"cpu.stat":        "usage_usec 0\nuser_usec 0\nsystem_usec 0\n",
			"pids.current":    "0\n",
		} {
			files[name] = content
		}
	}
	for name, content := range files {
		if f.omit[name] {
			continue
		}
		if err := os.WriteFile(filepath.Join(path, name), []byte(content), 0o644); err != nil {
			return err
		}
	}
	return nil
}

// rmdir removes a cgroup like the kernel: EBUSY while it has child cgroups
// or processes.
func (f *fakeFS) rmdir(path string) error {
	f.mu.Lock()
	f.rmdirs = append(f.rmdirs, path)
	f.mu.Unlock()
	entries, err := os.ReadDir(path)
	if err != nil {
		return unwrapPath(err)
	}
	for _, e := range entries {
		if e.IsDir() {
			return unix.EBUSY
		}
	}
	if procs, _ := os.ReadFile(filepath.Join(path, "cgroup.procs")); len(bytes.TrimSpace(procs)) > 0 {
		return unix.EBUSY
	}
	return os.RemoveAll(path)
}

func (f *fakeFS) rmdirCalls() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.rmdirs)
}

// create runs Setup and Create, failing the test on error.
func (f *fakeFS) create(id string, r types.Resources) string {
	f.t.Helper()
	if err := f.m.Setup(); err != nil {
		f.t.Fatal(err)
	}
	if err := f.m.Create(id, r); err != nil {
		f.t.Fatal(err)
	}
	return f.m.Path(id)
}

func writeTestFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

// replaceTestFile writes path atomically, for files polled concurrently.
func replaceTestFile(path, content string) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, []byte(content), 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func readTestFile(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func wantErr(t *testing.T, err error, substrs ...string) {
	t.Helper()
	if err == nil {
		t.Fatalf("want an error containing %q, got nil", substrs)
	}
	for _, s := range substrs {
		if !strings.Contains(err.Error(), s) {
			t.Errorf("error %q does not contain %q", err, s)
		}
	}
}

func TestSetupEnablesControllers(t *testing.T) {
	f := newFake(t)
	if err := f.m.Setup(); err != nil {
		t.Fatal(err)
	}
	if got := readTestFile(t, filepath.Join(f.parent, "cgroup.subtree_control")); got != "+cpu +memory +pids" {
		t.Errorf("parent cgroup.subtree_control = %q", got)
	}
	if got := readTestFile(t, filepath.Join(f.m.Root(), "cgroup.subtree_control")); got != "+cpu +memory +pids" {
		t.Errorf("root cgroup.subtree_control = %q", got)
	}
	if !slices.Equal(f.perms, []os.FileMode{0o755}) {
		t.Errorf("mkdir modes = %v, want [0755]", f.perms)
	}

	// Idempotent: everything already enabled, nothing is written again.
	writeTestFile(t, filepath.Join(f.parent, "cgroup.subtree_control"), "cpuset cpu io memory pids\n")
	writeTestFile(t, filepath.Join(f.m.Root(), "cgroup.subtree_control"), "cpu memory pids\n")
	if err := f.m.Setup(); err != nil {
		t.Fatal(err)
	}
	if got := readTestFile(t, filepath.Join(f.parent, "cgroup.subtree_control")); got != "cpuset cpu io memory pids\n" {
		t.Errorf("second Setup rewrote the parent cgroup.subtree_control: %q", got)
	}
	if got := readTestFile(t, filepath.Join(f.m.Root(), "cgroup.subtree_control")); got != "cpu memory pids\n" {
		t.Errorf("second Setup rewrote the root cgroup.subtree_control: %q", got)
	}
	if len(f.perms) != 1 {
		t.Errorf("second Setup: mkdir succeeded again")
	}
}

func TestSetupAddsOnlyMissingControllers(t *testing.T) {
	f := newFake(t)
	writeTestFile(t, filepath.Join(f.parent, "cgroup.subtree_control"), "io memory\n")
	if err := f.m.Setup(); err != nil {
		t.Fatal(err)
	}
	if got := readTestFile(t, filepath.Join(f.parent, "cgroup.subtree_control")); got != "+cpu +pids" {
		t.Errorf("parent cgroup.subtree_control = %q, want +cpu +pids", got)
	}
}

func TestSetupErrors(t *testing.T) {
	t.Run("controller missing in parent", func(t *testing.T) {
		f := newFake(t)
		writeTestFile(t, filepath.Join(f.parent, "cgroup.controllers"), "cpu io pids\n")
		wantErr(t, f.m.Setup(), "controller memory not available", "is this cgroup v2?")
		if _, err := os.Stat(f.m.Root()); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("root created despite the error: %v", err)
		}
	})
	t.Run("not cgroup v2", func(t *testing.T) {
		f := newFake(t)
		if err := os.Remove(filepath.Join(f.parent, "cgroup.controllers")); err != nil {
			t.Fatal(err)
		}
		wantErr(t, f.m.Setup(), "cgroup.controllers", "cgroup v2")
	})
	t.Run("controller missing in root", func(t *testing.T) {
		f := newFake(t)
		if err := f.m.Setup(); err != nil {
			t.Fatal(err)
		}
		writeTestFile(t, filepath.Join(f.m.Root(), "cgroup.controllers"), "cpu memory\n")
		writeTestFile(t, filepath.Join(f.m.Root(), "cgroup.subtree_control"), "\n")
		wantErr(t, f.m.Setup(), "controller pids not available")
	})
}

func TestCreateWritesLimits(t *testing.T) {
	const untouched = ""
	tests := []struct {
		name string
		r    types.Resources
		want map[string]string
	}{
		{"unlimited", types.Resources{}, map[string]string{
			"memory.max": "max", "memory.swap.max": untouched, "cpu.max": "max 100000", "pids.max": "max",
		}},
		{"memory", types.Resources{MemoryBytes: 64 << 20}, map[string]string{
			"memory.max": "67108864", "memory.swap.max": "0", "cpu.max": "max 100000", "pids.max": "max",
		}},
		{"half a cpu", types.Resources{NanoCPUs: 500000000}, map[string]string{
			"memory.max": "max", "memory.swap.max": untouched, "cpu.max": "50000 100000", "pids.max": "max",
		}},
		{"two cpus", types.Resources{NanoCPUs: 2000000000}, map[string]string{"cpu.max": "200000 100000"}},
		{"1.5 cpus", types.Resources{NanoCPUs: 1500000000}, map[string]string{"cpu.max": "150000 100000"}},
		{"minimum quota", types.Resources{NanoCPUs: 1000000}, map[string]string{"cpu.max": "1000 100000"}},
		{"one nano-cpu", types.Resources{NanoCPUs: 1}, map[string]string{"cpu.max": "1000 100000"}},
		{"pids", types.Resources{PidsLimit: 20}, map[string]string{
			"memory.max": "max", "memory.swap.max": untouched, "cpu.max": "max 100000", "pids.max": "20",
		}},
		{"everything", types.Resources{MemoryBytes: 48 << 20, NanoCPUs: 250000000, PidsLimit: 30}, map[string]string{
			"memory.max": "50331648", "memory.swap.max": "0", "cpu.max": "25000 100000", "pids.max": "30",
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newFake(t)
			dir := f.create(testID, tt.r)
			if dir != filepath.Join(f.m.Root(), testID) {
				t.Errorf("Path = %q", dir)
			}
			for name, want := range tt.want {
				if got := readTestFile(t, filepath.Join(dir, name)); got != want {
					t.Errorf("%s = %q, want %q", name, got, want)
				}
			}
		})
	}
}

func TestCreateWithoutSwapAccounting(t *testing.T) {
	f := newFake(t)
	f.omit["memory.swap.max"] = true
	dir := f.create(testID, types.Resources{MemoryBytes: 32 << 20})
	if got := readTestFile(t, filepath.Join(dir, "memory.max")); got != "33554432" {
		t.Errorf("memory.max = %q", got)
	}
}

func TestCreateFailureRemovesCgroup(t *testing.T) {
	f := newFake(t)
	f.omit["pids.max"] = true // pids controller not enabled
	if err := f.m.Setup(); err != nil {
		t.Fatal(err)
	}
	err := f.m.Create(testID, types.Resources{PidsLimit: 10})
	wantErr(t, err, "pids.max", "pids controller")
	if !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("error %v does not match fs.ErrNotExist", err)
	}
	if _, err := os.Stat(f.m.Path(testID)); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("half-created cgroup left behind: %v", err)
	}
	if got := f.rmdirCalls(); !slices.Equal(got, []string{f.m.Path(testID)}) {
		t.Errorf("rmdir calls = %q", got)
	}
}

func TestCreateRejects(t *testing.T) {
	f := newFake(t)
	if err := f.m.Setup(); err != nil {
		t.Fatal(err)
	}
	for _, r := range []types.Resources{{MemoryBytes: -1}, {NanoCPUs: -1}, {PidsLimit: -1}} {
		wantErr(t, f.m.Create(testID, r), "negative limit")
	}
	for _, id := range []string{"", ".", "..", "a/b", "../x", "a\x00b"} {
		wantErr(t, f.m.Create(id, types.Resources{}), "invalid container id")
	}
	entries, err := os.ReadDir(f.m.Root())
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if e.IsDir() {
			t.Errorf("cgroup %s created despite the error", e.Name())
		}
	}

	// An existing cgroup is not reused.
	dir := f.create(testID, types.Resources{PidsLimit: 5})
	err = f.m.Create(testID, types.Resources{PidsLimit: 7})
	if !errors.Is(err, fs.ErrExist) {
		t.Errorf("Create of an existing cgroup: %v, want fs.ErrExist", err)
	}
	if got := readTestFile(t, filepath.Join(dir, "pids.max")); got != "5" {
		t.Errorf("existing cgroup modified: pids.max = %q", got)
	}
}

func TestOpen(t *testing.T) {
	f := newFake(t)
	dir := f.create(testID, types.Resources{})
	h, err := f.m.Open(testID)
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	if h.Name() != dir {
		t.Errorf("Name() = %q, want %q", h.Name(), dir)
	}
	st, err := h.Stat()
	if err != nil || !st.IsDir() {
		t.Errorf("Stat: %v, %v; want a directory", st, err)
	}
	flags, err := unix.FcntlInt(h.Fd(), unix.F_GETFD, 0)
	if err != nil || flags&unix.FD_CLOEXEC == 0 {
		t.Errorf("F_GETFD = %#x, %v; want FD_CLOEXEC", flags, err)
	}
	if fl, err := unix.FcntlInt(h.Fd(), unix.F_GETFL, 0); err != nil || fl&unix.O_ACCMODE != unix.O_RDONLY {
		t.Errorf("F_GETFL = %#x, %v; want O_RDONLY", fl, err)
	}

	if _, err := f.m.Open("missing"); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("Open(missing) = %v, want fs.ErrNotExist", err)
	}
	writeTestFile(t, filepath.Join(f.m.Root(), "plainfile"), "")
	if _, err := f.m.Open("plainfile"); !errors.Is(err, unix.ENOTDIR) {
		t.Errorf("Open(plainfile) = %v, want ENOTDIR", err)
	}
	if _, err := f.m.Open(".."); err == nil {
		t.Error("Open(..) succeeded")
	}
}

func TestStats(t *testing.T) {
	f := newFake(t)
	dir := f.create(testID, types.Resources{MemoryBytes: 64 << 20})
	writeTestFile(t, filepath.Join(dir, "memory.current"), "12345678\n")
	writeTestFile(t, filepath.Join(dir, "cpu.stat"),
		"usage_usec 4242\nuser_usec 4000\nsystem_usec 242\nnr_periods 7\nnr_throttled 3\nthrottled_usec 99\n")
	writeTestFile(t, filepath.Join(dir, "pids.current"), "3\n")
	writeTestFile(t, filepath.Join(dir, "memory.events"), "low 0\nhigh 0\nmax 12\noom 2\noom_kill 1\noom_group_kill 0\n")

	s, err := f.m.Stats(testID)
	if err != nil {
		t.Fatal(err)
	}
	want := types.Stats{MemoryCurrent: 12345678, MemoryMax: 64 << 20, CPUUsageUsec: 4242, PidsCurrent: 3, OOMKills: 1}
	if *s != want {
		t.Errorf("Stats = %+v, want %+v", *s, want)
	}

	writeTestFile(t, filepath.Join(dir, "memory.max"), "max\n")
	if s, err = f.m.Stats(testID); err != nil || s.MemoryMax != 0 {
		t.Errorf("memory.max max: Stats = %+v, %v; want MemoryMax 0", s, err)
	}

	// A missing file (controller not enabled) reads as 0.
	if err := os.Remove(filepath.Join(dir, "pids.current")); err != nil {
		t.Fatal(err)
	}
	if s, err = f.m.Stats(testID); err != nil || s.PidsCurrent != 0 || s.CPUUsageUsec != 4242 {
		t.Errorf("without pids.current: Stats = %+v, %v", s, err)
	}

	writeTestFile(t, filepath.Join(dir, "memory.current"), "lots\n")
	wantErr(t, func() error { _, err := f.m.Stats(testID); return err }(), "memory.current")
	writeTestFile(t, filepath.Join(dir, "memory.current"), "1\n")
	writeTestFile(t, filepath.Join(dir, "memory.events"), "oom_kill x\n")
	wantErr(t, func() error { _, err := f.m.Stats(testID); return err }(), "memory.events", "oom_kill")

	if _, err := f.m.Stats("missing"); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("Stats(missing) = %v, want fs.ErrNotExist", err)
	}
}

func TestKillWritesCgroupKill(t *testing.T) {
	f := newFake(t)
	dir := f.create(testID, types.Resources{})
	writeTestFile(t, filepath.Join(dir, "cgroup.procs"), "101\n")
	if err := f.m.Kill(testID); err != nil {
		t.Fatal(err)
	}
	if got := readTestFile(t, filepath.Join(dir, "cgroup.kill")); got != "1" {
		t.Errorf("cgroup.kill = %q, want 1", got)
	}
	if len(f.killed) != 0 {
		t.Errorf("killed one by one %v despite cgroup.kill", f.killed)
	}
}

func TestKillAndDestroyMissingCgroup(t *testing.T) {
	f := newFake(t)
	if err := f.m.Setup(); err != nil {
		t.Fatal(err)
	}
	if err := f.m.Kill("missing"); err != nil {
		t.Errorf("Kill(missing) = %v", err)
	}
	if err := f.m.Destroy("missing"); err != nil {
		t.Errorf("Destroy(missing) = %v", err)
	}
	// Even without the parent.
	m := New(filepath.Join(t.TempDir(), "nope"))
	if err := m.Destroy(testID); err != nil {
		t.Errorf("Destroy without parent = %v", err)
	}
	if len(f.rmdirCalls()) != 0 {
		t.Errorf("rmdir called: %q", f.rmdirCalls())
	}
}

// exitOnKill makes the kill hook remove the PID from every cgroup.procs below
// dir, as if the process died; pids in errs get that error instead of nil.
func (f *fakeFS) exitOnKill(dir string, errs map[int]error) {
	f.m.kill = func(pid int) error {
		f.mu.Lock()
		f.killed = append(f.killed, pid)
		f.mu.Unlock()
		err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
			if err != nil || d.Name() != "cgroup.procs" {
				return err
			}
			data, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			var keep []string
			for _, l := range strings.Fields(string(data)) {
				if l != strconv.Itoa(pid) {
					keep = append(keep, l+"\n")
				}
			}
			return os.WriteFile(p, []byte(strings.Join(keep, "")), 0o644)
		})
		if err != nil {
			f.t.Error(err)
		}
		return errs[pid]
	}
}

// addChild creates a child cgroup below dir with the given processes.
func (f *fakeFS) addChild(dir, name, procs string) string {
	f.t.Helper()
	sub := filepath.Join(dir, name)
	if err := f.mkdir(sub, 0o755); err != nil {
		f.t.Fatal(err)
	}
	writeTestFile(f.t, filepath.Join(sub, "cgroup.procs"), procs)
	return sub
}

func TestKillOneByOneWithoutCgroupKill(t *testing.T) {
	f := newFake(t)
	f.omit["cgroup.kill"] = true // kernel < 5.14
	dir := f.create(testID, types.Resources{})
	writeTestFile(t, filepath.Join(dir, "cgroup.procs"), "101\n102\n")
	f.addChild(dir, "sub", "103\n")
	f.exitOnKill(dir, map[int]error{102: unix.ESRCH}) // 102 died on its own
	if err := f.m.Kill(testID); err != nil {
		t.Fatal(err)
	}
	got := slices.Clone(f.killed)
	slices.Sort(got)
	if !slices.Equal(got, []int{101, 102, 103}) {
		t.Errorf("killed %v, want [101 102 103]", got)
	}
	if _, err := os.Stat(filepath.Join(dir, "cgroup.kill")); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("cgroup.kill was created: %v", err)
	}
}

func TestKillOneByOneErrors(t *testing.T) {
	t.Run("process survives", func(t *testing.T) {
		f := newFake(t)
		f.omit["cgroup.kill"] = true
		dir := f.create(testID, types.Resources{})
		writeTestFile(t, filepath.Join(dir, "cgroup.procs"), "101\n")
		f.m.waitTimeout = 50 * time.Millisecond
		wantErr(t, f.m.Kill(testID), "still there after SIGKILL")
		if len(f.killed) < 2 {
			t.Errorf("killed %v: want several attempts", f.killed)
		}
	})
	t.Run("kill fails", func(t *testing.T) {
		f := newFake(t)
		f.omit["cgroup.kill"] = true
		dir := f.create(testID, types.Resources{})
		writeTestFile(t, filepath.Join(dir, "cgroup.procs"), "101\n")
		f.exitOnKill(dir, map[int]error{101: unix.EPERM})
		wantErr(t, f.m.Kill(testID), "kill 101", "operation not permitted")
	})
}

func TestDestroy(t *testing.T) {
	f := newFake(t)
	dir := f.create(testID, types.Resources{MemoryBytes: 64 << 20})
	writeTestFile(t, filepath.Join(dir, "cgroup.procs"), "101\n")
	writeTestFile(t, filepath.Join(dir, "cgroup.events"), "populated 1\nfrozen 0\n")

	// The "kernel": once cgroup.kill says 1, the processes die a bit later.
	done := make(chan struct{})
	go func() {
		defer close(done)
		deadline := time.Now().Add(5 * time.Second)
		for time.Now().Before(deadline) {
			if data, _ := os.ReadFile(filepath.Join(dir, "cgroup.kill")); string(data) == "1" {
				time.Sleep(30 * time.Millisecond)
				if err := replaceTestFile(filepath.Join(dir, "cgroup.procs"), ""); err != nil {
					t.Error(err)
				}
				if err := replaceTestFile(filepath.Join(dir, "cgroup.events"), "populated 0\nfrozen 0\n"); err != nil {
					t.Error(err)
				}
				return
			}
			time.Sleep(time.Millisecond)
		}
		t.Error("cgroup.kill never written")
	}()

	// The first rmdir reports EBUSY, like a cgroup still being torn down.
	busy := true
	f.m.rmdir = func(path string) error {
		if busy {
			busy = false
			f.mu.Lock()
			f.rmdirs = append(f.rmdirs, path)
			f.mu.Unlock()
			return unix.EBUSY
		}
		return f.rmdir(path)
	}

	start := time.Now()
	if err := f.m.Destroy(testID); err != nil {
		t.Fatal(err)
	}
	<-done
	if elapsed := time.Since(start); elapsed < 30*time.Millisecond {
		t.Errorf("Destroy returned after %v, before the cgroup was empty", elapsed)
	}
	if _, err := os.Stat(dir); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("cgroup still there: %v", err)
	}
	if got := f.rmdirCalls(); !slices.Equal(got, []string{dir, dir}) {
		t.Errorf("rmdir calls = %q, want two on %s", got, dir)
	}

	// Idempotent.
	if err := f.m.Destroy(testID); err != nil {
		t.Errorf("second Destroy = %v", err)
	}
	if got := f.rmdirCalls(); len(got) != 2 {
		t.Errorf("second Destroy called rmdir: %q", got)
	}
}

func TestDestroyRemovesChildCgroups(t *testing.T) {
	f := newFake(t)
	dir := f.create(testID, types.Resources{})
	sub := f.addChild(dir, "sub", "")
	deeper := f.addChild(sub, "deeper", "")
	other := f.addChild(dir, "other", "")
	if err := f.m.Destroy(testID); err != nil {
		t.Fatal(err)
	}
	got := f.rmdirCalls()
	if len(got) != 4 || got[3] != dir || slices.Index(got, deeper) > slices.Index(got, sub) ||
		!slices.Contains(got, other) || !slices.Contains(got, deeper) {
		t.Errorf("rmdir calls = %q: want children first, deepest first", got)
	}
	if _, err := os.Stat(dir); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("cgroup still there: %v", err)
	}
}

func TestDestroyWithoutCgroupKill(t *testing.T) {
	f := newFake(t)
	f.omit["cgroup.kill"] = true
	dir := f.create(testID, types.Resources{})
	writeTestFile(t, filepath.Join(dir, "cgroup.procs"), "101\n102\n")
	f.exitOnKill(dir, nil)
	if err := f.m.Destroy(testID); err != nil {
		t.Fatal(err)
	}
	if got := slices.Sorted(slices.Values(f.killed)); !slices.Equal(got, []int{101, 102}) {
		t.Errorf("killed %v", got)
	}
	if _, err := os.Stat(dir); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("cgroup still there: %v", err)
	}
}

func TestDestroyErrors(t *testing.T) {
	t.Run("never empty", func(t *testing.T) {
		f := newFake(t)
		dir := f.create(testID, types.Resources{})
		writeTestFile(t, filepath.Join(dir, "cgroup.events"), "populated 1\nfrozen 0\n")
		f.m.waitTimeout = 50 * time.Millisecond
		wantErr(t, f.m.Destroy(testID), "still has processes")
		if len(f.rmdirCalls()) != 0 {
			t.Errorf("rmdir called on a populated cgroup")
		}
		if _, err := os.Stat(dir); err != nil {
			t.Errorf("cgroup removed: %v", err)
		}
	})
	t.Run("always busy", func(t *testing.T) {
		f := newFake(t)
		f.create(testID, types.Resources{})
		calls := 0
		f.m.rmdir = func(string) error { calls++; return unix.EBUSY }
		f.m.rmdirTimeout = 30 * time.Millisecond
		wantErr(t, f.m.Destroy(testID), "remove", "device or resource busy")
		if calls < 2 {
			t.Errorf("rmdir tried %d time(s), want retries", calls)
		}
	})
	t.Run("rmdir fails", func(t *testing.T) {
		f := newFake(t)
		f.create(testID, types.Resources{})
		calls := 0
		f.m.rmdir = func(string) error { calls++; return unix.EACCES }
		wantErr(t, f.m.Destroy(testID), "permission denied")
		if calls != 1 {
			t.Errorf("rmdir tried %d times on EACCES, want 1", calls)
		}
	})
	t.Run("bad cgroup.events", func(t *testing.T) {
		f := newFake(t)
		dir := f.create(testID, types.Resources{})
		writeTestFile(t, filepath.Join(dir, "cgroup.events"), "frozen 0\n")
		wantErr(t, f.m.Destroy(testID), "populated")
	})
}

func TestInvalidIDs(t *testing.T) {
	f := newFake(t)
	f.create(testID, types.Resources{})
	for _, id := range []string{"", ".", "..", "a/b", "../gocker"} {
		wantErr(t, f.m.Destroy(id), "invalid container id")
		wantErr(t, f.m.Kill(id), "invalid container id")
		_, err := f.m.Stats(id)
		wantErr(t, err, "invalid container id")
		_, err = f.m.Open(id)
		wantErr(t, err, "invalid container id")
	}
	if got := readTestFile(t, filepath.Join(f.m.Root(), "cgroup.subtree_control")); got != "+cpu +memory +pids" {
		t.Errorf("root modified: %q", got)
	}
	if _, err := os.Stat(filepath.Join(f.m.Root(), "cgroup.kill")); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("cgroup.kill written in the parent: %v", err)
	}
	if len(f.rmdirCalls()) != 0 {
		t.Errorf("rmdir called: %q", f.rmdirCalls())
	}
}

//go:build linux

package cgroups

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"github.com/hamoudiayoub/gocker/internal/types"
)

// controllers are enabled for the children of the parent cgroup.
var controllers = []string{"cpu", "memory", "pids"}

const (
	defaultWaitTimeout  = 10 * time.Second
	defaultRmdirTimeout = time.Second
	maxPollDelay        = 20 * time.Millisecond
)

func (m *Manager) setup() error {
	if err := enableControllers(filepath.Dir(m.root)); err != nil {
		return err
	}
	if err := m.doMkdir(m.root); err != nil && !errors.Is(err, fs.ErrExist) {
		return fmt.Errorf("cgroups: create %s: %w", m.root, unwrapPath(err))
	}
	return enableControllers(m.root)
}

// enableControllers makes sure the children of dir get every controller:
// the missing ones are written to dir/cgroup.subtree_control at once.
func enableControllers(dir string) error {
	availFile := filepath.Join(dir, "cgroup.controllers")
	avail, err := readFields(availFile)
	if err != nil {
		return fmt.Errorf("cgroups: read %s: %w: is this cgroup v2 (unified hierarchy at /sys/fs/cgroup)?",
			availFile, unwrapPath(err))
	}
	ctlFile := filepath.Join(dir, "cgroup.subtree_control")
	enabled, err := readFields(ctlFile)
	if err != nil {
		return fmt.Errorf("cgroups: read %s: %w", ctlFile, unwrapPath(err))
	}
	var add []string
	for _, c := range controllers {
		if !avail[c] {
			return fmt.Errorf("cgroups: controller %s not available in %s: is this cgroup v2?", c, availFile)
		}
		if !enabled[c] {
			add = append(add, "+"+c)
		}
	}
	if len(add) == 0 {
		return nil
	}
	return writeFile(ctlFile, strings.Join(add, " "))
}

// readFields returns the space-separated words of a file as a set, without
// a leading "+".
func readFields(path string) (map[string]bool, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	set := make(map[string]bool)
	for _, f := range strings.Fields(string(data)) {
		set[strings.TrimPrefix(f, "+")] = true
	}
	return set, nil
}

func (m *Manager) create(id string, r types.Resources) error {
	if err := checkID(id); err != nil {
		return err
	}
	if r.MemoryBytes < 0 || r.NanoCPUs < 0 || r.PidsLimit < 0 {
		return fmt.Errorf("cgroups: create %s: negative limit in %+v", id, r)
	}
	dir := m.Path(id)
	if err := m.doMkdir(dir); err != nil {
		return fmt.Errorf("cgroups: create %s: %w", dir, unwrapPath(err))
	}
	if err := writeLimits(dir, r); err != nil {
		if rerr := m.doRmdir(dir); rerr != nil && !errors.Is(rerr, fs.ErrNotExist) {
			err = errors.Join(err, fmt.Errorf("cgroups: remove %s: %w", dir, rerr))
		}
		return err
	}
	return nil
}

// writeLimits writes the control files of a new cgroup.
func writeLimits(dir string, r types.Resources) error {
	mem := "max"
	if r.MemoryBytes > 0 {
		mem = strconv.FormatInt(r.MemoryBytes, 10)
	}
	if err := writeLimit(dir, "memory.max", mem); err != nil {
		return err
	}
	if r.MemoryBytes > 0 {
		// Without swap the limit OOM-kills instead of pushing the container
		// to swap. The file is missing when swap accounting is off.
		err := writeFile(filepath.Join(dir, "memory.swap.max"), "0")
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
	}
	cpu := fmt.Sprintf("max %d", cpuPeriod)
	if r.NanoCPUs > 0 {
		cpu = fmt.Sprintf("%d %d", cpuQuota(r.NanoCPUs), cpuPeriod)
	}
	if err := writeLimit(dir, "cpu.max", cpu); err != nil {
		return err
	}
	pids := "max"
	if r.PidsLimit > 0 {
		pids = strconv.FormatInt(r.PidsLimit, 10)
	}
	return writeLimit(dir, "pids.max", pids)
}

// cpuQuota converts nano-CPUs into a cpu.max quota for cpuPeriod:
// nano*100000/1e9, at least minCPUQuota.
func cpuQuota(nano int64) int64 {
	return max(nano/(1e9/cpuPeriod), minCPUQuota)
}

// writeLimit writes a limit file, explaining a missing one.
func writeLimit(dir, name, val string) error {
	err := writeFile(filepath.Join(dir, name), val)
	if errors.Is(err, fs.ErrNotExist) {
		ctrl, _, _ := strings.Cut(name, ".")
		return fmt.Errorf("%w (is the %s controller enabled in %s? run Setup)",
			err, ctrl, filepath.Join(filepath.Dir(dir), "cgroup.subtree_control"))
	}
	return err
}

func (m *Manager) open(id string) (*os.File, error) {
	if err := checkID(id); err != nil {
		return nil, err
	}
	dir := m.Path(id)
	for {
		fd, err := unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
		if err == unix.EINTR {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("cgroups: open %s: %w", dir, err)
		}
		return os.NewFile(uintptr(fd), dir), nil
	}
}

func (m *Manager) stats(id string) (*types.Stats, error) {
	if err := checkID(id); err != nil {
		return nil, err
	}
	dir := m.Path(id)
	if _, err := os.Stat(dir); err != nil {
		return nil, fmt.Errorf("cgroups: stats %s: %w", id, err)
	}
	var s types.Stats
	var err error
	if s.MemoryCurrent, err = readInt(dir, "memory.current"); err != nil {
		return nil, err
	}
	if s.MemoryMax, err = readInt(dir, "memory.max"); err != nil {
		return nil, err
	}
	if s.CPUUsageUsec, err = readKey(dir, "cpu.stat", "usage_usec"); err != nil {
		return nil, err
	}
	if s.PidsCurrent, err = readInt(dir, "pids.current"); err != nil {
		return nil, err
	}
	if s.OOMKills, err = readKey(dir, "memory.events", "oom_kill"); err != nil {
		return nil, err
	}
	return &s, nil
}

// readControl returns the trimmed content of dir/name, and "" (no error)
// when the file does not exist.
func readControl(dir, name string) (string, error) {
	data, err := os.ReadFile(filepath.Join(dir, name))
	if errors.Is(err, fs.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("cgroups: read %s: %w", filepath.Join(dir, name), unwrapPath(err))
	}
	return strings.TrimSpace(string(data)), nil
}

// readInt reads a single-value file; "max" (and a missing file) is 0.
func readInt(dir, name string) (int64, error) {
	v, err := readControl(dir, name)
	if err != nil || v == "" || v == "max" {
		return 0, err
	}
	n, err := strconv.ParseInt(v, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("cgroups: parse %s: %w", filepath.Join(dir, name), err)
	}
	return n, nil
}

// readKey reads the value of key in a flat keyed file ("key value" lines);
// a missing file or key is 0.
func readKey(dir, name, key string) (int64, error) {
	v, err := readControl(dir, name)
	if err != nil {
		return 0, err
	}
	n, _, err := parseKey(v, key)
	if err != nil {
		return 0, fmt.Errorf("cgroups: parse %s: %w", filepath.Join(dir, name), err)
	}
	return n, nil
}

// parseKey finds "key value" in a flat keyed file.
func parseKey(content, key string) (n int64, found bool, err error) {
	for _, line := range strings.Split(content, "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(line), " ")
		if !ok || k != key {
			continue
		}
		n, err := strconv.ParseInt(strings.TrimSpace(v), 10, 64)
		if err != nil {
			return 0, false, fmt.Errorf("%s: %w", key, err)
		}
		return n, true, nil
	}
	return 0, false, nil
}

func (m *Manager) killCgroup(id string) error {
	if err := checkID(id); err != nil {
		return err
	}
	dir := m.Path(id)
	err := writeFile(filepath.Join(dir, "cgroup.kill"), "1")
	if err == nil || !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	if !exists(dir) {
		return nil
	}
	return m.killEach(dir) // kernel older than 5.14: no cgroup.kill
}

// killEach sends SIGKILL to every process of dir and its child cgroups until
// none is left.
func (m *Manager) killEach(dir string) error {
	deadline := time.Now().Add(m.waitTimeoutOrDefault())
	delay := time.Millisecond
	for {
		pids, err := procsTree(dir)
		if errors.Is(err, fs.ErrNotExist) {
			return nil // removed meanwhile
		}
		if err != nil {
			return err
		}
		if len(pids) == 0 {
			return nil
		}
		for _, pid := range pids {
			if err := m.doKill(pid); err != nil && !errors.Is(err, unix.ESRCH) {
				return fmt.Errorf("cgroups: kill %d of %s: %w", pid, dir, err)
			}
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("cgroups: kill %s: %d process(es) still there after SIGKILL", dir, len(pids))
		}
		time.Sleep(delay)
		delay = min(2*delay, maxPollDelay)
	}
}

// procsTree returns the PIDs of cgroup.procs in dir and its child cgroups.
// An error matching fs.ErrNotExist means dir itself is gone.
func procsTree(dir string) ([]int, error) {
	file := filepath.Join(dir, "cgroup.procs")
	data, err := os.ReadFile(file)
	if err != nil {
		return nil, fmt.Errorf("cgroups: read %s: %w", file, unwrapPath(err))
	}
	var pids []int
	for _, f := range bytes.Fields(data) {
		pid, err := strconv.Atoi(string(f))
		if err != nil {
			return nil, fmt.Errorf("cgroups: parse %s: %w", file, err)
		}
		pids = append(pids, pid)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("cgroups: read %s: %w", dir, unwrapPath(err))
	}
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		sub, err := procsTree(filepath.Join(dir, e.Name()))
		if errors.Is(err, fs.ErrNotExist) {
			continue // child cgroup removed meanwhile
		}
		if err != nil {
			return nil, err
		}
		pids = append(pids, sub...)
	}
	return pids, nil
}

func (m *Manager) destroy(id string) error {
	if err := checkID(id); err != nil {
		return err
	}
	dir := m.Path(id)
	if !exists(dir) {
		return nil
	}
	if err := m.killCgroup(id); err != nil {
		return err
	}
	if err := m.waitEmpty(dir); err != nil {
		return err
	}
	return m.removeTree(dir)
}

// waitEmpty polls dir/cgroup.events until it says "populated 0". A cgroup
// removed meanwhile counts as empty.
func (m *Manager) waitEmpty(dir string) error {
	timeout := m.waitTimeoutOrDefault()
	deadline := time.Now().Add(timeout)
	file := filepath.Join(dir, "cgroup.events")
	delay := time.Millisecond
	for {
		data, err := os.ReadFile(file)
		if errors.Is(err, fs.ErrNotExist) && !exists(dir) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("cgroups: read %s: %w", file, unwrapPath(err))
		}
		populated, found, err := parseKey(string(data), "populated")
		if err != nil {
			return fmt.Errorf("cgroups: parse %s: %w", file, err)
		}
		if !found {
			return fmt.Errorf("cgroups: parse %s: no \"populated\" line in %q", file, data)
		}
		if populated == 0 {
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("cgroups: %s still has processes %v after SIGKILL", dir, timeout)
		}
		time.Sleep(delay)
		delay = min(2*delay, maxPollDelay)
	}
}

// removeTree removes the child cgroups of dir, deepest first, then dir,
// retrying briefly while rmdir says EBUSY.
func (m *Manager) removeTree(dir string) error {
	entries, err := os.ReadDir(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("cgroups: read %s: %w", dir, unwrapPath(err))
	}
	for _, e := range entries {
		if e.IsDir() {
			if err := m.removeTree(filepath.Join(dir, e.Name())); err != nil {
				return err
			}
		}
	}
	timeout := m.rmdirTimeout
	if timeout == 0 {
		timeout = defaultRmdirTimeout
	}
	deadline := time.Now().Add(timeout)
	delay := time.Millisecond
	for {
		err := m.doRmdir(dir)
		if err == nil || errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		if !errors.Is(err, unix.EBUSY) || time.Now().After(deadline) {
			return fmt.Errorf("cgroups: remove %s: %w", dir, err)
		}
		time.Sleep(delay)
		delay = min(2*delay, maxPollDelay)
	}
}

// checkID refuses ids that would not name a direct child of the parent
// cgroup ("" would even name the parent itself).
func checkID(id string) error {
	if id == "" || id == "." || id == ".." || strings.ContainsAny(id, "/\x00") {
		return fmt.Errorf("cgroups: invalid container id %q", id)
	}
	return nil
}

func exists(path string) bool {
	_, err := os.Stat(path)
	return !errors.Is(err, fs.ErrNotExist)
}

// writeFile writes val to an existing control file in a single write.
// Control files cannot be created, hence no O_CREATE: a missing one fails
// with ENOENT.
func writeFile(path, val string) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_TRUNC, 0)
	if err == nil {
		_, err = f.Write([]byte(val))
		if cerr := f.Close(); err == nil {
			err = cerr
		}
	}
	if err != nil {
		return fmt.Errorf("cgroups: write %q to %s: %w", val, path, unwrapPath(err))
	}
	return nil
}

// unwrapPath drops the *fs.PathError layer of err, whose path the caller's
// message already holds.
func unwrapPath(err error) error {
	var pe *fs.PathError
	if errors.As(err, &pe) {
		return pe.Err
	}
	return err
}

func (m *Manager) waitTimeoutOrDefault() time.Duration {
	if m.waitTimeout > 0 {
		return m.waitTimeout
	}
	return defaultWaitTimeout
}

func (m *Manager) doMkdir(path string) error {
	if m.mkdir != nil {
		return m.mkdir(path, 0o755)
	}
	return os.Mkdir(path, 0o755)
}

func (m *Manager) doRmdir(path string) error {
	if m.rmdir != nil {
		return m.rmdir(path)
	}
	for {
		err := unix.Rmdir(path)
		if err != unix.EINTR {
			return err
		}
	}
}

func (m *Manager) doKill(pid int) error {
	if m.kill != nil {
		return m.kill(pid)
	}
	return unix.Kill(pid, unix.SIGKILL)
}

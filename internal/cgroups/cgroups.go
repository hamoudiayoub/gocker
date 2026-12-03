// Package cgroups manages the cgroup v2 of each container under
// /sys/fs/cgroup/gocker/<id>: limits (memory.max, memory.swap.max, cpu.max,
// pids.max), statistics, OOM detection, killing and removal.
//
// Typical use: Setup once (it is idempotent), Create(id, resources), Open(id)
// to start the container directly inside its cgroup (clone3
// CLONE_INTO_CGROUP), Stats(id) while it runs or right after it exits (the
// OOM kill counter), and Destroy(id) to kill what is left and remove the
// cgroup. The Linux implementation lives in cgroups_linux.go; on other
// systems every cgroup operation fails, while ParseMemory and ParseCPUs work
// everywhere.
//
// PHASE 2 CONTRACT — owned by the "cgroups" track. internal/shim and
// internal/cli rely on the exported API below; keep these signatures.
package cgroups

import (
	"errors"
	"fmt"
	"math"
	"math/big"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/hamoudiayoub/gocker/internal/paths"
	"github.com/hamoudiayoub/gocker/internal/types"
)

const (
	// minMemory is the smallest memory limit accepted, like Docker (6 MiB).
	minMemory = 6 << 20
	// cpuPeriod is the period written to cpu.max, in microseconds.
	cpuPeriod = 100000
	// minCPUQuota is the smallest quota written to cpu.max, in microseconds.
	minCPUQuota = 1000
)

// Manager manages container cgroups below one parent directory.
type Manager struct {
	root string

	// Unit-test hooks for what a fake cgroupfs (plain files in a temp dir)
	// cannot imitate. Nil or zero means the real system call or default.
	mkdir        func(path string, perm os.FileMode) error // the kernel fills a new cgroup with control files
	rmdir        func(path string) error                   // a real rmdir fails on a fake, non-empty cgroup
	kill         func(pid int) error                       // SIGKILL one process
	waitTimeout  time.Duration                             // Destroy: wait for "populated 0"; Kill: one-by-one loop
	rmdirTimeout time.Duration                             // Destroy: retries of rmdir on EBUSY
}

// New returns a manager whose parent cgroup is root. Tests pass a temp dir
// filled with fake control files; production uses Default.
func New(root string) *Manager { return &Manager{root: root} }

// Default returns the manager for paths.CgroupRoot (/sys/fs/cgroup/gocker).
func Default() *Manager { return New(paths.CgroupRoot) }

// Root returns the parent cgroup directory.
func (m *Manager) Root() string { return m.root }

// Path returns the cgroup directory of container id.
func (m *Manager) Path(id string) string { return filepath.Join(m.root, id) }

// Setup creates the parent cgroup if needed and enables the cpu, memory and
// pids controllers for its children. Idempotent; safe to call before every Create.
//
// The parent's own parent (normally /sys/fs/cgroup) gets the missing
// controllers added to its cgroup.subtree_control first; a controller it does
// not offer in cgroup.controllers is an error.
func (m *Manager) Setup() error { return m.setup() }

// Create creates the cgroup of container id and writes its limits. Zero
// limits mean unlimited ("max").
//
// memory.max gets MemoryBytes, and memory.swap.max 0 when memory is limited
// (skipped without swap accounting); cpu.max gets "<NanoCPUs/10000> 100000"
// (at least 1000) and pids.max PidsLimit. The cgroup must not exist yet. On
// failure nothing is left behind.
func (m *Manager) Create(id string, r types.Resources) error { return m.create(id, r) }

// Open returns an O_DIRECTORY|O_CLOEXEC handle on the cgroup of id, for
// runtime.StartOptions.CgroupDir (clone3 CLONE_INTO_CGROUP).
func (m *Manager) Open(id string) (*os.File, error) { return m.open(id) }

// Stats reads the current counters of the cgroup of id. A missing cgroup is
// an error matching fs.ErrNotExist; a missing control file (controller not
// enabled) leaves its counter at 0.
func (m *Manager) Stats(id string) (*types.Stats, error) { return m.stats(id) }

// Kill sends SIGKILL to every process of the cgroup of id (cgroup.kill, or
// one by one on kernels older than 5.14). A missing cgroup is not an error.
//
// With cgroup.kill it returns at once; without it, it keeps killing until
// cgroup.procs (and those of child cgroups) is empty.
func (m *Manager) Kill(id string) error { return m.killCgroup(id) }

// Destroy kills what is left in the cgroup of id, waits until it is empty
// and removes it. A missing cgroup is not an error. Idempotent.
//
// It waits up to 10 s for "populated 0" in cgroup.events, removes child
// cgroups first, and retries rmdir briefly on EBUSY.
func (m *Manager) Destroy(id string) error { return m.destroy(id) }

var memoryRe = regexp.MustCompile(`^([0-9]+)(?:\.([0-9]+))?([a-z]*)$`)

var memoryUnits = map[string]int64{
	"": 1, "b": 1,
	"k": 1 << 10, "kb": 1 << 10,
	"m": 1 << 20, "mb": 1 << 20,
	"g": 1 << 30, "gb": 1 << 30,
}

// ParseMemory parses a -m value: a byte count with an optional b, k, m or g
// suffix (case-insensitive, powers of 1024), e.g. "256m" → 268435456.
//
// kb, mb and gb are accepted too, as are decimals ("1.5g", rounded down to a
// whole byte). Like Docker, a non-zero limit below 6 MiB is refused and 0
// means unlimited.
func ParseMemory(s string) (int64, error) {
	v := strings.ToLower(strings.TrimSpace(s))
	if v == "" {
		return 0, errors.New("invalid memory limit: empty value")
	}
	if strings.HasPrefix(v, "-") {
		return 0, fmt.Errorf("invalid memory limit %q: must not be negative", s)
	}
	match := memoryRe.FindStringSubmatch(v)
	if match == nil {
		return 0, fmt.Errorf("invalid memory limit %q: want a number with an optional b, k, m or g suffix, e.g. 256m", s)
	}
	unit, ok := memoryUnits[match[3]]
	if !ok {
		return 0, fmt.Errorf("invalid memory limit %q: unknown unit %q (use b, k, m or g)", s, match[3])
	}
	num := match[1]
	if match[2] != "" {
		num += "." + match[2]
	}
	r, ok := new(big.Rat).SetString(num)
	if !ok {
		return 0, fmt.Errorf("invalid memory limit %q", s)
	}
	r.Mul(r, new(big.Rat).SetInt64(unit))
	bytes := new(big.Int).Quo(r.Num(), r.Denom()) // positive: rounds down
	if !bytes.IsInt64() {
		return 0, fmt.Errorf("invalid memory limit %q: too large", s)
	}
	n := bytes.Int64()
	if r.Sign() == 0 {
		return 0, nil
	}
	if n < minMemory {
		return 0, fmt.Errorf("invalid memory limit %q: minimum memory limit allowed is 6MB", s)
	}
	return n, nil
}

var cpusRe = regexp.MustCompile(`^(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)$`)

// ParseCPUs parses a --cpus value such as "0.5" or "2" into nano-CPUs
// (0.5 → 500000000), the unit of types.Resources.NanoCPUs.
//
// The value must be a decimal number greater than 0; it is rounded to the
// nearest nano-CPU. It is not compared with the number of CPUs of this
// machine, since the container may run elsewhere.
func ParseCPUs(s string) (int64, error) {
	v := strings.TrimSpace(s)
	if strings.HasPrefix(v, "-") {
		return 0, fmt.Errorf("invalid --cpus value %q: must be greater than 0", s)
	}
	if !cpusRe.MatchString(v) {
		return 0, fmt.Errorf("invalid --cpus value %q: want a decimal number such as 0.5 or 2", s)
	}
	f, err := strconv.ParseFloat(v, 64)
	if err != nil || math.IsNaN(f) || math.IsInf(f, 0) {
		return 0, fmt.Errorf("invalid --cpus value %q: out of range", s)
	}
	if f <= 0 {
		return 0, fmt.Errorf("invalid --cpus value %q: must be greater than 0", s)
	}
	nano := math.Round(f * 1e9)
	if nano >= math.MaxInt64 { // float64(MaxInt64) is 2^63
		return 0, fmt.Errorf("invalid --cpus value %q: too large", s)
	}
	if nano < 1 {
		return 0, fmt.Errorf("invalid --cpus value %q: too small", s)
	}
	return int64(nano), nil
}

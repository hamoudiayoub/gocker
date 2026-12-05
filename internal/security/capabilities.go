package security

import (
	"fmt"
	"math/bits"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
)

// capNames maps every capability number to its name (linux/capability.h).
// The index is the capability number: CAP_CHOWN is 0, CAP_CHECKPOINT_RESTORE
// 40 (Linux 5.9). A kernel may know fewer (cap_last_cap below 40) or more
// (unnamed here: they can only be dropped, never added).
var capNames = [...]string{
	"CAP_CHOWN",              // 0
	"CAP_DAC_OVERRIDE",       // 1
	"CAP_DAC_READ_SEARCH",    // 2
	"CAP_FOWNER",             // 3
	"CAP_FSETID",             // 4
	"CAP_KILL",               // 5
	"CAP_SETGID",             // 6
	"CAP_SETUID",             // 7
	"CAP_SETPCAP",            // 8
	"CAP_LINUX_IMMUTABLE",    // 9
	"CAP_NET_BIND_SERVICE",   // 10
	"CAP_NET_BROADCAST",      // 11
	"CAP_NET_ADMIN",          // 12
	"CAP_NET_RAW",            // 13
	"CAP_IPC_LOCK",           // 14
	"CAP_IPC_OWNER",          // 15
	"CAP_SYS_MODULE",         // 16
	"CAP_SYS_RAWIO",          // 17
	"CAP_SYS_CHROOT",         // 18
	"CAP_SYS_PTRACE",         // 19
	"CAP_SYS_PACCT",          // 20
	"CAP_SYS_ADMIN",          // 21
	"CAP_SYS_BOOT",           // 22
	"CAP_SYS_NICE",           // 23
	"CAP_SYS_RESOURCE",       // 24
	"CAP_SYS_TIME",           // 25
	"CAP_SYS_TTY_CONFIG",     // 26
	"CAP_MKNOD",              // 27
	"CAP_LEASE",              // 28
	"CAP_AUDIT_WRITE",        // 29
	"CAP_AUDIT_CONTROL",      // 30
	"CAP_SETFCAP",            // 31
	"CAP_MAC_OVERRIDE",       // 32
	"CAP_MAC_ADMIN",          // 33
	"CAP_SYSLOG",             // 34
	"CAP_WAKE_ALARM",         // 35
	"CAP_BLOCK_SUSPEND",      // 36
	"CAP_AUDIT_READ",         // 37
	"CAP_PERFMON",            // 38
	"CAP_BPF",                // 39
	"CAP_CHECKPOINT_RESTORE", // 40
}

// maxNamedCap is the highest capability number with a name.
const maxNamedCap = len(capNames) - 1

// maxCap is the highest capability number a 64-bit capability set (capset
// v3) can hold.
const maxCap = 63

// allKeyword is "ALL" in --cap-add / --cap-drop.
const allKeyword = "ALL"

// Capability numbers used by the code (the names table is the reference).
const (
	capKill   = 5
	capSetgid = 6
	capSetuid = 7
)

var capByName = func() map[string]int {
	m := make(map[string]int, len(capNames))
	for i, n := range capNames {
		m[n] = i
	}
	return m
}()

// capSet is a set of capabilities: bit n is capability n.
type capSet uint64

func capBit(c int) capSet { return capSet(1) << uint(c) }

func (s capSet) has(c int) bool { return c >= 0 && c <= maxCap && s&capBit(c) != 0 }

// names returns the names of the capabilities in s, sorted by name.
// Unnamed capabilities (above maxNamedCap) are written "CAP_<n>".
func (s capSet) names() []string {
	out := make([]string, 0, bits.OnesCount64(uint64(s)))
	for c := 0; c <= maxCap; c++ {
		if s.has(c) {
			out = append(out, capName(c))
		}
	}
	sort.Strings(out)
	return out
}

// capName returns the name of capability c, "CAP_<c>" if it has none.
func capName(c int) string {
	if c >= 0 && c <= maxNamedCap {
		return capNames[c]
	}
	return "CAP_" + strconv.Itoa(c)
}

// namedUpTo returns every named capability whose number is at most last:
// what "ALL" means on a kernel whose cap_last_cap is last.
func namedUpTo(last int) capSet {
	last = min(last, maxNamedCap)
	if last < 0 {
		return 0
	}
	return capSet(1)<<uint(last+1) - 1
}

// defaultSet is DefaultCapabilities as a set.
var defaultSet = func() capSet {
	var s capSet
	for _, n := range DefaultCapabilities {
		c, ok := capByName[n]
		if !ok {
			panic("security: unknown default capability " + n)
		}
		s |= capBit(c)
	}
	return s
}()

// parseList parses --cap-add or --cap-drop values: the named capabilities,
// and whether "ALL" was among them.
func parseList(names []string) (all bool, set capSet, err error) {
	for _, n := range names {
		c, err := ParseCapability(n)
		if err != nil {
			return false, 0, err
		}
		if c == allKeyword {
			all = true
			continue
		}
		set |= capBit(capByName[c])
	}
	return all, set, nil
}

// capabilitySet computes the container's set for a kernel whose last
// capability is last, with Docker's rules (moby's TweakCapabilities):
//
//   - "ALL" in add: every capability the kernel knows, minus drop (an
//     "ALL" in drop is then ignored);
//   - else "ALL" in drop: exactly add;
//   - else the defaults minus drop, plus add (a capability both added and
//     dropped is kept).
//
// Adding a capability the kernel does not know is an error; dropping one is
// a no-op.
func capabilitySet(add, drop []string, last int) (capSet, error) {
	addAll, adds, err := parseList(add)
	if err != nil {
		return 0, err
	}
	dropAll, drops, err := parseList(drop)
	if err != nil {
		return 0, err
	}
	supported := namedUpTo(last)
	if extra := adds &^ supported; extra != 0 {
		return 0, fmt.Errorf("capability %s is not supported by the running kernel (last capability %d)",
			extra.names()[0], last)
	}
	switch {
	case addAll:
		return supported &^ drops, nil
	case dropAll:
		return adds, nil
	default:
		return (defaultSet&^drops | adds) & supported, nil
	}
}

var (
	lastCapOnce  sync.Once
	lastCapValue int
)

// kernelLastCap returns the running kernel's highest capability number,
// from /proc/sys/kernel/cap_last_cap, else probed (see probeLastCap).
func kernelLastCap() int {
	lastCapOnce.Do(func() {
		if n, err := readLastCap("/proc/sys/kernel/cap_last_cap"); err == nil {
			lastCapValue = n
			return
		}
		lastCapValue = probeLastCap()
	})
	return lastCapValue
}

// readLastCap parses a cap_last_cap file.
func readLastCap(path string) (int, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return 0, err
	}
	n, err := strconv.Atoi(strings.TrimSpace(string(data)))
	if err != nil {
		return 0, fmt.Errorf("%s: %w", path, err)
	}
	if n < 0 || n > maxCap {
		return 0, fmt.Errorf("%s: %d out of range 0-%d", path, n, maxCap)
	}
	return n, nil
}

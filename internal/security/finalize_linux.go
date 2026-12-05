package security

import (
	"errors"
	"fmt"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"

	"github.com/hamoudiayoub/gocker/internal/types"
	"github.com/hamoudiayoub/gocker/internal/user"
)

// initCaps are the capabilities gocker init keeps in --init mode whatever
// the container's set: see FinalizeInit.
var initCaps = capBit(capSetgid) | capBit(capSetuid) | capBit(capKill)

// ops are the privileged system calls of Finalize and FinalizeInit,
// replaced by fakes in unit tests.
type ops struct {
	// lastCap returns the kernel's highest capability number.
	lastCap func() int
	// nonDumpable sets PR_SET_DUMPABLE to 0 (whole process).
	nonDumpable func() error
	// dropBounding removes capability c from the bounding set.
	dropBounding func(c int) error
	// clearAmbient empties the ambient set.
	clearAmbient func() error
	// noNewPrivs sets PR_SET_NO_NEW_PRIVS.
	noNewPrivs func() error
	// loadFilter installs a seccomp filter on every thread (TSYNC).
	loadFilter func(prog []unix.SockFilter) error
	// switchUser sets the groups, gid and uid of every thread.
	switchUser func(u user.User) error
	// capset sets the effective, permitted and inheritable sets.
	capset func(eff, perm, inh capSet) error
}

// threadOps act on the calling thread (except switchUser and the TSYNC
// filter): Finalize, followed by execve.
func threadOps() ops {
	return ops{
		lastCap:     kernelLastCap,
		nonDumpable: setNonDumpable,
		dropBounding: func(c int) error {
			return unix.Prctl(unix.PR_CAPBSET_DROP, uintptr(c), 0, 0, 0)
		},
		clearAmbient: func() error {
			return ignoreEINVAL(unix.Prctl(unix.PR_CAP_AMBIENT, unix.PR_CAP_AMBIENT_CLEAR_ALL, 0, 0, 0))
		},
		noNewPrivs: func() error { return unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) },
		loadFilter: loadFilter,
		switchUser: switchUser,
		capset: func(eff, perm, inh capSet) error {
			hdr, data := capData(eff, perm, inh)
			return unix.Capset(hdr, &data[0])
		},
	}
}

// processOps act on every thread of the process: FinalizeInit, whose
// process keeps running.
func processOps() ops {
	o := threadOps()
	o.dropBounding = func(c int) error { return prctlAll(unix.PR_CAPBSET_DROP, uintptr(c)) }
	o.clearAmbient = func() error {
		return ignoreEINVAL(prctlAll(unix.PR_CAP_AMBIENT, unix.PR_CAP_AMBIENT_CLEAR_ALL))
	}
	o.noNewPrivs = func() error { return prctlAll(unix.PR_SET_NO_NEW_PRIVS, 1) }
	o.capset = capsetAll
	return o
}

func finalize(cfg *types.ContainerConfig, u user.User) error {
	return finalizeWith(cfg, u, threadOps())
}

func finalizeInit(cfg *types.ContainerConfig) error {
	return finalizeInitWith(cfg, processOps())
}

// plan is what a configuration asks for, computed before any change.
type plan struct {
	caps   capSet
	last   int
	nnp    bool
	filter []unix.SockFilter // nil: unconfined
}

func newPlan(cfg *types.ContainerConfig, last int) (*plan, error) {
	caps, err := capabilitySet(cfg.CapAdd, cfg.CapDrop, last)
	if err != nil {
		return nil, err
	}
	p := &plan{caps: caps, last: last, nnp: !cfg.AllowNewPrivileges}
	switch cfg.Seccomp {
	case "":
		if p.filter, err = defaultFilter(); err != nil {
			return nil, err
		}
	case seccompUnconfined:
	default:
		return nil, fmt.Errorf("seccomp profile %q is not supported (only the default one and %q)", cfg.Seccomp, seccompUnconfined)
	}
	return p, nil
}

// confine applies the steps common to Finalize and FinalizeInit: bounding
// set, ambient set, no_new_privs, seccomp (steps 1 to 4 of Finalize).
func (p *plan) confine(o ops) error {
	for c := 0; c <= p.last; c++ {
		if p.caps.has(c) {
			continue
		}
		if err := o.dropBounding(c); err != nil {
			return fmt.Errorf("drop %s from the bounding set: %w", capName(c), err)
		}
	}
	if err := o.clearAmbient(); err != nil {
		return fmt.Errorf("clear the ambient capabilities: %w", err)
	}
	if p.nnp {
		if err := o.noNewPrivs(); err != nil {
			return fmt.Errorf("prctl(PR_SET_NO_NEW_PRIVS): %w", err)
		}
	}
	if p.filter != nil {
		if err := o.loadFilter(p.filter); err != nil {
			return err
		}
	}
	return nil
}

func finalizeWith(cfg *types.ContainerConfig, u user.User, o ops) error {
	p, err := newPlan(cfg, o.lastCap())
	if err != nil {
		return err
	}
	if err := p.confine(o); err != nil {
		return err
	}
	if err := o.switchUser(u); err != nil {
		return err
	}
	var eff, perm capSet
	if u.UID == 0 {
		eff, perm = p.caps, p.caps
	}
	if err := o.capset(eff, perm, 0); err != nil {
		return fmt.Errorf("capset: %w", err)
	}
	return nil
}

func finalizeInitWith(cfg *types.ContainerConfig, o ops) error {
	p, err := newPlan(cfg, o.lastCap())
	if err != nil {
		return err
	}
	if err := o.nonDumpable(); err != nil {
		return fmt.Errorf("prctl(PR_SET_DUMPABLE, 0): %w", err)
	}
	if err := p.confine(o); err != nil {
		return err
	}
	keep := p.caps | initCaps
	if err := o.capset(keep, keep, 0); err != nil {
		return fmt.Errorf("capset: %w", err)
	}
	return nil
}

// switchUser gives every thread of the process u's identity: supplementary
// groups, gid, then uid (the last call drops the privilege the first two
// need). syscall.Setgroups, Setgid and Setuid have POSIX process-wide
// semantics on Linux since Go 1.16 (AllThreadsSyscall, or libc's broadcast
// with cgo); x/sys/unix.Setuid and Setgid call them, but unix.Setgroups is
// a raw single-thread call, so the syscall package is used for all three.
func switchUser(u user.User) error {
	if err := syscall.Setgroups(u.Groups); err != nil {
		return fmt.Errorf("setgroups %v: %w", u.Groups, err)
	}
	if err := syscall.Setgid(u.GID); err != nil {
		return fmt.Errorf("setgid %d: %w", u.GID, err)
	}
	if err := syscall.Setuid(u.UID); err != nil {
		return fmt.Errorf("setuid %d: %w", u.UID, err)
	}
	return nil
}

// capData encodes a capset(2) version 3 call (two 32-bit words per set).
func capData(eff, perm, inh capSet) (*unix.CapUserHeader, *[2]unix.CapUserData) {
	hdr := &unix.CapUserHeader{Version: unix.LINUX_CAPABILITY_VERSION_3}
	data := &[2]unix.CapUserData{
		{Effective: uint32(eff), Permitted: uint32(perm), Inheritable: uint32(inh)},
		{Effective: uint32(eff >> 32), Permitted: uint32(perm >> 32), Inheritable: uint32(inh >> 32)},
	}
	return hdr, data
}

// capsetAll runs capset on every thread, or on the calling thread only in
// a cgo build (see FinalizeInit).
func capsetAll(eff, perm, inh capSet) error {
	hdr, data := capData(eff, perm, inh)
	_, _, e := syscall.AllThreadsSyscall(unix.SYS_CAPSET, uintptr(unsafe.Pointer(hdr)), uintptr(unsafe.Pointer(&data[0])), 0)
	if e == syscall.ENOTSUP {
		return unix.Capset(hdr, &data[0])
	}
	return errnoErr(e)
}

// prctlAll runs prctl(option, arg2, 0, 0, 0) on every thread, or on the
// calling thread only in a cgo build.
func prctlAll(option int, arg2 uintptr) error {
	_, _, e := syscall.AllThreadsSyscall(unix.SYS_PRCTL, uintptr(option), arg2, 0)
	if e == syscall.ENOTSUP {
		return unix.Prctl(option, arg2, 0, 0, 0)
	}
	return errnoErr(e)
}

func setNonDumpable() error { return unix.Prctl(unix.PR_SET_DUMPABLE, 0, 0, 0, 0) }

func errnoErr(e syscall.Errno) error {
	if e != 0 {
		return e
	}
	return nil
}

// ignoreEINVAL treats EINVAL as success: PR_CAP_AMBIENT does not exist
// before Linux 4.3, which has no ambient capabilities to clear.
func ignoreEINVAL(err error) error {
	if errors.Is(err, unix.EINVAL) {
		return nil
	}
	return err
}

// probeLastCap finds the kernel's last capability without /proc:
// PR_CAPBSET_READ fails with EINVAL past it.
func probeLastCap() int {
	for c := 0; c <= maxCap; c++ {
		if _, err := unix.PrctlRetInt(unix.PR_CAPBSET_READ, uintptr(c), 0, 0, 0); err != nil {
			return c - 1
		}
	}
	return maxCap
}

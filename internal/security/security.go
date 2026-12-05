// Package security turns a process into a confined container process right
// before execve: capabilities (Docker's 14 by default, adjusted by
// --cap-add / --cap-drop), the user switch, PR_SET_NO_NEW_PRIVS and a
// seccomp filter refusing dangerous system calls with EPERM.
//
// Capabilities, no_new_privs and seccomp are per-thread attributes in
// Linux; in a Go program they must be set on the OS thread that will execve
// (or fork the container process), and seccomp must be loaded with
// SECCOMP_FILTER_FLAG_TSYNC when the Go process keeps running afterwards.
//
// # Capabilities
//
// Names cover every capability up to CAP_CHECKPOINT_RESTORE (40); "ALL"
// means every named capability up to the running kernel's
// /proc/sys/kernel/cap_last_cap. Capabilities follows Docker's rules (see
// capabilitySet). The container's set S becomes the bounding set of the
// program whatever its user. A root program gets S as its effective and
// permitted sets; a non-root program none (like Docker: it may only gain
// capabilities from a setuid or file-capability binary, up to S, and only
// with --security-opt no-new-privileges=false). The inheritable and ambient
// sets are always empty, like Docker since 20.10.14 (CVE-2022-24769): an
// inheritable set would let a process that switched to another user regain
// S by executing a binary with inheritable file capabilities. Root does not
// need it: execve gives uid 0 its bounding set.
//
// # Seccomp
//
// The default filter is a classic BPF program built in Go (no libseccomp,
// no cgo), a deny list on top of "allow everything":
//
//   - seccomp_data.arch must be the native one (AUDIT_ARCH_X86_64 on amd64,
//     AUDIT_ARCH_AARCH64 on arm64), else the process is killed
//     (SECCOMP_RET_KILL_PROCESS, libseccomp's default for a foreign
//     architecture): syscall numbers differ between ABIs, so the deny list
//     cannot judge an i386 or AArch32 call (int 0x80 from a 64-bit program,
//     a 32-bit binary). Unlike Docker, 32-bit binaries cannot run.
//   - on amd64, x32 system calls (nr & 0x40000000, __X32_SYSCALL_BIT) fail
//     with EPERM.
//   - Docker's dangerous calls fail with EPERM: acct, add_key, bpf,
//     clock_adjtime, clock_settime, delete_module, finit_module,
//     init_module, kcmp, kexec_file_load, kexec_load, keyctl,
//     lookup_dcookie, mount, mount_setattr, move_mount, fsopen, fsconfig,
//     fsmount, fspick, open_tree, name_to_handle_at, open_by_handle_at,
//     perf_event_open, pivot_root, process_vm_readv, process_vm_writev,
//     ptrace, quotactl, reboot, request_key, setns, settimeofday, swapon,
//     swapoff, umount2, unshare, userfaultfd, and on amd64 ioperm, iopl,
//     uselib and ustat (vm86 and vm86old only exist on 32-bit x86).
//   - clone with any CLONE_NEW* flag in its flags argument (low 32 bits of
//     args[0], the only ones clone(2) reads) fails with EPERM; threads and
//     plain forks are allowed.
//   - clone3 fails with ENOSYS: its flags are in memory, out of reach of a
//     BPF filter, and ENOSYS makes glibc fall back to clone. Go itself only
//     uses clone3 for SysProcAttr.UseCgroupFD.
//   - everything else is allowed (execve included).
//
// Docker relaxes mount, umount2, unshare, setns... when CAP_SYS_ADMIN is
// added; this filter does not (keep it simple): with --cap-add SYS_ADMIN,
// also pass --security-opt seccomp=unconfined.
//
// Only amd64 and arm64 (little-endian) have a default filter; elsewhere
// Finalize fails unless seccomp is unconfined.
//
// PHASE 5 CONTRACT — owned by the "security" track. internal/initproc and
// internal/nsenter rely on the exported API below; keep these signatures.
package security

import (
	"fmt"
	"strings"

	"github.com/hamoudiayoub/gocker/internal/types"
	"github.com/hamoudiayoub/gocker/internal/user"
)

// DefaultCapabilities is Docker's default set.
var DefaultCapabilities = []string{
	"CAP_CHOWN", "CAP_DAC_OVERRIDE", "CAP_FSETID", "CAP_FOWNER", "CAP_MKNOD",
	"CAP_NET_RAW", "CAP_SETGID", "CAP_SETUID", "CAP_SETFCAP", "CAP_SETPCAP",
	"CAP_NET_BIND_SERVICE", "CAP_SYS_CHROOT", "CAP_KILL", "CAP_AUDIT_WRITE",
}

// seccompUnconfined is ContainerConfig.Seccomp for --security-opt
// seccomp=unconfined.
const seccompUnconfined = "unconfined"

// ParseCapability normalises a capability name: "net_admin", "NET_ADMIN" and
// "CAP_NET_ADMIN" all give "CAP_NET_ADMIN"; "all" gives "ALL". Unknown names
// are an error.
func ParseCapability(name string) (string, error) {
	s := strings.ToUpper(strings.TrimSpace(name))
	if s == allKeyword {
		return allKeyword, nil
	}
	if !strings.HasPrefix(s, "CAP_") {
		s = "CAP_" + s
	}
	if _, ok := capByName[s]; !ok {
		return "", fmt.Errorf("unknown capability %q", name)
	}
	return s, nil
}

// Capabilities returns the final capability set of a container: the
// defaults, plus add, minus drop ("ALL" in drop starts from nothing, "ALL"
// in add means every capability the kernel knows), sorted.
//
// The names are normalised (CAP_ prefix, upper case) and sorted
// alphabetically. Precedence is Docker's: with "ALL" in add, drop still
// removes capabilities; with "ALL" in drop, the result is exactly add;
// otherwise a capability both added and dropped is kept. Adding a
// capability the running kernel does not know (above cap_last_cap) is an
// error.
func Capabilities(add, drop []string) ([]string, error) {
	s, err := capabilitySet(add, drop, kernelLastCap())
	if err != nil {
		return nil, err
	}
	return s.names(), nil
}

// Finalize gives the calling thread the container process's final identity.
// It must run on the locked OS thread that will execve the container
// process, as the last step before it. Nothing is changed when the
// configuration is invalid (unknown capability, unsupported seccomp
// profile); a later failure leaves the thread partly confined, and the
// caller must then exit without running anything.
//
// Order, and why:
//
//  1. drop every capability outside the container's set from the bounding
//     set (PR_CAPBSET_DROP needs CAP_SETPCAP: done while still root with
//     every capability);
//  2. clear the ambient set (PR_CAP_AMBIENT_CLEAR_ALL; a kernel without
//     ambient capabilities, before 4.3, has none to clear);
//  3. set PR_SET_NO_NEW_PRIVS unless cfg.AllowNewPrivileges;
//  4. load the default seccomp filter unless cfg.Seccomp == "unconfined",
//     with SECCOMP_FILTER_FLAG_TSYNC (every thread of the process, which
//     also gets no_new_privs if this thread has it). Without no_new_privs,
//     loading a filter needs CAP_SYS_ADMIN: the filter therefore goes in
//     before the user switch (setuid to a non-root user clears every
//     capability) and before capset (which drops CAP_SYS_ADMIN unless
//     added). The deny list never refuses the calls of the steps below;
//  5. switch to user u: setgroups, setgid, setuid with the syscall
//     package, which applies them to every thread of the process (Go 1.16+
//     AllThreadsSyscall, or libc with cgo; x/sys/unix.Setgroups would only
//     change the calling thread). Root to root keeps every capability; a
//     non-root user loses its effective and permitted sets in the kernel;
//  6. capset (version 3) on the calling thread: effective = permitted = the
//     container's set for uid 0, empty for any other uid; inheritable
//     always empty (see the package comment). The bounding set keeps the
//     container's set in both cases, like Docker.
//
// Other threads keep root's capabilities and bounding set until execve
// replaces the whole process; they only run the Go runtime.
func Finalize(cfg *types.ContainerConfig, u user.User) error {
	return finalize(cfg, u)
}

// FinalizeInit confines gocker init in --init mode, which does not execve
// but stays PID 1 and forks the program from the calling (locked) thread
// with syscall.ForkExec, the user switch done by the child
// (SysProcAttr.Credential). It must run on that thread, before the fork.
//
// The program inherits the forking thread's bounding set, inheritable and
// ambient sets, no_new_privs and seccomp filter, so these are those of
// Finalize. Its effective and permitted sets come from the kernel at
// execve: a non-root child loses them at setuid, and root gets its bounding
// set, capped by its permitted set before execve when no_new_privs is set.
// So init keeps effective = permitted = the container's set (also needed
// for root's execve permission checks, CAP_DAC_OVERRIDE) plus what the
// supervisor itself needs whatever the user dropped: CAP_SETGID and
// CAP_SETUID for the child's setgroups, setgid and setuid before execve,
// and CAP_KILL to relay signals to a program of another uid. The program
// ends up with exactly the capabilities Finalize would give it.
//
// Order: PR_SET_DUMPABLE 0, bounding set, ambient set, no_new_privs,
// seccomp (TSYNC), capset; every step is applied to every thread of init
// (syscall.AllThreadsSyscall, so that no Go thread of the long-lived PID 1
// keeps root's capabilities; with cgo, where AllThreadsSyscall is not
// available, only the calling thread, and the filter and no_new_privs via
// TSYNC). init is made non-dumpable so that the program, which runs with
// the same uid when it is root, cannot ptrace it or open /proc/1/mem
// without CAP_SYS_PTRACE: init holds capabilities the program may lack (and
// in a cgo build, threads with all of root's). The program's own
// dumpability is reset by execve.
func FinalizeInit(cfg *types.ContainerConfig) error {
	return finalizeInit(cfg)
}

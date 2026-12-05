package security

import (
	"errors"
	"fmt"
	"runtime"
	"unsafe"

	"golang.org/x/net/bpf"
	"golang.org/x/sys/unix"
)

// Offsets in struct seccomp_data, what a seccomp filter reads:
//
//	struct seccomp_data {
//		int   nr;                  // 0
//		__u32 arch;                // 4
//		__u64 instruction_pointer; // 8
//		__u64 args[6];             // 16, 24...
//	};
//
// The kernel loads 32-bit words in native byte order: on the little-endian
// architectures supported here, the low half of args[0] is at 16.
const (
	offNr       = 0
	offArch     = 4
	offArg0Low  = 16
	offArg0High = 20
)

const (
	// x32SyscallBit marks the x32 ABI's system call numbers on amd64.
	x32SyscallBit = 0x40000000
	// cloneNewMask is every CLONE_NEW* flag clone(2) accepts (CLONE_NEWTIME,
	// 0x80, is only valid for clone3 and unshare: in clone's flags it is
	// part of the exit signal).
	cloneNewMask = unix.CLONE_NEWNS | unix.CLONE_NEWCGROUP | unix.CLONE_NEWUTS | unix.CLONE_NEWIPC |
		unix.CLONE_NEWUSER | unix.CLONE_NEWPID | unix.CLONE_NEWNET
)

// Filter results.
const (
	retAllow      = unix.SECCOMP_RET_ALLOW
	retKill       = unix.SECCOMP_RET_KILL_PROCESS
	retEPERM      = unix.SECCOMP_RET_ERRNO | uint32(unix.EPERM)
	retENOSYS     = unix.SECCOMP_RET_ERRNO | uint32(unix.ENOSYS)
	maxBPFLength  = 4096 // BPF_MAXINSNS
	maxJumpLength = 255  // jt and jf are 8 bits
)

// syscallNr is a system call refused by the filter.
type syscallNr struct {
	name string
	nr   uint32
}

// archSpec describes the native architecture for the filter.
type archSpec struct {
	name   string
	audit  uint32 // AUDIT_ARCH_*
	x32    bool   // refuse numbers with x32SyscallBit (amd64)
	clone  uint32
	clone3 uint32
	denied []syscallNr
}

// buildFilter returns the default filter for a (see the package comment):
//
//	   ld  [arch]
//	   jeq #audit, +1          ; native ABI
//	   ret #KILL_PROCESS
//	   ld  [nr]
//	   jset #0x40000000, deny  ; x32 (amd64 only)
//	   jeq #clone3, +0, +1
//	   ret #ERRNO(ENOSYS)
//	   jeq #clone, +0, +3
//	   ld  [args[0] low]
//	   jset #CLONE_NEW*, deny
//	   ret #ALLOW
//	   jeq #denied1, deny      ; one per denied call
//	   ...
//	   ret #ALLOW
//	deny:
//	   ret #ERRNO(EPERM)
func buildFilter(a archSpec) ([]bpf.Instruction, error) {
	prog := []bpf.Instruction{
		bpf.LoadAbsolute{Off: offArch, Size: 4},
		bpf.JumpIf{Cond: bpf.JumpEqual, Val: a.audit, SkipTrue: 1},
		bpf.RetConstant{Val: retKill},
		bpf.LoadAbsolute{Off: offNr, Size: 4},
	}
	// Jumps to "deny" are patched once its index is known.
	var toDeny []int
	if a.x32 {
		toDeny = append(toDeny, len(prog))
		prog = append(prog, bpf.JumpIf{Cond: bpf.JumpBitsSet, Val: x32SyscallBit})
	}
	prog = append(prog,
		bpf.JumpIf{Cond: bpf.JumpEqual, Val: a.clone3, SkipFalse: 1},
		bpf.RetConstant{Val: retENOSYS},
		bpf.JumpIf{Cond: bpf.JumpEqual, Val: a.clone, SkipFalse: 3},
		bpf.LoadAbsolute{Off: offArg0Low, Size: 4},
	)
	toDeny = append(toDeny, len(prog))
	prog = append(prog,
		bpf.JumpIf{Cond: bpf.JumpBitsSet, Val: cloneNewMask},
		bpf.RetConstant{Val: retAllow},
	)
	for _, s := range a.denied {
		toDeny = append(toDeny, len(prog))
		prog = append(prog, bpf.JumpIf{Cond: bpf.JumpEqual, Val: s.nr})
	}
	prog = append(prog, bpf.RetConstant{Val: retAllow})
	deny := len(prog)
	prog = append(prog, bpf.RetConstant{Val: retEPERM})

	for _, i := range toDeny {
		skip := deny - i - 1
		if skip > maxJumpLength {
			return nil, fmt.Errorf("seccomp filter for %s: jump of %d instructions is too long", a.name, skip)
		}
		j := prog[i].(bpf.JumpIf)
		j.SkipTrue = uint8(skip)
		prog[i] = j
	}
	if len(prog) > maxBPFLength {
		return nil, fmt.Errorf("seccomp filter for %s: %d instructions, more than %d", a.name, len(prog), maxBPFLength)
	}
	return prog, nil
}

// assemble encodes prog for seccomp(2).
func assemble(prog []bpf.Instruction) ([]unix.SockFilter, error) {
	raw, err := bpf.Assemble(prog)
	if err != nil {
		return nil, err
	}
	out := make([]unix.SockFilter, len(raw))
	for i, r := range raw {
		out[i] = unix.SockFilter{Code: r.Op, Jt: r.Jt, Jf: r.Jf, K: r.K}
	}
	return out, nil
}

// defaultFilter returns the default filter of the native architecture.
func defaultFilter() ([]unix.SockFilter, error) {
	if nativeArch == nil {
		return nil, fmt.Errorf("no default seccomp filter for %s (use --security-opt seccomp=unconfined)", runtime.GOARCH)
	}
	prog, err := buildFilter(*nativeArch)
	if err != nil {
		return nil, err
	}
	return assemble(prog)
}

// loadFilter installs prog on every thread of the process:
// seccomp(SECCOMP_SET_MODE_FILTER, SECCOMP_FILTER_FLAG_TSYNC). It needs
// no_new_privs or CAP_SYS_ADMIN on the calling thread.
func loadFilter(prog []unix.SockFilter) error {
	if len(prog) == 0 {
		return errors.New("seccomp: empty filter")
	}
	fprog := unix.SockFprog{Len: uint16(len(prog)), Filter: &prog[0]}
	r1, _, errno := unix.Syscall(unix.SYS_SECCOMP, unix.SECCOMP_SET_MODE_FILTER,
		unix.SECCOMP_FILTER_FLAG_TSYNC, uintptr(unsafe.Pointer(&fprog)))
	runtime.KeepAlive(prog)
	if errno != 0 {
		return fmt.Errorf("seccomp(SECCOMP_SET_MODE_FILTER, TSYNC): %w", errno)
	}
	if r1 != 0 {
		// TSYNC failed: r1 is the thread that could not be synchronised.
		return fmt.Errorf("seccomp(SECCOMP_SET_MODE_FILTER, TSYNC): thread %d cannot be synchronised", r1)
	}
	return nil
}

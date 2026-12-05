package security

// The default filter is run against synthetic seccomp_data with x/net/bpf's
// VM. The kernel loads 32-bit words of seccomp_data in native byte order,
// the VM in network byte order: seccompData therefore stores each word big
// endian at its native offset, so that the VM reads the values the kernel
// would (args[0]'s low half at 16 on little-endian machines).

import (
	"encoding/binary"
	"fmt"
	"testing"

	"golang.org/x/net/bpf"
	"golang.org/x/sys/unix"
)

const (
	auditArchI386 = 0x40000003 // AUDIT_ARCH_I386
	auditArchARM  = 0x40000028 // AUDIT_ARCH_ARM (AArch32)
)

func seccompData(nr, arch uint32, arg0 uint64) []byte {
	b := make([]byte, 64) // sizeof(struct seccomp_data)
	binary.BigEndian.PutUint32(b[offNr:], nr)
	binary.BigEndian.PutUint32(b[offArch:], arch)
	binary.BigEndian.PutUint32(b[offArg0Low:], uint32(arg0))
	binary.BigEndian.PutUint32(b[offArg0High:], uint32(arg0>>32))
	return b
}

type vm struct {
	t    *testing.T
	m    *bpf.VM
	arch uint32
}

func newVM(t *testing.T, a archSpec) *vm {
	t.Helper()
	prog, err := buildFilter(a)
	if err != nil {
		t.Fatal(err)
	}
	m, err := bpf.NewVM(prog)
	if err != nil {
		t.Fatal(err)
	}
	return &vm{t: t, m: m, arch: a.audit}
}

// run returns the filter's verdict for a call nr(arg0) of the given arch.
func (v *vm) run(nr, arch uint32, arg0 uint64) uint32 {
	v.t.Helper()
	ret, err := v.m.Run(seccompData(nr, arch, arg0))
	if err != nil {
		v.t.Fatal(err)
	}
	return uint32(ret)
}

func verdict(r uint32) string {
	switch r {
	case retAllow:
		return "ALLOW"
	case retEPERM:
		return "EPERM"
	case retENOSYS:
		return "ENOSYS"
	case retKill:
		return "KILL_PROCESS"
	}
	return fmt.Sprintf("%#x", r)
}

func TestFilterAllowsEverydayCalls(t *testing.T) {
	v := newVM(t, *nativeArch)
	for _, tt := range []struct {
		name string
		nr   uint32
	}{
		{"read", unix.SYS_READ}, {"write", unix.SYS_WRITE}, {"openat", unix.SYS_OPENAT},
		{"execve", unix.SYS_EXECVE}, {"execveat", unix.SYS_EXECVEAT}, {"mmap", unix.SYS_MMAP},
		{"futex", unix.SYS_FUTEX}, {"exit_group", unix.SYS_EXIT_GROUP}, {"getpid", unix.SYS_GETPID},
		{"setuid", unix.SYS_SETUID}, {"setgroups", unix.SYS_SETGROUPS}, {"capset", unix.SYS_CAPSET},
		{"prctl", unix.SYS_PRCTL}, {"seccomp", unix.SYS_SECCOMP}, {"socket", unix.SYS_SOCKET},
		{"wait4", unix.SYS_WAIT4}, {"kill", unix.SYS_KILL}, {"fchownat", unix.SYS_FCHOWNAT},
		{"sethostname", unix.SYS_SETHOSTNAME}, {"chroot", unix.SYS_CHROOT}, {"mknodat", unix.SYS_MKNODAT},
		{"pidfd_open", unix.SYS_PIDFD_OPEN}, {"rt_sigreturn", unix.SYS_RT_SIGRETURN},
	} {
		if got := v.run(tt.nr, v.arch, 0); got != retAllow {
			t.Errorf("%s: %s, want ALLOW", tt.name, verdict(got))
		}
	}
}

func TestFilterDeniesDangerousCalls(t *testing.T) {
	v := newVM(t, *nativeArch)
	names := map[string]bool{}
	for _, s := range nativeArch.denied {
		names[s.name] = true
		if got := v.run(s.nr, v.arch, 0); got != retEPERM {
			t.Errorf("%s (%d): %s, want EPERM", s.name, s.nr, verdict(got))
		}
	}
	required := []string{
		"acct", "add_key", "bpf", "clock_adjtime", "clock_settime", "delete_module", "finit_module",
		"init_module", "kcmp", "kexec_file_load", "kexec_load", "keyctl", "lookup_dcookie", "mount",
		"move_mount", "fsopen", "fsconfig", "fsmount", "fspick", "open_tree", "name_to_handle_at",
		"open_by_handle_at", "perf_event_open", "pivot_root", "process_vm_readv", "process_vm_writev",
		"ptrace", "quotactl", "reboot", "request_key", "setns", "settimeofday", "swapon", "swapoff",
		"umount2", "unshare", "userfaultfd",
	}
	if nativeArch.x32 { // amd64
		required = append(required, "ioperm", "iopl", "uselib", "ustat")
	}
	for _, n := range required {
		if !names[n] {
			t.Errorf("%s is not in the deny list", n)
		}
	}
	seen := map[uint32]string{}
	for _, s := range nativeArch.denied {
		if prev, dup := seen[s.nr]; dup {
			t.Errorf("%s and %s have the same number %d", prev, s.name, s.nr)
		}
		seen[s.nr] = s.name
		if s.nr == nativeArch.clone || s.nr == nativeArch.clone3 || s.nr == unix.SYS_EXECVE {
			t.Errorf("%s must not be in the deny list", s.name)
		}
	}
}

// A call of another ABI kills the process, whatever its number.
func TestFilterKillsForeignArchitectures(t *testing.T) {
	v := newVM(t, *nativeArch)
	for _, arch := range []uint32{auditArchI386, auditArchARM, unix.AUDIT_ARCH_X86_64, unix.AUDIT_ARCH_AARCH64, 0} {
		if arch == v.arch {
			continue
		}
		for _, nr := range []uint32{unix.SYS_GETPID, unix.SYS_READ, unix.SYS_KEYCTL, 0, 11} {
			if got := v.run(nr, arch, 0); got != retKill {
				t.Errorf("arch %#x nr %d: %s, want KILL_PROCESS", arch, nr, verdict(got))
			}
		}
	}
}

func TestFilterX32(t *testing.T) {
	v := newVM(t, *nativeArch)
	if !nativeArch.x32 {
		t.Skipf("no x32 ABI on %s", nativeArch.name)
	}
	for _, nr := range []uint32{unix.SYS_GETPID, unix.SYS_READ, unix.SYS_EXECVE, 0, 512, 0xffffffff} {
		if got := v.run(x32SyscallBit|nr, v.arch, 0); got != retEPERM {
			t.Errorf("x32 nr %#x: %s, want EPERM", x32SyscallBit|nr, verdict(got))
		}
	}
}

func TestFilterClone(t *testing.T) {
	v := newVM(t, *nativeArch)
	allowed := map[string]uint64{
		// Go's newosproc.
		"thread": unix.CLONE_VM | unix.CLONE_FS | unix.CLONE_FILES | unix.CLONE_SIGHAND |
			unix.CLONE_SYSVSEM | unix.CLONE_THREAD,
		"fork":  uint64(unix.SIGCHLD),
		"vfork": unix.CLONE_VM | unix.CLONE_VFORK | uint64(unix.SIGCHLD),
		// syscall.ForkExec with a pidfd (os.StartProcess).
		"vfork with pidfd": unix.CLONE_VM | unix.CLONE_VFORK | unix.CLONE_PIDFD | uint64(unix.SIGCHLD),
		// glibc's fork.
		"glibc fork": unix.CLONE_CHILD_SETTID | unix.CLONE_CHILD_CLEARTID | uint64(unix.SIGCHLD),
		// clone(2) reads only the low 32 bits of its flags.
		"high bits": 1<<40 | 1<<62 | uint64(unix.SIGCHLD),
		// 0x80 is CLONE_NEWTIME only for clone3 and unshare: here, part of
		// the exit signal.
		"signal 0x80": 0x80,
	}
	for name, flags := range allowed {
		if got := v.run(nativeArch.clone, v.arch, flags); got != retAllow {
			t.Errorf("clone %s (%#x): %s, want ALLOW", name, flags, verdict(got))
		}
	}
	news := []uint64{unix.CLONE_NEWNS, unix.CLONE_NEWCGROUP, unix.CLONE_NEWUTS, unix.CLONE_NEWIPC,
		unix.CLONE_NEWUSER, unix.CLONE_NEWPID, unix.CLONE_NEWNET}
	for _, f := range news {
		for _, flags := range []uint64{f, f | uint64(unix.SIGCHLD), f | allowed["thread"], f | 1<<40} {
			if got := v.run(nativeArch.clone, v.arch, flags); got != retEPERM {
				t.Errorf("clone %#x: %s, want EPERM", flags, verdict(got))
			}
		}
	}
	if got := v.run(nativeArch.clone, v.arch, cloneNewMask); got != retEPERM {
		t.Errorf("clone with every CLONE_NEW* flag: %s, want EPERM", verdict(got))
	}
	// clone3: flags out of reach, ENOSYS whatever its arguments.
	for _, arg := range []uint64{0, 0x7ffd0000, ^uint64(0)} {
		if got := v.run(nativeArch.clone3, v.arch, arg); got != retENOSYS {
			t.Errorf("clone3(%#x): %s, want ENOSYS", arg, verdict(got))
		}
	}
	// The argument check only applies to clone.
	if got := v.run(unix.SYS_GETPID, v.arch, unix.CLONE_NEWNS); got != retAllow {
		t.Errorf("getpid with CLONE_NEWNS in args[0]: %s, want ALLOW", verdict(got))
	}
}

// The builder on a synthetic architecture without x32, and its limits.
func TestBuildFilterSynthetic(t *testing.T) {
	a := archSpec{name: "test", audit: 0xc0001234, clone: 10, clone3: 11,
		denied: []syscallNr{{"a", 20}, {"b", 21}, {"c", 0}}}
	v := newVM(t, a)
	for _, tt := range []struct {
		nr   uint32
		arch uint32
		arg0 uint64
		want uint32
	}{
		{20, a.audit, 0, retEPERM},
		{21, a.audit, 0, retEPERM},
		{0, a.audit, 0, retEPERM},
		{22, a.audit, 0, retAllow},
		{x32SyscallBit | 22, a.audit, 0, retAllow}, // no x32 check
		{11, a.audit, 0, retENOSYS},
		{10, a.audit, unix.CLONE_NEWPID, retEPERM},
		{10, a.audit, uint64(unix.SIGCHLD), retAllow},
		{20, unix.AUDIT_ARCH_X86_64, 0, retKill},
	} {
		if got := v.run(tt.nr, tt.arch, tt.arg0); got != tt.want {
			t.Errorf("nr %#x arch %#x arg0 %#x: %s, want %s", tt.nr, tt.arch, tt.arg0, verdict(got), verdict(tt.want))
		}
	}
	// Too many entries for an 8-bit jump to "deny".
	for i := 0; i < 300; i++ {
		a.denied = append(a.denied, syscallNr{fmt.Sprint(i), uint32(1000 + i)})
	}
	if _, err := buildFilter(a); err == nil {
		t.Error("buildFilter with 303 denied calls: want a jump length error")
	}
}

// The assembled filter starts with the arch check and ends with EPERM.
func TestDefaultFilterAssembled(t *testing.T) {
	prog, err := defaultFilter()
	if err != nil {
		t.Fatal(err)
	}
	const (
		ldAbsW = unix.BPF_LD | unix.BPF_W | unix.BPF_ABS
		retK   = unix.BPF_RET | unix.BPF_K
		jeqK   = unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K
	)
	if first := prog[0]; first.Code != ldAbsW || first.K != offArch {
		t.Errorf("first instruction %+v, want ld [4]", first)
	}
	if second := prog[1]; second.Code != jeqK || second.K != nativeArch.audit || second.Jt != 1 || second.Jf != 0 {
		t.Errorf("second instruction %+v, want jeq #%#x, 1, 0", second, nativeArch.audit)
	}
	if last := prog[len(prog)-1]; last.Code != retK || last.K != retEPERM {
		t.Errorf("last instruction %+v, want ret #ERRNO(EPERM)", last)
	}
	if n := len(prog); n < 40 || n > 100 {
		t.Errorf("%d instructions", n)
	}
	// The machine code, disassembled, behaves like buildFilter's program.
	ins := make([]bpf.Instruction, len(prog))
	for i, f := range prog {
		ins[i] = bpf.RawInstruction{Op: f.Code, Jt: f.Jt, Jf: f.Jf, K: f.K}.Disassemble()
	}
	m, err := bpf.NewVM(ins)
	if err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		nr   uint32
		arch uint32
		arg0 uint64
		want uint32
	}{
		{unix.SYS_GETPID, nativeArch.audit, 0, retAllow},
		{unix.SYS_KEYCTL, nativeArch.audit, 0, retEPERM},
		{nativeArch.clone3, nativeArch.audit, 0, retENOSYS},
		{nativeArch.clone, nativeArch.audit, unix.CLONE_NEWUSER, retEPERM},
		{nativeArch.clone, nativeArch.audit, uint64(unix.SIGCHLD), retAllow},
		{unix.SYS_GETPID, auditArchI386, 0, retKill},
	} {
		got, err := m.Run(seccompData(tt.nr, tt.arch, tt.arg0))
		if err != nil || uint32(got) != tt.want {
			t.Errorf("assembled filter, nr %d arch %#x: %s (%v), want %s", tt.nr, tt.arch, verdict(uint32(got)), err, verdict(tt.want))
		}
	}
}

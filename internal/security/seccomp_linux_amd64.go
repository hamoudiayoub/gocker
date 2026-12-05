package security

import "golang.org/x/sys/unix"

// nativeArch is x86-64. vm86 and vm86old only exist in the i386 table,
// which the architecture check already refuses.
var nativeArch = &archSpec{
	name:   "amd64",
	audit:  unix.AUDIT_ARCH_X86_64,
	x32:    true,
	clone:  unix.SYS_CLONE,
	clone3: unix.SYS_CLONE3,
	denied: append(commonDenied[:len(commonDenied):len(commonDenied)],
		syscallNr{"ioperm", unix.SYS_IOPERM},
		syscallNr{"iopl", unix.SYS_IOPL},
		syscallNr{"uselib", unix.SYS_USELIB},
		syscallNr{"ustat", unix.SYS_USTAT},
	),
}

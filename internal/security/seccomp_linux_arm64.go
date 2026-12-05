package security

import "golang.org/x/sys/unix"

// nativeArch is AArch64, whose generic system call table has no ioperm,
// iopl, uselib, ustat or vm86.
var nativeArch = &archSpec{
	name:   "arm64",
	audit:  unix.AUDIT_ARCH_AARCH64,
	clone:  unix.SYS_CLONE,
	clone3: unix.SYS_CLONE3,
	denied: commonDenied,
}

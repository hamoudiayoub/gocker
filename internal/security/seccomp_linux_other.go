//go:build linux && !amd64 && !arm64

package security

// nativeArch is nil: no default filter on this architecture (Finalize
// fails unless seccomp is unconfined).
var nativeArch *archSpec

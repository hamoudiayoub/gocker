// Package integration holds black-box tests of the gocker binary.
//
// The tests sit behind the "integration" build tag. They need root on Linux,
// create namespaces and mounts, and must only run in a disposable VM or in CI:
//
//	sudo -E env "PATH=$PATH" go test -tags integration -count=1 -v ./test/integration/...
//
// TestMain builds gocker and the static probe in ./probe. Every test copies
// the probe alone into a fresh rootfs, points GOCKER_ROOT at a fresh state
// directory, runs the probe as the container process and checks what it saw.
// After each test, no host mount may reference the rootfs or GOCKER_ROOT.
package integration

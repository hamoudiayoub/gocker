//go:build integration && linux

package integration

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"
)

var (
	// gockerBin is the gocker binary built by TestMain.
	gockerBin string
	// probeBin is the static probe built by TestMain, alone in its directory.
	probeBin string
)

// hostOnlyVar is set in gocker's own environment: it must not leak into
// the container, whose environment comes only from the config (-e).
const hostOnlyVar = "GOCKER_IT_HOST_ONLY"

// commandTimeout bounds every gocker invocation.
const commandTimeout = 60 * time.Second

var shortIDRe = regexp.MustCompile(`^[0-9a-f]{12}$`)

func TestMain(m *testing.M) {
	if runtime.GOOS != "linux" || os.Geteuid() != 0 {
		fmt.Println("integration tests skipped: they need root on Linux (disposable VM or CI only)")
		os.Exit(0)
	}
	os.Exit(runMain(m))
}

func runMain(m *testing.M) int {
	tmp, err := os.MkdirTemp("", "gocker-it-bin-")
	if err != nil {
		fmt.Fprintln(os.Stderr, "integration:", err)
		return 1
	}
	defer func() {
		if err := removeTree(tmp); err != nil {
			fmt.Fprintln(os.Stderr, "integration:", err)
		}
	}()

	probeDir := filepath.Join(tmp, "probe-rootfs")
	if err := os.Mkdir(probeDir, 0o755); err != nil {
		fmt.Fprintln(os.Stderr, "integration:", err)
		return 1
	}
	probeBin = filepath.Join(probeDir, "probe")

	// Prebuilt binaries (GOCKER_IT_BIN, GOCKER_IT_PROBE) let the tests run on
	// a machine without Go, e.g. a test binary cross-compiled on Windows and
	// run in a VM. Otherwise both are built from the module.
	if bin, probe := os.Getenv("GOCKER_IT_BIN"), os.Getenv("GOCKER_IT_PROBE"); bin != "" && probe != "" {
		gockerBin = bin
		if err := copyExecutable(probe, probeBin); err != nil {
			fmt.Fprintln(os.Stderr, "integration:", err)
			return 1
		}
		return m.Run()
	}

	modRoot, err := moduleRoot()
	if err != nil {
		fmt.Fprintln(os.Stderr, "integration:", err)
		return 1
	}
	gockerBin = filepath.Join(tmp, "gocker")
	if err := goBuild(modRoot, nil, "-o", gockerBin, "./cmd/gocker"); err != nil {
		fmt.Fprintln(os.Stderr, "integration:", err)
		return 1
	}
	if err := goBuild(modRoot, []string{"CGO_ENABLED=0"}, "-o", probeBin, "./test/integration/probe"); err != nil {
		fmt.Fprintln(os.Stderr, "integration:", err)
		return 1
	}
	return m.Run()
}

// copyExecutable copies the file src to dst with mode 0755.
func copyExecutable(src, dst string) error {
	data, err := os.ReadFile(src)
	if err != nil {
		return fmt.Errorf("read %s: %w", src, err)
	}
	if err := os.WriteFile(dst, data, 0o755); err != nil {
		return fmt.Errorf("write %s: %w", dst, err)
	}
	return nil
}

// moduleRoot returns the directory holding go.mod.
func moduleRoot() (string, error) {
	out, err := exec.Command("go", "env", "GOMOD").Output()
	if err != nil {
		return "", fmt.Errorf("go env GOMOD: %w", err)
	}
	gomod := strings.TrimSpace(string(out))
	if gomod == "" || gomod == os.DevNull {
		return "", errors.New("go env GOMOD: not inside the gocker module")
	}
	return filepath.Dir(gomod), nil
}

func goBuild(dir string, extraEnv []string, args ...string) error {
	cmd := exec.Command("go", append([]string{"build"}, args...)...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), extraEnv...)
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("go build %s: %v\n%s", strings.Join(args, " "), err, out)
	}
	return nil
}

// env is the sandbox of one test: a fresh rootfs holding only /probe and a
// fresh GOCKER_ROOT.
type env struct {
	t      *testing.T
	rootfs string
	root   string // GOCKER_ROOT
}

func newEnv(t *testing.T) *env {
	t.Helper()
	base, err := os.MkdirTemp("", "gocker-it-")
	if err != nil {
		t.Fatal(err)
	}
	if base, err = filepath.EvalSymlinks(base); err != nil {
		t.Fatal(err)
	}
	// Cleanups run last-registered first: the leak check below runs before
	// this removal, and removeTree refuses to delete anything still mounted.
	t.Cleanup(func() {
		if err := removeTree(base); err != nil {
			t.Error(err)
		}
	})
	e := &env{t: t, rootfs: filepath.Join(base, "rootfs"), root: filepath.Join(base, "state")}
	if err := os.Mkdir(e.rootfs, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(e.root, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := copyFile(probeBin, filepath.Join(e.rootfs, "probe"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { e.checkNoMountLeak() })
	return e
}

// result is the outcome of one gocker invocation.
type result struct {
	args   []string
	stdout string
	stderr string
	code   int
}

func (r result) String() string {
	return fmt.Sprintf("gocker %s: exit %d\nstdout: %q\nstderr: %q",
		strings.Join(r.args, " "), r.code, r.stdout, r.stderr)
}

// gocker runs the gocker binary with GOCKER_ROOT pointing at the test's
// state directory. stdin is empty unless given.
func (e *env) gocker(stdin string, args ...string) result {
	e.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), commandTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, gockerBin, args...)
	cmd.Env = append(hostEnv(), "GOCKER_ROOT="+e.root, hostOnlyVar+"=1")
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	// The container may keep our pipes open if gocker dies first.
	cmd.WaitDelay = 5 * time.Second
	err := cmd.Run()
	r := result{args: args, stdout: stdout.String(), stderr: stderr.String()}
	if ctx.Err() != nil {
		e.t.Fatalf("timed out after %v\n%s", commandTimeout, r)
	}
	var exitErr *exec.ExitError
	switch {
	case err == nil:
	case errors.As(err, &exitErr):
		r.code = exitErr.ExitCode()
	default:
		e.t.Fatalf("gocker %s: %v", strings.Join(args, " "), err)
	}
	e.t.Logf("%s", r)
	return r
}

// runProbe runs `gocker run --rootfs <rootfs> <flags...> /probe <probeArgs...>`.
func (e *env) runProbe(flags []string, probeArgs ...string) result {
	e.t.Helper()
	return e.runProbeStdin("", flags, probeArgs...)
}

func (e *env) runProbeStdin(stdin string, flags []string, probeArgs ...string) result {
	e.t.Helper()
	args := append([]string{"run", "--rootfs", e.rootfs}, flags...)
	args = append(args, "/probe")
	return e.gocker(stdin, append(args, probeArgs...)...)
}

// mustRun runs gocker and fails the test unless it exits 0.
func (e *env) mustRun(args ...string) result {
	e.t.Helper()
	r := e.gocker("", args...)
	if r.code != 0 {
		e.t.Fatalf("want exit 0\n%s", r)
	}
	return r
}

// psIDs returns the output of `gocker ps -q` (with -a when all is set),
// checking that every line is a 12-character short ID.
func (e *env) psIDs(all bool) []string {
	e.t.Helper()
	args := []string{"ps", "-q"}
	if all {
		args = []string{"ps", "-a", "-q"}
	}
	r := e.mustRun(args...)
	ids := lines(r.stdout)
	for _, id := range ids {
		if !shortIDRe.MatchString(id) {
			e.t.Errorf("ps -q: %q is not a 12-character short ID", id)
		}
	}
	return ids
}

// checkContainersDirEmpty checks that no container is left on disk
// (<GOCKER_ROOT>/containers, see paths.ContainersDir).
func (e *env) checkContainersDirEmpty() {
	e.t.Helper()
	entries, err := os.ReadDir(filepath.Join(e.root, "containers"))
	if errors.Is(err, fs.ErrNotExist) {
		return
	}
	if err != nil {
		e.t.Fatal(err)
	}
	for _, de := range entries {
		// The store-wide name lock (container.Store.Create) is meant to stay.
		if de.Name() == ".lock" && !de.IsDir() {
			continue
		}
		e.t.Errorf("container directory left behind: %s", de.Name())
	}
}

// checkNoMountLeak fails the test if any host mount references the rootfs
// or GOCKER_ROOT.
func (e *env) checkNoMountLeak() {
	e.t.Helper()
	leaked, err := mountsReferencing(e.rootfs, e.root)
	if err != nil {
		e.t.Error(err)
		return
	}
	for _, l := range leaked {
		e.t.Errorf("mount leaked onto the host: %s", l)
	}
}

// mountsReferencing returns the lines of the host's mountinfo that mention
// one of paths (as a whole path or a parent of the path).
func mountsReferencing(paths ...string) ([]string, error) {
	data, err := os.ReadFile("/proc/self/mountinfo")
	if err != nil {
		return nil, err
	}
	var out []string
	for _, line := range strings.Split(string(data), "\n") {
		padded := line + " "
		for _, p := range paths {
			if strings.Contains(padded, p+" ") || strings.Contains(line, p+"/") {
				out = append(out, line)
				break
			}
		}
	}
	return out, nil
}

// removeTree deletes dir, refusing if anything below it is still mounted or
// lives on another filesystem: deleting through a leaked bind mount of the
// old root would wipe the host.
func removeTree(dir string) error {
	leaked, err := mountsReferencing(dir)
	if err != nil {
		return err
	}
	if len(leaked) > 0 {
		return fmt.Errorf("not removing %s, still mounted:\n%s", dir, strings.Join(leaked, "\n"))
	}
	var top syscall.Stat_t
	if err := syscall.Lstat(dir, &top); err != nil {
		return fmt.Errorf("stat %s: %w", dir, err)
	}
	err = filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || !d.IsDir() {
			return err
		}
		var st syscall.Stat_t
		if err := syscall.Lstat(p, &st); err != nil {
			return err
		}
		if st.Dev != top.Dev {
			return fmt.Errorf("%s is on another filesystem", p)
		}
		return nil
	})
	if err != nil {
		return fmt.Errorf("not removing %s: %w", dir, err)
	}
	return os.RemoveAll(dir)
}

func copyFile(src, dst string, perm os.FileMode) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_EXCL|os.O_WRONLY, perm)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		return err
	}
	return out.Close()
}

// hostEnv is the test's environment without GOCKER_ROOT.
func hostEnv() []string {
	var out []string
	for _, kv := range os.Environ() {
		if !strings.HasPrefix(kv, "GOCKER_ROOT=") {
			out = append(out, kv)
		}
	}
	return out
}

// lines splits s into non-empty lines.
func lines(s string) []string {
	var out []string
	for _, l := range strings.Split(s, "\n") {
		if l = strings.TrimRight(l, "\r"); l != "" {
			out = append(out, l)
		}
	}
	return out
}

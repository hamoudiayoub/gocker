//go:build integration && linux

package integration

import (
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"sort"
	"strconv"
	"strings"
	"testing"
)

func TestPIDIsOne(t *testing.T) {
	e := newEnv(t)
	r := e.runProbe(nil, "pid")
	if r.code != 0 || strings.TrimSpace(r.stdout) != "1" {
		t.Errorf("want PID 1 and exit 0\n%s", r)
	}
}

func TestProcessIsolation(t *testing.T) {
	e := newEnv(t)
	r := e.runProbe(nil, "ps")
	if got := lines(r.stdout); r.code != 0 || !reflect.DeepEqual(got, []string{"1"}) {
		t.Errorf("/proc must list only PID 1, got %q\n%s", got, r)
	}
}

func TestHostnameIsolation(t *testing.T) {
	e := newEnv(t)
	before, err := os.Hostname()
	if err != nil {
		t.Fatal(err)
	}
	want := "box"
	if before == want {
		want = "gocker-box"
	}
	r := e.runProbe([]string{"--hostname", want}, "hostname")
	if r.code != 0 || strings.TrimSpace(r.stdout) != want {
		t.Errorf("want hostname %q\n%s", want, r)
	}
	after, err := os.Hostname()
	if err != nil {
		t.Fatal(err)
	}
	if after != before {
		t.Errorf("host hostname changed from %q to %q", before, after)
	}
}

func TestDefaultHostnameIsShortID(t *testing.T) {
	e := newEnv(t)
	r := e.runProbe(nil, "hostname")
	if r.code != 0 {
		t.Fatalf("want exit 0\n%s", r)
	}
	ids := e.psIDs(true)
	if len(ids) != 1 {
		t.Fatalf("ps -a -q: want exactly one container, got %q", ids)
	}
	if got := strings.TrimSpace(r.stdout); got != ids[0] {
		t.Errorf("default hostname = %q, want the short ID %q", got, ids[0])
	}
}

func TestRootListing(t *testing.T) {
	e := newEnv(t)
	// etc holds the mount targets of /etc/hosts, /etc/hostname and
	// /etc/resolv.conf (phase 4), created in the rootfs if missing.
	want := []string{"dev", "etc", "probe", "proc", "sys"}
	r := e.runProbe(nil, "ls", "/")
	if got := lines(r.stdout); r.code != 0 || !reflect.DeepEqual(got, want) {
		t.Errorf("ls / = %q, want %q\n%s", got, want, r)
	}

	// Seen from the host afterwards: the mount points exist (empty) and the
	// pivot_root put_old directory was removed.
	entries, err := os.ReadDir(e.rootfs)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, de := range entries {
		names = append(names, de.Name())
	}
	if !reflect.DeepEqual(names, want) {
		t.Errorf("rootfs on the host after the run = %q, want %q", names, want)
	}
	for _, d := range []string{"dev", "proc", "sys"} {
		sub, err := os.ReadDir(filepath.Join(e.rootfs, d))
		if err != nil {
			t.Error(err)
			continue
		}
		for _, de := range sub {
			t.Errorf("%s/%s written through to the host rootfs", d, de.Name())
		}
	}
}

func TestDevContents(t *testing.T) {
	e := newEnv(t)
	want := []string{
		"fd", "full", "null", "ptmx", "pts", "random", "shm",
		"stderr", "stdin", "stdout", "tty", "urandom", "zero",
	}
	sort.Strings(want)
	r := e.runProbe(nil, "ls", "/dev")
	if got := lines(r.stdout); r.code != 0 || !reflect.DeepEqual(got, want) {
		t.Errorf("ls /dev = %q, want %q\n%s", got, want, r)
	}
	r = e.runProbe(nil, "cat", "/dev/null")
	if r.code != 0 || r.stdout != "" {
		t.Errorf("cat /dev/null: want empty output and exit 0\n%s", r)
	}
}

// Phase 5 masks: each is mounted only when the kernel provides the path, so
// it is expected exactly when the same path exists on the host.
var (
	// maskedDirs get an empty read-only tmpfs.
	maskedDirs = []string{"/proc/acpi", "/proc/asound", "/proc/scsi", "/sys/firmware", "/sys/devices/virtual/powercap"}
	// maskedFiles get the container's /dev/null bound on top.
	maskedFiles = []string{"/proc/kcore", "/proc/keys", "/proc/latency_stats", "/proc/sched_debug", "/proc/timer_list", "/proc/timer_stats"}
	// readOnlyPaths are bound on themselves read-only.
	readOnlyPaths = []string{"/proc/bus", "/proc/fs", "/proc/irq", "/proc/sys", "/proc/sysrq-trigger"}
)

// TestContainerMounts checks the container's own mount table: exactly the
// rootfs, /proc, /dev, /dev/pts, /dev/shm, a read-only /sys and a read-only
// /sys/fs/cgroup, the /etc files, and the phase 5 masks; nothing from the
// host and no leftover old root.
func TestContainerMounts(t *testing.T) {
	e := newEnv(t)
	r := e.runProbe(nil, "cat", "/proc/self/mountinfo")
	if r.code != 0 {
		t.Fatalf("want exit 0\n%s", r)
	}
	devices := map[string]bool{}
	for _, d := range []string{"null", "zero", "full", "random", "urandom", "tty"} {
		devices["/dev/"+d] = true // bind-mounted when mknod is denied
	}
	want := map[string]bool{
		"/": true, "/proc": true, "/dev": true, "/dev/pts": true, "/dev/shm": true, "/sys": true,
		"/sys/fs/cgroup": true, // phase 2: the container's own cgroup2, read-only
		// phase 4: per-container files bind-mounted on /etc
		"/etc/hosts": true, "/etc/hostname": true, "/etc/resolv.conf": true,
	}
	mustBeRO := map[string]bool{"/sys": true, "/sys/fs/cgroup": true}
	for _, group := range [][]string{maskedDirs, maskedFiles, readOnlyPaths} {
		for _, p := range group {
			if _, err := os.Lstat(p); err == nil {
				want[p] = true
			}
		}
	}
	for _, p := range append(append([]string{}, maskedDirs...), readOnlyPaths...) {
		mustBeRO[p] = true
	}
	got := map[string]bool{}
	for _, line := range lines(r.stdout) {
		f := strings.Fields(line)
		if len(f) < 6 {
			t.Errorf("malformed mountinfo line %q", line)
			continue
		}
		mp, opts := f[4], strings.Split(f[5], ",")
		got[mp] = true
		if !want[mp] && !devices[mp] {
			t.Errorf("unexpected mount in the container: %s", line)
		}
		if mustBeRO[mp] && !slices.Contains(opts, "ro") {
			t.Errorf("%s is not read-only: %s", mp, line)
		}
	}
	for mp := range want {
		if !got[mp] {
			t.Errorf("%s is not mounted in the container", mp)
		}
	}
}

func TestExitCode(t *testing.T) {
	e := newEnv(t)
	for _, want := range []int{0, 3, 42} {
		if r := e.runProbe(nil, "exit", strconv.Itoa(want)); r.code != want {
			t.Errorf("want exit %d\n%s", want, r)
		}
	}
}

func TestCommandErrors(t *testing.T) {
	e := newEnv(t)
	if err := os.WriteFile(filepath.Join(e.rootfs, "notexec"), []byte("#!/probe\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		cmd  string
		want int
	}{
		{"/does-not-exist", 127},
		{"does-not-exist", 127},
		{"/notexec", 126},
	}
	for _, tt := range tests {
		r := e.gocker("", "run", "--rootfs", e.rootfs, tt.cmd)
		if r.code != tt.want {
			t.Errorf("%s: want exit %d\n%s", tt.cmd, tt.want, r)
		}
		if r.stdout != "" {
			t.Errorf("%s: stdout must carry only the container's output\n%s", tt.cmd, r)
		}
	}
}

func TestStderrPassthrough(t *testing.T) {
	e := newEnv(t)
	// Flags after the command belong to the command, not to gocker.
	r := e.runProbe(nil, "echo-stderr", "hello", "--name", "x", "-e", "--rm")
	if r.code != 0 || r.stdout != "" || r.stderr != "hello --name x -e --rm\n" {
		t.Errorf("want the message on stderr only, nothing else\n%s", r)
	}
}

func TestEnv(t *testing.T) {
	e := newEnv(t)
	r := e.runProbe([]string{"-e", "FOO=bar", "-e", "EMPTY=", "-e", "SPACED=a b"}, "env")
	if r.code != 0 {
		t.Fatalf("want exit 0\n%s", r)
	}
	got := lines(r.stdout)
	for _, kv := range []string{"FOO=bar", "EMPTY=", "SPACED=a b"} {
		if !slices.Contains(got, kv) {
			t.Errorf("%q missing from the container environment %q", kv, got)
		}
	}
	for _, kv := range got {
		if strings.HasPrefix(kv, hostOnlyVar+"=") || strings.HasPrefix(kv, "_GOCKER") || strings.HasPrefix(kv, "GOCKER_ROOT=") {
			t.Errorf("host/runtime variable leaked into the container: %q", kv)
		}
	}
}

func TestWorkingDir(t *testing.T) {
	e := newEnv(t)
	if r := e.runProbe(nil, "pwd"); r.code != 0 || strings.TrimSpace(r.stdout) != "/" {
		t.Errorf("default working directory: want /\n%s", r)
	}
	if r := e.runProbe([]string{"-w", "/dev"}, "pwd"); r.code != 0 || strings.TrimSpace(r.stdout) != "/dev" {
		t.Errorf("-w /dev: want /dev\n%s", r)
	}
}

func TestInteractiveStdin(t *testing.T) {
	e := newEnv(t)
	const in = "hello from stdin\n"
	r := e.runProbeStdin(in, []string{"-i"}, "cat", "/dev/stdin")
	if r.code != 0 || r.stdout != in {
		t.Errorf("-i: want stdin echoed back\n%s", r)
	}
}

func TestNetworkNone(t *testing.T) {
	e := newEnv(t)
	tests := []struct {
		flags []string
		want  []string
	}{
		{nil, []string{"eth0", "lo"}}, // phase 4: bridge is the default
		{[]string{"--network", "none"}, []string{"lo"}},
	}
	for _, tt := range tests {
		r := e.runProbe(tt.flags, "ls", "/sys/class/net")
		if got := lines(r.stdout); r.code != 0 || !reflect.DeepEqual(got, tt.want) {
			t.Errorf("flags %q: want %q, got %q\n%s", tt.flags, tt.want, got, r)
		}
	}
}

func TestNetworkHost(t *testing.T) {
	e := newEnv(t)
	entries, err := os.ReadDir("/sys/class/net")
	if err != nil {
		t.Fatal(err)
	}
	var want []string
	for _, de := range entries {
		want = append(want, de.Name())
	}
	r := e.runProbe([]string{"--network", "host"}, "ls", "/sys/class/net")
	if got := lines(r.stdout); r.code != 0 || !reflect.DeepEqual(got, want) {
		t.Errorf("--network host: want the host interfaces %q, got %q\n%s", want, got, r)
	}
}

func TestPsAndRm(t *testing.T) {
	e := newEnv(t)
	const name = "it-stopped"
	if r := e.runProbe([]string{"--name", name}, "exit", "3"); r.code != 3 {
		t.Fatalf("want exit 3\n%s", r)
	}

	if r := e.mustRun("ps"); strings.Contains(r.stdout, name) {
		t.Errorf("ps without -a lists the stopped container\n%s", r)
	}
	if ids := e.psIDs(false); len(ids) != 0 {
		t.Errorf("ps -q without -a: want nothing, got %q", ids)
	}
	r := e.mustRun("ps", "-a")
	line := ""
	for _, l := range lines(r.stdout) {
		if strings.Contains(l, name) {
			line = l
		}
	}
	if line == "" {
		t.Fatalf("ps -a does not list %s\n%s", name, r)
	}
	if !strings.Contains(line, "Exited (3)") && !strings.Contains(strings.ToLower(line), "stopped") {
		t.Errorf("ps -a: want status stopped / Exited (3), got %q", line)
	}
	ids := e.psIDs(true)
	if len(ids) != 1 {
		t.Fatalf("ps -a -q: want one container, got %q", ids)
	}
	if !strings.Contains(line, ids[0]) {
		t.Errorf("ps -a line %q does not show the short ID %s", line, ids[0])
	}

	// rm by name.
	e.mustRun("rm", name)
	if r := e.mustRun("ps", "-a"); strings.Contains(r.stdout, name) {
		t.Errorf("ps -a still lists %s after rm\n%s", name, r)
	}
	if ids := e.psIDs(true); len(ids) != 0 {
		t.Errorf("ps -a -q after rm: want nothing, got %q", ids)
	}
	e.checkContainersDirEmpty()

	// rm by short ID.
	if r := e.runProbe(nil, "exit", "0"); r.code != 0 {
		t.Fatalf("want exit 0\n%s", r)
	}
	ids = e.psIDs(true)
	if len(ids) != 1 {
		t.Fatalf("ps -a -q: want one container, got %q", ids)
	}
	e.mustRun("rm", ids[0])
	if ids := e.psIDs(true); len(ids) != 0 {
		t.Errorf("ps -a -q after rm <id>: want nothing, got %q", ids)
	}
	e.checkContainersDirEmpty()
}

func TestRunRm(t *testing.T) {
	e := newEnv(t)
	if r := e.runProbe([]string{"--rm"}, "pid"); r.code != 0 || strings.TrimSpace(r.stdout) != "1" {
		t.Errorf("--rm: want PID 1 and exit 0\n%s", r)
	}
	if r := e.runProbe([]string{"--rm"}, "exit", "5"); r.code != 5 {
		t.Errorf("--rm: want exit 5\n%s", r)
	}
	if ids := e.psIDs(true); len(ids) != 0 {
		t.Errorf("ps -a -q after --rm: want nothing, got %q", ids)
	}
	e.checkContainersDirEmpty()
}

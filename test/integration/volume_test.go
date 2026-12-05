//go:build integration && linux

package integration

// Phase 5: volumes (-v /host/path:/ctr[:ro], -v name:/ctr[:ro], gocker
// volume create|ls|inspect|rm) and the masked and read-only /proc and /sys
// paths. Volume mount points are resolved inside the rootfs with
// securejoin, so a symlink of the rootfs never sends a mount outside it.

import (
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// voFlags are added to every container of these tests: no bridge needed.
var voFlags = []string{"--rm", "--network", "none"}

// voRun runs the probe in a --rm container with one -v per spec.
func voRun(e *env, specs []string, probeArgs ...string) result {
	e.t.Helper()
	flags := append([]string(nil), voFlags...)
	for _, s := range specs {
		flags = append(flags, "-v", s)
	}
	return e.runProbe(flags, probeArgs...)
}

// voMustRun is voRun that fails the test unless the probe exits 0.
func voMustRun(e *env, specs []string, probeArgs ...string) result {
	e.t.Helper()
	r := voRun(e, specs, probeArgs...)
	if r.code != 0 {
		e.t.Fatalf("want exit 0\n%s", r)
	}
	return r
}

// voDir creates a directory next to the rootfs (removed with it) and
// returns its path.
func voDir(e *env, name string) string {
	e.t.Helper()
	p := filepath.Join(filepath.Dir(e.rootfs), name)
	if err := os.MkdirAll(p, 0o755); err != nil {
		e.t.Fatal(err)
	}
	return p
}

func voWrite(t *testing.T, p, content string) {
	t.Helper()
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func voRead(t *testing.T, p string) string {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// voMountinfo returns the container's mountinfo lines by mount point
// (`probe cat /proc/self/mountinfo` with the given -v specs).
func voMountinfo(e *env, specs []string) map[string][]string {
	e.t.Helper()
	r := voMustRun(e, specs, "cat", "/proc/self/mountinfo")
	out := map[string][]string{}
	for _, l := range lines(r.stdout) {
		f := strings.Fields(l)
		if len(f) < 6 {
			e.t.Fatalf("malformed mountinfo line %q", l)
		}
		out[f[4]] = append(out[f[4]], l)
	}
	return out
}

// voOptions returns the per-mount options (field 6) of a mountinfo line.
func voOptions(line string) []string {
	f := strings.Fields(line)
	if len(f) < 6 {
		return nil
	}
	return strings.Split(f[5], ",")
}

// voReadOnlyFS is how the probe reports EROFS.
const voReadOnlyFS = "read-only file system"

func TestVolumeHostDirReadWrite(t *testing.T) {
	e := newEnv(t)
	host := voDir(e, "host")
	voWrite(t, filepath.Join(host, "f"), "orig")

	// Read-write by default: a file written in the container lands on the host.
	voMustRun(e, []string{host + ":/data"}, "write", "/data/new", "hi")
	if got := voRead(t, filepath.Join(host, "new")); got != "hi" {
		t.Errorf("host file written through the volume = %q, want hi", got)
	}
	if r := voMustRun(e, []string{host + ":/data:rw"}, "cat", "/data/f"); r.stdout != "orig" {
		t.Errorf("cat /data/f = %q, want orig\n%s", r.stdout, r)
	}

	// :ro: readable, but writes fail with EROFS and the host is unchanged.
	if r := voMustRun(e, []string{host + ":/data:ro"}, "cat", "/data/f"); r.stdout != "orig" {
		t.Errorf("cat /data/f (ro) = %q, want orig\n%s", r.stdout, r)
	}
	for _, p := range []string{"/data/f", "/data/other"} {
		r := voRun(e, []string{host + ":/data:ro"}, "write", p, "changed")
		if r.code == 0 || !strings.Contains(r.stderr, voReadOnlyFS) {
			t.Errorf("write %s on a read-only volume: want a failure with %q\n%s", p, voReadOnlyFS, r)
		}
	}
	if got := voRead(t, filepath.Join(host, "f")); got != "orig" {
		t.Errorf("host file after writes on a read-only volume = %q, want orig", got)
	}
	if _, err := os.Stat(filepath.Join(host, "other")); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("file created through a read-only volume: %v", err)
	}

	// The container's own mount table: /data, read-only only with :ro.
	for _, tc := range []struct {
		spec string
		ro   bool
	}{{host + ":/data", false}, {host + ":/data:ro", true}} {
		mi := voMountinfo(e, []string{tc.spec})
		got := mi["/data"]
		if len(got) != 1 {
			t.Errorf("-v %s: /data mounts = %q, want one", tc.spec, got)
			continue
		}
		if ro := slices.Contains(voOptions(got[0]), "ro"); ro != tc.ro {
			t.Errorf("-v %s: /data read-only = %v, want %v: %s", tc.spec, ro, tc.ro, got[0])
		}
	}
	e.checkContainersDirEmpty()
}

func TestVolumeHostFile(t *testing.T) {
	e := newEnv(t)
	host := voDir(e, "host")
	file := filepath.Join(host, "conf")
	voWrite(t, file, "hello\n")

	for _, dst := range []string{"/etc/x", "/new/dir/conf"} {
		for _, mode := range []string{"", ":ro"} {
			r := voMustRun(e, []string{file + ":" + dst + mode}, "cat", dst)
			if r.stdout != "hello\n" {
				t.Errorf("-v %s:%s%s: cat = %q, want hello", file, dst, mode, r.stdout)
			}
		}
	}
	// Read-write: the container writes the host file itself.
	voMustRun(e, []string{file + ":/etc/x"}, "write", "/etc/x", "bye\n")
	if got := voRead(t, file); got != "bye\n" {
		t.Errorf("host file = %q, want bye", got)
	}
	r := voRun(e, []string{file + ":/etc/x:ro"}, "write", "/etc/x", "no")
	if r.code == 0 || !strings.Contains(r.stderr, voReadOnlyFS) {
		t.Errorf("write on a read-only file volume: want %q\n%s", voReadOnlyFS, r)
	}
	if got := voRead(t, file); got != "bye\n" {
		t.Errorf("host file after a refused write = %q, want bye", got)
	}
	// The mount targets were created in the rootfs, empty.
	for _, p := range []string{"etc/x", "new/dir/conf"} {
		if fi, err := os.Lstat(filepath.Join(e.rootfs, p)); err != nil || !fi.Mode().IsRegular() || fi.Size() != 0 {
			t.Errorf("mount target %s in the rootfs: %v, %v; want an empty file", p, fi, err)
		}
	}
}

func TestVolumeNested(t *testing.T) {
	// The inner volume is given first: gocker mounts parents first anyway.
	e := newEnv(t)
	outer, inner := voDir(e, "outer"), voDir(e, "inner")
	voWrite(t, filepath.Join(outer, "o"), "outer")
	voWrite(t, filepath.Join(inner, "i"), "inner")
	specs := []string{inner + ":/data/sub:ro", outer + ":/data"}
	if r := voMustRun(e, specs, "cat", "/data/sub/i"); r.stdout != "inner" {
		t.Errorf("cat /data/sub/i = %q, want inner", r.stdout)
	}
	if r := voMustRun(e, specs, "cat", "/data/o"); r.stdout != "outer" {
		t.Errorf("cat /data/o = %q, want outer", r.stdout)
	}
	if r := voRun(e, specs, "write", "/data/sub/x", "x"); r.code == 0 {
		t.Errorf("write in the read-only inner volume: want a failure\n%s", r)
	}
	voMustRun(e, specs, "write", "/data/x", "x")
	if got := voRead(t, filepath.Join(outer, "x")); got != "x" {
		t.Errorf("outer volume file = %q, want x", got)
	}
}

func TestVolumeNamedSurvivesContainer(t *testing.T) {
	e := newEnv(t)
	voMustRun(e, []string{"data:/data"}, "write", "/data/x", "hi")
	if r := voMustRun(e, []string{"data:/data:ro"}, "cat", "/data/x"); r.stdout != "hi" {
		t.Errorf("second container reads %q, want hi", r.stdout)
	}
	e.checkContainersDirEmpty()

	r := e.mustRun("volume", "ls")
	if ls := lines(r.stdout); len(ls) != 2 || !slices.Equal(strings.Fields(ls[0]), []string{"DRIVER", "VOLUME", "NAME"}) ||
		!slices.Equal(strings.Fields(ls[1]), []string{"local", "data"}) {
		t.Errorf("volume ls: want the header and local data\n%s", r)
	}
	if r := e.mustRun("volume", "ls", "-q"); r.stdout != "data\n" {
		t.Errorf("volume ls -q = %q, want data", r.stdout)
	}
	r = e.mustRun("volume", "inspect", "data")
	var vols []struct{ Name, Mountpoint, CreatedAt string }
	if err := json.Unmarshal([]byte(r.stdout), &vols); err != nil {
		t.Fatalf("volume inspect: %v\n%s", err, r)
	}
	mp := filepath.Join(e.root, "volumes", "data", "_data")
	if len(vols) != 1 || vols[0].Name != "data" || vols[0].Mountpoint != mp || vols[0].CreatedAt == "" {
		t.Errorf("volume inspect = %+v, want data at %s", vols, mp)
	}
	if got := voRead(t, filepath.Join(mp, "x")); got != "hi" {
		t.Errorf("%s/x = %q, want hi", mp, got)
	}

	// A stopped container that mounts it keeps it from being removed.
	e.mustRun("run", "--rootfs", e.rootfs, "--network", "none", "--name", "vokeep", "-v", "data:/data", "/probe", "pid")
	r = e.gocker("", "volume", "rm", "data")
	if r.code != 1 || r.stdout != "" || !strings.Contains(r.stderr, "volume is in use") {
		t.Errorf("volume rm of a volume in use: want exit 1 and %q\n%s", "volume is in use", r)
	}
	if got := voRead(t, filepath.Join(mp, "x")); got != "hi" {
		t.Errorf("data after a refused rm = %q, want hi", got)
	}
	e.mustRun("rm", "vokeep")
	if r := e.mustRun("volume", "rm", "data"); r.stdout != "data\n" {
		t.Errorf("volume rm = %q, want data", r.stdout)
	}
	if r := e.mustRun("volume", "ls", "-q"); r.stdout != "" {
		t.Errorf("volume ls -q after rm = %q, want nothing", r.stdout)
	}
	if _, err := os.Stat(filepath.Join(e.root, "volumes", "data")); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("volume directory after rm: %v", err)
	}

	// Used again, it is created again, empty.
	if r := voRun(e, []string{"data:/data"}, "cat", "/data/x"); r.code == 0 {
		t.Errorf("a recreated volume still holds the old data\n%s", r)
	}
	e.checkContainersDirEmpty()
}

var voHex64Re = regexp.MustCompile(`^[0-9a-f]{64}$`)

func TestVolumeCLI(t *testing.T) {
	e := newEnv(t)
	if r := e.mustRun("volume", "create", "myvol"); r.stdout != "myvol\n" {
		t.Errorf("volume create myvol = %q", r.stdout)
	}
	if r := e.mustRun("volume", "create", "myvol"); r.stdout != "myvol\n" {
		t.Errorf("volume create of an existing volume = %q", r.stdout)
	}
	r := e.mustRun("volume", "create")
	random := strings.TrimSpace(r.stdout)
	if !voHex64Re.MatchString(random) {
		t.Errorf("volume create without a name = %q, want 64 hex characters", r.stdout)
	}
	if fi, err := os.Stat(filepath.Join(e.root, "volumes", random, "_data")); err != nil || !fi.IsDir() {
		t.Errorf("volume %s: %v", random, err)
	}
	// A volume created beforehand is the one run mounts.
	voWrite(t, filepath.Join(e.root, "volumes", "myvol", "_data", "f"), "pre")
	if r := voMustRun(e, []string{"myvol:/v"}, "cat", "/v/f"); r.stdout != "pre" {
		t.Errorf("cat /v/f = %q, want pre", r.stdout)
	}

	for _, args := range [][]string{
		{"volume", "create", "bad/name"},
		{"volume", "inspect", "nope"},
		{"volume", "inspect", "myvol", "nope"},
		{"volume", "rm", "nope"},
	} {
		if r := e.gocker("", args...); r.code != 1 || r.stderr == "" {
			t.Errorf("want exit 1 with an error\n%s", r)
		}
	}
	if r := e.gocker("", "volume", "rm", "myvol", random); r.code != 0 || r.stdout != "myvol\n"+random+"\n" {
		t.Errorf("volume rm myvol random: want both names\n%s", r)
	}
	if r := e.mustRun("volume", "ls", "-q"); r.stdout != "" {
		t.Errorf("volume ls -q = %q, want nothing", r.stdout)
	}
}

func TestVolumeRunErrors(t *testing.T) {
	e := newEnv(t)
	host := voDir(e, "host")
	for _, spec := range []string{
		filepath.Join(host, "missing") + ":/data", // host path must exist
		"relative/dir:/data",
		host + ":relative",
		host + ":/",
		host + ":/data:rx",
		host + ":/proc",     // procfs cannot be hidden
		host + ":/proc/sys", // nor what is inside it
	} {
		r := voRun(e, []string{spec}, "pid")
		if r.code == 0 || r.stdout != "" {
			t.Errorf("-v %s: want a failure\n%s", spec, r)
		}
	}
	// Nothing was created for the missing host path.
	if _, err := os.Stat(filepath.Join(host, "missing")); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("missing host path created: %v", err)
	}
	e.checkContainersDirEmpty()
}

func TestVolumeSymlinkCannotEscape(t *testing.T) {
	// Hostile rootfs: /abs and /rel are symlinks pointing outside of it,
	// absolute with ".." and relative. The volumes land inside the rootfs,
	// where the symlinks resolve when the rootfs is "/".
	e := newEnv(t)
	outside := voDir(e, "outside")
	src := voDir(e, "src")
	voWrite(t, filepath.Join(src, "f"), "inside")
	file := filepath.Join(src, "f")
	if err := os.Symlink("/../.."+outside, filepath.Join(e.rootfs, "abs")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("../outside", filepath.Join(e.rootfs, "rel")); err != nil {
		t.Fatal(err)
	}
	specs := []string{src + ":/abs/sub", src + ":/rel/sub:ro", file + ":/abs/file"}
	for _, p := range []string{"/abs/sub/f", "/rel/sub/f", "/abs/file"} {
		if r := voMustRun(e, specs, "cat", p); r.stdout != "inside" {
			t.Errorf("cat %s = %q, want inside", p, r.stdout)
		}
	}
	// Nothing was created or mounted on the host side of the symlinks.
	if entries, err := os.ReadDir(outside); err != nil || len(entries) != 0 {
		t.Errorf("%s modified through a rootfs symlink: %v, %v", outside, entries, err)
	}
	if leaked, err := mountsReferencing(outside, src); err != nil || len(leaked) != 0 {
		t.Errorf("mounts on the host: %q, %v", leaked, err)
	}
	// The mount points are inside the rootfs.
	for _, p := range []string{
		filepath.Join(e.rootfs, outside, "sub"),
		filepath.Join(e.rootfs, outside, "file"),
		filepath.Join(e.rootfs, "outside", "sub"),
	} {
		if _, err := os.Lstat(p); err != nil {
			t.Errorf("mount point %s not created inside the rootfs: %v", p, err)
		}
	}
}

func TestVolumeMaskedPaths(t *testing.T) {
	e := newEnv(t)
	// Masked: the files read as empty (/dev/null), the directories are empty.
	for _, p := range []string{"/proc/kcore", "/proc/keys", "/proc/timer_list"} {
		if _, err := os.Stat(p); err != nil {
			continue // not provided by this kernel
		}
		if r := voRun(e, nil, "cat", p); r.code != 0 || r.stdout != "" {
			t.Errorf("cat %s: want nothing and exit 0\n%s", p, r)
		}
	}
	for _, p := range []string{"/sys/firmware", "/proc/acpi", "/proc/scsi", "/proc/asound"} {
		if _, err := os.Stat(p); err != nil {
			continue
		}
		if r := voRun(e, nil, "ls", p); r.code != 0 || r.stdout != "" {
			t.Errorf("ls %s: want nothing and exit 0\n%s", p, r)
		}
	}
	// Read-only: /proc/sys cannot be written, even the namespaced hostname.
	r := voRun(e, nil, "write", "/proc/sys/kernel/hostname", "x")
	if r.code == 0 || !strings.Contains(r.stderr, voReadOnlyFS) {
		t.Errorf("write /proc/sys/kernel/hostname: want a failure with %q\n%s", voReadOnlyFS, r)
	}

	// The container's mount table: every masked path the kernel has is a
	// mount point, every read-only path a read-only one.
	mi := voMountinfo(e, nil)
	masked := []string{"/proc/acpi", "/proc/asound", "/proc/kcore", "/proc/keys", "/proc/latency_stats",
		"/proc/sched_debug", "/proc/scsi", "/proc/timer_list", "/proc/timer_stats",
		"/sys/devices/virtual/powercap", "/sys/firmware"}
	readOnly := []string{"/proc/bus", "/proc/fs", "/proc/irq", "/proc/sys", "/proc/sysrq-trigger"}
	for _, p := range append(masked, readOnly...) {
		_, err := os.Stat(p)
		if errors.Is(err, fs.ErrNotExist) {
			if len(mi[p]) != 0 {
				t.Errorf("%s does not exist on this kernel but is mounted: %q", p, mi[p])
			}
			continue
		}
		if len(mi[p]) != 1 {
			t.Errorf("%s: mounts %q, want one", p, mi[p])
			continue
		}
		if slices.Contains(readOnly, p) && !slices.Contains(voOptions(mi[p][0]), "ro") {
			t.Errorf("%s is not read-only: %s", p, mi[p][0])
		}
	}
	if len(mi["/proc/interrupts"]) != 0 {
		t.Errorf("/proc/interrupts is masked: %q", mi["/proc/interrupts"])
	}
	// /proc itself stays read-write: only the listed paths are covered.
	if len(mi["/proc"]) != 1 || !slices.Contains(voOptions(mi["/proc"][0]), "rw") {
		t.Errorf("/proc: %q, want one read-write mount", mi["/proc"])
	}
}

func TestVolumeReadOnlyKeepsSourceFlags(t *testing.T) {
	// A read-only volume keeps the nosuid/nodev/noexec flags of the mount
	// its source lives on (the kernel refuses to drop locked ones). /dev/shm
	// is nosuid,nodev on most systems.
	data, err := os.ReadFile("/proc/self/mountinfo")
	if err != nil {
		t.Fatal(err)
	}
	var shmOpts []string
	for _, l := range lines(string(data)) {
		if f := strings.Fields(l); len(f) >= 6 && f[4] == "/dev/shm" {
			shmOpts = voOptions(l)
		}
	}
	want := []string{}
	for _, o := range []string{"nosuid", "nodev", "noexec"} {
		if slices.Contains(shmOpts, o) {
			want = append(want, o)
		}
	}
	if len(want) == 0 {
		t.Skipf("/dev/shm has none of nosuid, nodev, noexec: %q", shmOpts)
	}
	src, err := os.MkdirTemp("/dev/shm", "gocker-it-vo-")
	if err != nil {
		t.Skipf("no /dev/shm: %v", err)
	}
	t.Cleanup(func() { os.RemoveAll(src) })
	e := newEnv(t)
	mi := voMountinfo(e, []string{src + ":/data:ro"})
	if len(mi["/data"]) != 1 {
		t.Fatalf("/data mounts = %q, want one", mi["/data"])
	}
	opts := voOptions(mi["/data"][0])
	for _, o := range append(want, "ro") {
		if !slices.Contains(opts, o) {
			t.Errorf("/data options %q lack %s", opts, o)
		}
	}
}

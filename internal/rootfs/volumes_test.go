//go:build linux

package rootfs

// Like rootfs_test.go: pure helpers only, in t.TempDir(); no mount ever runs.

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/hamoudiayoub/gocker/internal/types"
)

func TestPlanVolumes(t *testing.T) {
	base := t.TempDir()
	dir := filepath.Join(base, "dir")
	mustMkdir(t, dir)
	file := filepath.Join(base, "file")
	mustWrite(t, file)
	link := filepath.Join(base, "link")
	mustSymlink(t, dir, link) // the mount follows it: a directory source

	vols := []types.VolumeMount{
		{Source: dir, Destination: "/data/sub/deeper/"},
		{Source: file + "/", Destination: "/etc/x", ReadOnly: true},
		{Name: "named", Source: dir + "/./", Destination: "/data"},
		{Source: link, Destination: "/data/sub"},
		{Source: dir, Destination: "/b"},
	}
	got, err := planVolumes(vols, os.Stat)
	if err != nil {
		t.Fatal(err)
	}
	// By depth, then in command-line order.
	want := []volumePlan{
		{source: dir, dest: "/data", dir: true},
		{source: dir, dest: "/b", dir: true},
		{source: file, dest: "/etc/x", readOnly: true},
		{source: link, dest: "/data/sub", dir: true},
		{source: dir, dest: "/data/sub/deeper", dir: true},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("planVolumes =\n%+v\nwant\n%+v", got, want)
	}

	if got, err := planVolumes(nil, os.Stat); err != nil || len(got) != 0 {
		t.Errorf("planVolumes(nil) = %v, %v", got, err)
	}

	bad := map[string][]types.VolumeMount{
		"empty source":       {{Source: "", Destination: "/d"}},
		"relative source":    {{Source: "rel/dir", Destination: "/d"}},
		"named, unresolved":  {{Name: "data", Destination: "/d"}},
		"missing source":     {{Source: filepath.Join(base, "missing"), Destination: "/d"}},
		"dangling symlink":   {{Source: mustDangling(t, base), Destination: "/d"}},
		"relative dest":      {{Source: dir, Destination: "d"}},
		"empty dest":         {{Source: dir, Destination: ""}},
		"root dest":          {{Source: dir, Destination: "/"}},
		"root dest, dotdots": {{Source: dir, Destination: "/a/../.."}},
		"duplicate":          {{Source: dir, Destination: "/d"}, {Source: file, Destination: "/d/"}},
		"good then bad":      {{Source: dir, Destination: "/ok"}, {Source: "x", Destination: "/d"}},
	}
	for name, vols := range bad {
		if got, err := planVolumes(vols, os.Stat); err == nil {
			t.Errorf("%s: planVolumes = %+v, nil; want an error", name, got)
		}
	}
}

// mustDangling creates a dangling symlink in dir and returns its path.
func mustDangling(t *testing.T, dir string) string {
	t.Helper()
	p := filepath.Join(dir, "dangling")
	if _, err := os.Lstat(p); err != nil {
		mustSymlink(t, filepath.Join(dir, "nowhere"), p)
	}
	return p
}

func TestCheckVolumeTarget(t *testing.T) {
	const root = "/r"
	for _, tc := range []struct {
		procDir, target string
		ok              bool
	}{
		{"/r/proc", "/r/data", true},
		{"/r/proc", "/r/procfoo", true},
		{"/r/proc", "/r/proc", false},
		{"/r/proc", "/r/proc/sys", false},
		{"/r/proc", "/r/proc/sys/kernel/hostname", false},
		{"/r/proc", "/r/proc/kcore", false},
		{"/r/proc", "/r/proc/self", false},
		{"/r/proc", "/r/proc/cpuinfo", true},
		{"/r/proc", "/r/proc/meminfo", true},
		{"/r/proc", "/r/proc/net/dev", true},
		{"/r/proc", "/r/proc/net/dev/x", false},
		// /proc is a symlink in the image: the resolved directory counts.
		{"/r/usr/proc", "/r/usr/proc/sys", false},
		{"/r/usr/proc", "/r/proc/sys", true},
		{"/r/proc", "/r/" + oldRootName, false},
		{"/r/proc", "/r/" + oldRootName + "/x", false},
		{"/r/proc", "/r/" + oldRootName + "x", true},
	} {
		err := checkVolumeTarget(root, tc.procDir, tc.target)
		if (err == nil) != tc.ok {
			t.Errorf("checkVolumeTarget(%s, %s) = %v, want ok=%v", tc.procDir, tc.target, err, tc.ok)
		}
	}
}

func TestMountVolumesFailsBeforeMounting(t *testing.T) {
	root, _ := newRootAndOutside(t)
	if err := mountVolumes(root, &types.ContainerConfig{}); err != nil {
		t.Errorf("mountVolumes without volumes: %v", err)
	}
	// An invalid volume anywhere in the list fails the whole setup before
	// the first mount: nothing is created in the root.
	src := t.TempDir()
	for _, vols := range [][]types.VolumeMount{
		{{Source: src, Destination: "/ok"}, {Source: filepath.Join(src, "missing"), Destination: "/x"}},
		{{Source: src, Destination: "/ok"}, {Source: src, Destination: "/ok"}},
		{{Source: "relative", Destination: "/x"}},
	} {
		if err := mountVolumes(root, &types.ContainerConfig{Volumes: vols}); err == nil {
			t.Errorf("mountVolumes(%+v): want an error", vols)
		}
	}
	if entries, _ := os.ReadDir(root); len(entries) != 0 {
		t.Errorf("root modified: %v", entries)
	}
}

func TestVolumeTargetsStayInside(t *testing.T) {
	// The mount points of volumes are created like the others: through a
	// hostile symlink, they land inside the rootfs.
	root, outside := newRootAndOutside(t)
	mustSymlink(t, "/../../"+outside, filepath.Join(root, "abs"))
	mustSymlink(t, "../host", filepath.Join(root, "rel"))
	for _, dest := range []string{"/abs/sub", "/rel/sub"} {
		want, err := securePath(root, dest)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.HasPrefix(want, root+"/") {
			t.Errorf("securePath(%s) = %s, outside of %s", dest, want, root)
		}
		procDir, _ := securePath(root, "/proc")
		if err := checkVolumeTarget(root, procDir, want); err != nil {
			t.Errorf("checkVolumeTarget(%s): %v", want, err)
		}
		if got, err := mkdirInRoot(root, dest, 0o755); err != nil || got != want {
			t.Errorf("mkdirInRoot(%s) = %s, %v; want %s", dest, got, err, want)
		}
		if got, err := fileInRoot(root, dest+"-file"); err != nil || !strings.HasPrefix(got, root+"/") {
			t.Errorf("fileInRoot(%s-file) = %s, %v", dest, got, err)
		}
	}
}

func TestMaskedAndReadOnlyPathLists(t *testing.T) {
	// Docker's defaults, /proc/interrupts left visible like Docker.
	wantMasked := []string{
		"/proc/acpi", "/proc/asound", "/proc/kcore", "/proc/keys", "/proc/latency_stats",
		"/proc/sched_debug", "/proc/scsi", "/proc/timer_list", "/proc/timer_stats",
		"/sys/devices/virtual/powercap", "/sys/firmware",
	}
	if !reflect.DeepEqual(maskedPaths, wantMasked) {
		t.Errorf("maskedPaths = %q, want %q", maskedPaths, wantMasked)
	}
	wantRO := []string{"/proc/bus", "/proc/fs", "/proc/irq", "/proc/sys", "/proc/sysrq-trigger"}
	if !reflect.DeepEqual(readOnlyPaths, wantRO) {
		t.Errorf("readOnlyPaths = %q, want %q", readOnlyPaths, wantRO)
	}
	for _, p := range append(append([]string(nil), maskedPaths...), readOnlyPaths...) {
		if p != filepath.Clean(p) || !strings.HasPrefix(p, "/proc/") && !strings.HasPrefix(p, "/sys/") {
			t.Errorf("%q: want a clean path under /proc or /sys", p)
		}
	}
}

func TestPlanPathMounts(t *testing.T) {
	root, outside := newRootAndOutside(t)
	// A fake /proc and /sys: some entries exist, files and directories.
	for _, d := range []string{"proc/acpi", "proc/sys/kernel", "proc/irq", "sys/firmware"} {
		mustMkdir(t, filepath.Join(root, d))
	}
	for _, f := range []string{"proc/kcore", "proc/keys", "proc/sysrq-trigger", "proc/bus"} {
		mustWrite(t, filepath.Join(root, f))
	}
	// /sys/devices is a file: /sys/devices/virtual/powercap cannot exist.
	mustWrite(t, filepath.Join(root, "sys", "devices"))
	// A hostile symlink to a host directory: resolved inside the root, where
	// it is missing, so it is skipped.
	mustSymlink(t, outside, filepath.Join(root, "proc", "timer_list"))

	got, err := planPathMounts(root)
	if err != nil {
		t.Fatal(err)
	}
	j := func(p string) string { return filepath.Join(root, p) }
	want := []pathMount{
		{"/proc/acpi", j("proc/acpi"), maskWithTmpfs},
		{"/proc/kcore", j("proc/kcore"), maskWithNull},
		{"/proc/keys", j("proc/keys"), maskWithNull},
		{"/sys/firmware", j("sys/firmware"), maskWithTmpfs},
		{"/proc/bus", j("proc/bus"), readOnlyBind},
		{"/proc/irq", j("proc/irq"), readOnlyBind},
		{"/proc/sys", j("proc/sys"), readOnlyBind},
		{"/proc/sysrq-trigger", j("proc/sysrq-trigger"), readOnlyBind},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("planPathMounts =\n%+v\nwant\n%+v", got, want)
	}
	for _, m := range got {
		if !strings.HasPrefix(m.target, root+"/") {
			t.Errorf("%s resolves outside of the root: %s", m.dest, m.target)
		}
	}

	// Once the symlink's target exists inside the root, the plan masks that
	// directory of the root, never the host one.
	mustMkdir(t, filepath.Join(root, outside))
	got, err = planPathMounts(root)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, m := range got {
		if m.dest == "/proc/timer_list" {
			found = true
			if m.target != filepath.Join(root, outside) || m.kind != maskWithTmpfs {
				t.Errorf("/proc/timer_list = %+v, want a tmpfs on %s", m, filepath.Join(root, outside))
			}
		}
	}
	if !found {
		t.Error("/proc/timer_list not planned once its symlink target exists in the root")
	}

	// An empty root: nothing to mask.
	empty, _ := newRootAndOutside(t)
	if got, err := planPathMounts(empty); err != nil || len(got) != 0 {
		t.Errorf("planPathMounts(empty root) = %+v, %v; want nothing", got, err)
	}
}

func TestStatfsToMountFlags(t *testing.T) {
	for _, tc := range []struct {
		st   int64
		want uintptr
	}{
		{0, unix.MS_STRICTATIME},
		{unix.ST_RELATIME, unix.MS_RELATIME},
		{unix.ST_NOATIME, unix.MS_NOATIME},
		{unix.ST_NOSUID | unix.ST_NODEV | unix.ST_NOEXEC | unix.ST_RELATIME,
			unix.MS_NOSUID | unix.MS_NODEV | unix.MS_NOEXEC | unix.MS_RELATIME},
		{unix.ST_RDONLY | unix.ST_NODIRATIME, unix.MS_RDONLY | unix.MS_NODIRATIME | unix.MS_STRICTATIME},
		{unix.ST_SYNCHRONOUS | unix.ST_MANDLOCK | unix.ST_NOATIME,
			unix.MS_SYNCHRONOUS | unix.MS_MANDLOCK | unix.MS_NOATIME},
		{stNoSymFollow | unix.ST_RELATIME, unix.MS_NOSYMFOLLOW | unix.MS_RELATIME},
		// ST_VALID (0x20) and unknown bits are ignored.
		{0x20 | 0x10000 | unix.ST_RELATIME, unix.MS_RELATIME},
	} {
		if got := statfsToMountFlags(tc.st); got != tc.want {
			t.Errorf("statfsToMountFlags(%#x) = %#x, want %#x", tc.st, got, tc.want)
		}
	}
	if maskTmpfsFlags&unix.MS_RDONLY == 0 {
		t.Error("the tmpfs hiding masked directories must be read-only")
	}
}

func TestWithProcfd(t *testing.T) {
	// No mount: fn only inspects the descriptor it is given.
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(dir, "file")
	mustWrite(t, file)
	called := false
	err = withProcfd(file, func(fd int, p string) error {
		called = true
		if real, err := os.Readlink(p); err != nil || real != file {
			t.Errorf("readlink(%s) = %q, %v; want %q", p, real, err, file)
		}
		var st unix.Stat_t
		if err := unix.Fstat(fd, &st); err != nil || st.Mode&unix.S_IFMT != unix.S_IFREG {
			t.Errorf("fstat(fd %d): mode %o, %v", fd, st.Mode, err)
		}
		return nil
	})
	if err != nil || !called {
		t.Errorf("withProcfd(file) = %v, called %v", err, called)
	}

	// A symlink swapped in after securejoin resolved the path is refused.
	link := filepath.Join(dir, "link")
	mustSymlink(t, file, link)
	if err := withProcfd(link, func(int, string) error {
		t.Error("fn called on a symlink")
		return nil
	}); err == nil {
		t.Error("withProcfd(symlink): want an error")
	}
	if err := withProcfd(filepath.Join(dir, "missing"), func(int, string) error { return nil }); err == nil {
		t.Error("withProcfd(missing): want an error")
	}
}

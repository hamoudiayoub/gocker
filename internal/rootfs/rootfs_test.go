//go:build linux

package rootfs

// These tests only exercise pure helpers and only touch t.TempDir(): no
// mount, pivot_root or mknod ever runs here, even when the tests run as root.

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/hamoudiayoub/gocker/internal/types"
)

func TestDefaultDevices(t *testing.T) {
	want := map[string][2]uint32{
		"null":    {1, 3},
		"zero":    {1, 5},
		"full":    {1, 7},
		"random":  {1, 8},
		"urandom": {1, 9},
		"tty":     {5, 0},
	}
	got := map[string][2]uint32{}
	for _, d := range defaultDevices {
		if _, dup := got[d.name]; dup {
			t.Errorf("device %q listed twice", d.name)
		}
		got[d.name] = [2]uint32{d.major, d.minor}
		if d.perm != 0o666 {
			t.Errorf("device %q: perm %o, want 666", d.name, d.perm)
		}
		if strings.Contains(d.name, "/") {
			t.Errorf("device %q: name must be a plain file name", d.name)
		}
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("devices = %v, want %v", got, want)
	}
}

func TestDefaultDevSymlinks(t *testing.T) {
	want := map[string]string{
		"fd":     "/proc/self/fd",
		"stdin":  "/proc/self/fd/0",
		"stdout": "/proc/self/fd/1",
		"stderr": "/proc/self/fd/2",
		"ptmx":   "pts/ptmx",
	}
	got := map[string]string{}
	for _, l := range defaultDevSymlinks {
		got[l.name] = l.target
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("symlinks = %v, want %v", got, want)
	}
	if _, ok := got["core"]; ok {
		t.Error("/dev/core must not be created (it exposes /proc/kcore)")
	}
}

func TestMountData(t *testing.T) {
	tests := []struct {
		opts []string
		want string
	}{
		{nil, ""},
		{[]string{"mode=755"}, "mode=755"},
		{[]string{"mode=755", "", "size=65536k"}, "mode=755,size=65536k"},
		{[]string{"", ""}, ""},
	}
	for _, tt := range tests {
		if got := mountData(tt.opts...); got != tt.want {
			t.Errorf("mountData(%q) = %q, want %q", tt.opts, got, tt.want)
		}
	}
}

func TestMountSpecs(t *testing.T) {
	const nsn = unix.MS_NOSUID | unix.MS_NODEV | unix.MS_NOEXEC
	tests := []struct {
		name   string
		m      mountSpec
		dest   string
		fstype string
		flags  uintptr
		data   string
	}{
		{"proc", procMount, "/proc", "proc", nsn, ""},
		{"dev", devMount, "/dev", "tmpfs", unix.MS_NOSUID | unix.MS_STRICTATIME, "mode=755,size=65536k"},
		{"devpts", devptsMount, "/dev/pts", "devpts", unix.MS_NOSUID | unix.MS_NOEXEC,
			"newinstance,ptmxmode=0666,mode=0620,gid=5"},
		{"shm", shmMount, "/dev/shm", "tmpfs", nsn, "mode=1777,size=65536k"},
		{"sys", sysMount, "/sys", "sysfs", unix.MS_RDONLY | nsn, ""},
		{"cgroup", cgroupMount, "/sys/fs/cgroup", "cgroup2", unix.MS_RDONLY | nsn, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.m.dest != tt.dest || tt.m.fstype != tt.fstype || tt.m.data != tt.data {
				t.Errorf("got dest=%q fstype=%q data=%q, want %q %q %q",
					tt.m.dest, tt.m.fstype, tt.m.data, tt.dest, tt.fstype, tt.data)
			}
			if tt.m.flags != tt.flags {
				t.Errorf("flags = %#x, want %#x", tt.m.flags, tt.flags)
			}
			if tt.m.source == "" {
				t.Error("empty mount source")
			}
		})
	}
	if devMount.flags&unix.MS_NODEV != 0 {
		t.Error("/dev must not be nodev: device nodes would be unusable")
	}
	if roRemountFlags&(unix.MS_BIND|unix.MS_REMOUNT|unix.MS_RDONLY) != unix.MS_BIND|unix.MS_REMOUNT|unix.MS_RDONLY {
		t.Errorf("roRemountFlags = %#x, want bind|remount|rdonly", roRemountFlags)
	}
}

func TestIsMknodDenied(t *testing.T) {
	if !isMknodDenied(unix.EPERM) {
		t.Error("EPERM should trigger the bind-mount fallback")
	}
	for _, err := range []error{nil, unix.EEXIST, unix.EACCES, unix.ENOENT} {
		if isMknodDenied(err) {
			t.Errorf("%v should not trigger the bind-mount fallback", err)
		}
	}
}

func TestValidateRootfsPath(t *testing.T) {
	base := t.TempDir()
	dir := filepath.Join(base, "rootfs")
	mustMkdir(t, dir)
	file := filepath.Join(base, "file")
	mustWrite(t, file)
	link := filepath.Join(base, "link")
	mustSymlink(t, dir, link)
	fileLink := filepath.Join(base, "filelink")
	mustSymlink(t, file, fileLink)
	realDir, err := filepath.EvalSymlinks(dir)
	if err != nil {
		t.Fatal(err)
	}

	ok := []struct{ in, want string }{
		{dir, realDir},
		{dir + "/", realDir},
		{dir + "/./", realDir},
		{link, realDir},
	}
	for _, tt := range ok {
		got, err := validateRootfsPath(tt.in)
		if err != nil || got != tt.want {
			t.Errorf("validateRootfsPath(%q) = %q, %v; want %q, nil", tt.in, got, err, tt.want)
		}
	}
	bad := []string{
		"",
		"rootfs",
		"./rootfs",
		filepath.Join(base, "missing"),
		file,
		fileLink,
		"/",
	}
	for _, in := range bad {
		if got, err := validateRootfsPath(in); err == nil {
			t.Errorf("validateRootfsPath(%q) = %q, nil; want an error", in, got)
		}
	}
}

// newRootAndOutside returns a rootfs dir and a sibling dir standing for the
// host: nothing may ever be created in the latter.
func newRootAndOutside(t *testing.T) (root, outside string) {
	t.Helper()
	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	root = filepath.Join(base, "rootfs")
	outside = filepath.Join(base, "host")
	mustMkdir(t, root)
	mustMkdir(t, outside)
	t.Cleanup(func() {
		entries, err := os.ReadDir(outside)
		if err != nil {
			t.Errorf("read outside dir: %v", err)
		}
		for _, e := range entries {
			t.Errorf("escaped the rootfs: %s created outside it", filepath.Join(outside, e.Name()))
		}
	})
	return root, outside
}

func TestMkdirInRootStaysInside(t *testing.T) {
	root, outside := newRootAndOutside(t)
	// Hostile rootfs: mount point names are symlinks pointing outside.
	mustSymlink(t, outside, filepath.Join(root, "proc"))                           // absolute host path
	mustSymlink(t, "../host", filepath.Join(root, "sys"))                          // relative, climbs out
	mustSymlink(t, "../../../../../../../../"+outside, filepath.Join(root, "dev")) // many ..
	mustSymlink(t, "sys/sub", filepath.Join(root, "chain"))                        // symlink to symlink
	mustSymlink(t, "/", filepath.Join(root, "toroot"))
	mustSymlink(t, "loop2", filepath.Join(root, "loop1"))
	mustSymlink(t, "loop1", filepath.Join(root, "loop2"))

	for _, dest := range []string{"/proc", "/sys", "/dev", "/dev/pts", "/chain", "/../../proc", "/a/b/c"} {
		p, err := mkdirInRoot(root, dest, 0o755)
		if err != nil {
			t.Errorf("mkdirInRoot(%q): %v", dest, err)
			continue
		}
		if !strings.HasPrefix(p, root+"/") {
			t.Errorf("mkdirInRoot(%q) = %q, outside of %q", dest, p, root)
		}
		fi, err := os.Lstat(p)
		if err != nil || !fi.IsDir() {
			t.Errorf("mkdirInRoot(%q): %q is not a directory (%v)", dest, p, err)
		}
	}
	// The symlink to an absolute host path is resolved inside the rootfs.
	if p, _ := securePath(root, "/proc"); p != filepath.Join(root, outside) {
		t.Errorf("securePath(/proc) = %q, want %q", p, filepath.Join(root, outside))
	}

	for _, dest := range []string{"/", "/toroot", "/..", "/a/../.."} {
		if p, err := mkdirInRoot(root, dest, 0o755); err == nil {
			t.Errorf("mkdirInRoot(%q) = %q, nil; want an error (resolves to the rootfs)", dest, p)
		}
	}
	if _, err := mkdirInRoot(root, "/loop1", 0o755); err == nil {
		t.Error("mkdirInRoot through a symlink loop: want an error")
	}
}

func TestMkdirInRootNotADirectory(t *testing.T) {
	root, _ := newRootAndOutside(t)
	mustWrite(t, filepath.Join(root, "proc"))
	if _, err := mkdirInRoot(root, "/proc", 0o755); err == nil {
		t.Error("mkdirInRoot over a regular file: want an error")
	}
}

func TestFileInRoot(t *testing.T) {
	root, outside := newRootAndOutside(t)
	mustMkdir(t, filepath.Join(root, "dev"))
	mustSymlink(t, outside+"/null", filepath.Join(root, "dev", "null"))
	mustSymlink(t, "../../host", filepath.Join(root, "etc"))
	mustMkdir(t, filepath.Join(root, "dir"))
	mustWrite(t, filepath.Join(root, "existing"))

	for _, dest := range []string{"/dev/null", "/dev/zero", "/etc/hosts", "/existing", "/new/dir/file"} {
		p, err := fileInRoot(root, dest)
		if err != nil {
			t.Errorf("fileInRoot(%q): %v", dest, err)
			continue
		}
		if !strings.HasPrefix(p, root+"/") {
			t.Errorf("fileInRoot(%q) = %q, outside of %q", dest, p, root)
		}
		fi, err := os.Lstat(p)
		if err != nil || !fi.Mode().IsRegular() {
			t.Errorf("fileInRoot(%q): %q is not a regular file (%v)", dest, p, err)
		}
	}
	if _, err := fileInRoot(root, "/dir"); err == nil {
		t.Error("fileInRoot over a directory: want an error")
	}
}

func TestMkdirOldRoot(t *testing.T) {
	root, outside := newRootAndOutside(t)
	p := filepath.Join(root, oldRootName)
	if err := mkdirOldRoot(p); err != nil {
		t.Fatalf("mkdirOldRoot: %v", err)
	}
	fi, err := os.Lstat(p)
	if err != nil || !fi.IsDir() || fi.Mode().Perm() != 0o700 {
		t.Fatalf("old root dir: %v, %v; want a 0700 directory", fi, err)
	}
	if err := mkdirOldRoot(p); err != nil {
		t.Errorf("mkdirOldRoot on an existing directory: %v", err)
	}

	root2 := filepath.Join(root, "r2")
	mustMkdir(t, root2)
	mustSymlink(t, outside, filepath.Join(root2, oldRootName))
	if err := mkdirOldRoot(filepath.Join(root2, oldRootName)); err == nil {
		t.Error("mkdirOldRoot on a symlink: want an error")
	}
	root3 := filepath.Join(root, "r3")
	mustMkdir(t, root3)
	mustWrite(t, filepath.Join(root3, oldRootName))
	if err := mkdirOldRoot(filepath.Join(root3, oldRootName)); err == nil {
		t.Error("mkdirOldRoot on a regular file: want an error")
	}
}

func TestSubmountsUnder(t *testing.T) {
	const mountinfo = `22 1 8:1 / / rw,relatime shared:1 - ext4 /dev/sda1 rw
23 22 0:21 / /sys rw,nosuid,nodev,noexec,relatime shared:7 - sysfs sysfs rw
24 22 0:5 / /proc rw,nosuid,nodev,noexec,relatime shared:12 - proc proc rw
90 22 8:1 /tmp/r /tmp/r rw,relatime - ext4 /dev/sda1 rw
91 90 0:21 / /tmp/r/sys rw,nosuid,nodev,noexec,relatime - sysfs sysfs rw
92 91 0:26 / /tmp/r/sys/fs/cgroup rw,nosuid,nodev,noexec,relatime - cgroup2 cgroup2 rw
93 90 0:30 / /tmp/r/sysfoo rw - tmpfs tmpfs rw
94 91 0:31 / /tmp/r/sys/a\040b rw - tmpfs tmpfs rw
short line
`
	got, err := submountsUnder(strings.NewReader(mountinfo), "/tmp/r/sys/")
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"/tmp/r/sys", "/tmp/r/sys/fs/cgroup", "/tmp/r/sys/a b"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("submountsUnder = %q, want %q", got, want)
	}
	if got, _ := submountsUnder(strings.NewReader(mountinfo), "/nope"); len(got) != 0 {
		t.Errorf("submountsUnder(/nope) = %q, want none", got)
	}
}

func TestUnescapeMountinfo(t *testing.T) {
	tests := map[string]string{
		`/plain`:         "/plain",
		`/a\040b`:        "/a b",
		`/tab\011x\012y`: "/tab\tx\ny",
		`/back\134slash`: `/back\slash`,
		`/trailing\04`:   `/trailing\04`,
		`/notoctal\9xx`:  `/notoctal\9xx`,
		`\040\040`:       "  ",
	}
	for in, want := range tests {
		if got := unescapeMountinfo(in); got != want {
			t.Errorf("unescapeMountinfo(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestSetupNilConfig(t *testing.T) {
	// Returns before any system call.
	if err := Setup(nil, "/nonexistent"); err == nil {
		t.Error("Setup(nil): want an error")
	}
}

func TestVolumesRefusedUntilImplemented(t *testing.T) {
	cfg := &types.ContainerConfig{}
	if err := mountVolumes(t.TempDir(), cfg); err != nil {
		t.Errorf("mountVolumes without volumes: %v", err)
	}
	cfg.Volumes = []types.VolumeMount{{Source: "/src", Destination: "/dst"}}
	if err := mountVolumes(t.TempDir(), cfg); err == nil {
		t.Error("mountVolumes with volumes: want an error until phase 5")
	}
}

func mustMkdir(t *testing.T, p string) {
	t.Helper()
	if err := os.MkdirAll(p, 0o755); err != nil {
		t.Fatal(err)
	}
}

func mustWrite(t *testing.T, p string) {
	t.Helper()
	if err := os.WriteFile(p, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
}

func mustSymlink(t *testing.T, target, link string) {
	t.Helper()
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
}

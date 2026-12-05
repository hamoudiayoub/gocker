//go:build integration && linux

package integration

// Phase 3 storage (internal/storage) seen through the CLI: layers extracted
// under <GOCKER_ROOT>/layers/sha256/<hex>, one OverlayFS root per container
// (<GOCKER_ROOT>/containers/<id>/{upper,work,merged}), mounted by the shim in
// the host mount namespace while the container runs, unmounted when it
// stops, deleted by `gocker rm`. Images come from the in-memory registry
// (registry_test.go); `gocker run <ref>` pulls them.

import (
	"archive/tar"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

var stFullIDRe = regexp.MustCompile(`^[0-9a-f]{64}$`)

// stRun runs `gocker run <flags...> <ref> /probe <probeArgs...>`.
func stRun(e *env, flags []string, ref string, probeArgs ...string) result {
	e.t.Helper()
	args := append([]string{"run"}, flags...)
	args = append(args, ref, "/probe")
	return e.gocker("", append(args, probeArgs...)...)
}

// stMustRun is stRun with --rm that must exit 0.
func stMustRun(e *env, ref string, probeArgs ...string) result {
	e.t.Helper()
	r := stRun(e, []string{"--rm"}, ref, probeArgs...)
	if r.code != 0 {
		e.t.Fatalf("want exit 0\n%s", r)
	}
	return r
}

// stDetach runs `gocker run -d <ref> /probe <probeArgs...>` and returns the
// full container ID, the last line of stdout (pull progress may come
// first). The container is removed (rm -f) when the test ends.
func stDetach(e *env, ref string, probeArgs ...string) string {
	e.t.Helper()
	r := stRun(e, []string{"-d"}, ref, probeArgs...)
	ls := lines(r.stdout)
	if r.code != 0 || len(ls) == 0 || !stFullIDRe.MatchString(ls[len(ls)-1]) {
		e.t.Fatalf("run -d: want exit 0 and the full container ID last on stdout\n%s", r)
	}
	id := ls[len(ls)-1]
	e.t.Cleanup(func() { e.gocker("", "rm", "-f", id) })
	return id
}

// stWaitStopped waits until container id has stopped and checks it exited 0.
func stWaitStopped(e *env, id string) {
	e.t.Helper()
	c := cli2WaitStatus(e, id, "stopped")
	if c.State.ExitCode == nil || *c.State.ExitCode != 0 {
		e.t.Fatalf("container %s: want exit code 0, got %v (error %q)", id[:12], c.State.ExitCode, c.State.Error)
	}
}

// stLayerDir is the host directory of the extracted layer made of files.
func stLayerDir(e *env, files []itFile) string {
	e.t.Helper()
	raw, err := buildTar(files)
	if err != nil {
		e.t.Fatal(err)
	}
	return filepath.Join(e.root, "layers", "sha256", strings.TrimPrefix(digestOf(raw), "sha256:"))
}

// stContainerPath is <GOCKER_ROOT>/containers/<id>/<name>.
func stContainerPath(e *env, id, name string) string {
	return filepath.Join(e.root, "containers", id, name)
}

// stMounted reports whether p is a mount point in the test's mount namespace.
func stMounted(t *testing.T, p string) bool {
	t.Helper()
	data, err := os.ReadFile("/proc/self/mountinfo")
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range strings.Split(string(data), "\n") {
		if f := strings.Fields(line); len(f) > 4 && strings.ReplaceAll(f[4], `\040`, " ") == p {
			return true
		}
	}
	return false
}

// stSnapshot describes every entry below dir (type, mode, owner, content or
// target, device), to detect any change.
func stSnapshot(t *testing.T, dir string) map[string]string {
	t.Helper()
	out := map[string]string{}
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		var st syscall.Stat_t
		if err := syscall.Lstat(p, &st); err != nil {
			return err
		}
		desc := fmt.Sprintf("mode=%o uid=%d gid=%d rdev=%d mtime=%d", st.Mode, st.Uid, st.Gid, st.Rdev, st.Mtim.Sec)
		switch {
		case d.Type()&fs.ModeSymlink != 0:
			target, _ := os.Readlink(p)
			desc += " -> " + target
		case d.Type().IsRegular():
			b, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			desc += " " + strconv.Quote(string(b))
		}
		rel, _ := filepath.Rel(dir, p)
		out[rel] = desc
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func stDiff(a, b map[string]string) []string {
	var out []string
	for k, v := range a {
		if w, ok := b[k]; !ok {
			out = append(out, "removed "+k)
		} else if w != v {
			out = append(out, fmt.Sprintf("changed %s: %s => %s", k, v, w))
		}
	}
	for k := range b {
		if _, ok := a[k]; !ok {
			out = append(out, "added "+k)
		}
	}
	slices.Sort(out)
	return out
}

// stWithout returns snap without the entry rel and everything below it.
func stWithout(snap map[string]string, rel string) map[string]string {
	out := map[string]string{}
	for k, v := range snap {
		if k != rel && !strings.HasPrefix(k, rel+"/") {
			out[k] = v
		}
	}
	return out
}

func stGetxattr(p, name string) (string, error) {
	buf := make([]byte, 64)
	n, err := syscall.Getxattr(p, name, buf)
	if err != nil {
		return "", err
	}
	return string(buf[:n]), nil
}

// TestStorageWritesStayInContainer: each container writes to its own upper
// layer; the image's layers never change.
func TestStorageWritesStayInContainer(t *testing.T) {
	e := newEnv(t)
	reg := startRegistry(t)
	base := append(probeLayer(),
		itFile{Name: "etc/", Type: tar.TypeDir},
		itFile{Name: "etc/motd", Body: "from the image\n"},
	)
	ref := reg.push("storage/writes", "1", itImage{Layers: [][]itFile{base}})
	stMustRun(e, ref, "pid") // pulls
	layer := stLayerDir(e, base)
	before := stSnapshot(t, layer)
	if _, ok := before["probe"]; !ok {
		t.Fatalf("layer not extracted at %s: %v", layer, before)
	}

	idA := stDetach(e, ref, "write", "/new.txt", "from-a")
	stWaitStopped(e, idA)
	idB := stDetach(e, ref, "write", "/etc/motd", "from-b")
	stWaitStopped(e, idB)

	// The writes live in each container's upper directory, and only there.
	if b, err := os.ReadFile(stContainerPath(e, idA, "upper/new.txt")); err != nil || string(b) != "from-a" {
		t.Errorf("upper of A: new.txt = %q, %v", b, err)
	}
	if b, err := os.ReadFile(stContainerPath(e, idB, "upper/etc/motd")); err != nil || string(b) != "from-b" {
		t.Errorf("upper of B: etc/motd = %q, %v", b, err)
	}
	if _, err := os.Lstat(stContainerPath(e, idB, "upper/new.txt")); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("A's write is in B's upper: %v", err)
	}
	// A stopped container keeps its writable layer but not its mount.
	for _, id := range []string{idA, idB} {
		if stMounted(t, stContainerPath(e, id, "merged")) {
			t.Errorf("container %s stopped but its overlay is still mounted", id[:12])
		}
	}

	// Fresh containers of the same image see none of it.
	if r := stRun(e, []string{"--rm"}, ref, "cat", "/new.txt"); r.code == 0 {
		t.Errorf("a new container sees A's /new.txt\n%s", r)
	}
	if r := stMustRun(e, ref, "cat", "/etc/motd"); r.stdout != "from the image\n" {
		t.Errorf("a new container sees /etc/motd = %q, want the image's", r.stdout)
	}
	if diff := stDiff(before, stSnapshot(t, layer)); len(diff) > 0 {
		t.Errorf("container writes changed the layers on the host:\n%s", strings.Join(diff, "\n"))
	}
}

// TestStorageWhiteoutsAndOpaqueDirs: a file deleted and a directory
// replaced in the top layer are hidden in the container.
func TestStorageWhiteoutsAndOpaqueDirs(t *testing.T) {
	e := newEnv(t)
	reg := startRegistry(t)
	lower := append(probeLayer(),
		itFile{Name: "etc/", Type: tar.TypeDir},
		itFile{Name: "etc/removed", Body: "removed"},
		itFile{Name: "etc/kept", Body: "kept"},
		itFile{Name: "opq/", Type: tar.TypeDir},
		itFile{Name: "opq/old", Body: "old"},
		itFile{Name: "opq/sub/", Type: tar.TypeDir},
		itFile{Name: "opq/sub/deep", Body: "deep"},
	)
	upper := []itFile{
		{Name: "etc/.wh.removed"},
		{Name: "opq/", Type: tar.TypeDir},
		{Name: "opq/.wh..wh..opq"},
		{Name: "opq/new", Body: "new"},
	}
	ref := reg.push("storage/whiteouts", "1", itImage{Layers: [][]itFile{lower, upper}})

	// hosts, hostname and resolv.conf are the targets of the per-container
	// /etc bind mounts (phase 4), created in every container.
	r := stMustRun(e, ref, "ls", "/etc")
	var etc []string
	for _, name := range lines(r.stdout) {
		if name != "hosts" && name != "hostname" && name != "resolv.conf" {
			etc = append(etc, name)
		}
	}
	if len(etc) != 1 || etc[0] != "kept" {
		t.Errorf("ls /etc = %q, want only kept (removed is whited out) besides the /etc mount targets", r.stdout)
	}
	if r := stMustRun(e, ref, "ls", "/opq"); r.stdout != "new\n" {
		t.Errorf("ls /opq = %q, want only new (opaque directory)", r.stdout)
	}
	for _, p := range []string{"/etc/removed", "/opq/old", "/opq/sub/deep"} {
		if r := stRun(e, []string{"--rm"}, ref, "cat", p); r.code == 0 {
			t.Errorf("%s is visible in the container\n%s", p, r)
		}
	}

	// On the host: OverlayFS whiteouts, no OCI ones.
	dir := stLayerDir(e, upper)
	var st syscall.Stat_t
	if err := syscall.Lstat(filepath.Join(dir, "etc/removed"), &st); err != nil {
		t.Errorf("whiteout of etc/removed: %v", err)
	} else if st.Mode&syscall.S_IFMT != syscall.S_IFCHR || st.Rdev != 0 {
		t.Errorf("etc/removed: want a 0/0 character device, got mode %o rdev %d", st.Mode, st.Rdev)
	}
	if v, err := stGetxattr(filepath.Join(dir, "opq"), "trusted.overlay.opaque"); err != nil || v != "y" {
		t.Errorf("opq: trusted.overlay.opaque = %q, %v; want y", v, err)
	}
	for rel := range stSnapshot(t, dir) {
		if strings.HasPrefix(filepath.Base(rel), ".wh.") {
			t.Errorf("OCI whiteout extracted as such: %s", rel)
		}
	}
}

// TestStorageMetadataSurvives: symlinks, hard links, setuid/setgid/sticky
// modes and owners reach the container's root unchanged.
func TestStorageMetadataSurvives(t *testing.T) {
	e := newEnv(t)
	reg := startRegistry(t)
	files := append(probeLayer(),
		itFile{Name: "bin/", Type: tar.TypeDir},
		itFile{Name: "bin/suid", Body: "suid", Mode: 0o4755},
		itFile{Name: "bin/sgid", Body: "sgid", Mode: 0o2711, Gid: 50},
		itFile{Name: "bin/hard", Type: tar.TypeLink, Linkname: "bin/suid"},
		itFile{Name: "home/", Type: tar.TypeDir},
		itFile{Name: "home/user/", Type: tar.TypeDir, Mode: 0o750, Uid: 1000, Gid: 1000},
		itFile{Name: "home/user/file", Body: "user file", Mode: 0o640, Uid: 1000, Gid: 1000},
		itFile{Name: "tmp/", Type: tar.TypeDir, Mode: 0o1777},
		itFile{Name: "abs-link", Type: tar.TypeSymlink, Linkname: "/home/user/file"},
		itFile{Name: "rel-link", Type: tar.TypeSymlink, Linkname: "bin/suid"},
	)
	ref := reg.push("storage/metadata", "1", itImage{Layers: [][]itFile{files}})

	for p, want := range map[string]string{"/abs-link": "user file", "/rel-link": "suid", "/bin/hard": "suid"} {
		if r := stMustRun(e, ref, "cat", p); r.stdout != want {
			t.Errorf("cat %s = %q, want %q", p, r.stdout, want)
		}
	}

	type meta struct {
		mode     uint32
		uid, gid uint32
	}
	want := map[string]meta{
		"":               {syscall.S_IFDIR | 0o755, 0, 0},
		"bin/suid":       {syscall.S_IFREG | 0o4755, 0, 0},
		"bin/sgid":       {syscall.S_IFREG | 0o2711, 0, 50},
		"home/user":      {syscall.S_IFDIR | 0o750, 1000, 1000},
		"home/user/file": {syscall.S_IFREG | 0o640, 1000, 1000},
		"tmp":            {syscall.S_IFDIR | 0o1777, 0, 0},
		"abs-link":       {syscall.S_IFLNK | 0o777, 0, 0},
	}
	check := func(where, dir string) {
		t.Helper()
		for rel, w := range want {
			var st syscall.Stat_t
			if err := syscall.Lstat(filepath.Join(dir, rel), &st); err != nil {
				t.Errorf("%s: %v", where, err)
				continue
			}
			if st.Mode != w.mode || st.Uid != w.uid || st.Gid != w.gid {
				t.Errorf("%s %q: mode %o owner %d:%d, want mode %o owner %d:%d", where, rel, st.Mode, st.Uid, st.Gid, w.mode, w.uid, w.gid)
			}
		}
		if target, err := os.Readlink(filepath.Join(dir, "abs-link")); err != nil || target != "/home/user/file" {
			t.Errorf("%s abs-link -> %q, %v", where, target, err)
		}
		var a, b syscall.Stat_t
		if syscall.Lstat(filepath.Join(dir, "bin/suid"), &a) != nil || syscall.Lstat(filepath.Join(dir, "bin/hard"), &b) != nil || a.Ino != b.Ino {
			t.Errorf("%s: bin/hard is not a hard link of bin/suid", where)
		}
	}
	check("layer", stLayerDir(e, files))

	// The overlay as the container sees it, through the host mount.
	id := stDetach(e, ref, "sleep", "30")
	cli2WaitStatus(e, id, "running")
	merged := stContainerPath(e, id, "merged")
	if !stMounted(t, merged) {
		t.Fatalf("running container: %s is not a mount point", merged)
	}
	check("merged", merged)
}

// TestStorageHostileLayer: entries naming paths outside the layer ("../x",
// "/x", through symlinks) never write outside it.
func TestStorageHostileLayer(t *testing.T) {
	e := newEnv(t)
	reg := startRegistry(t)
	name := fmt.Sprintf("gocker-it-escape-%d", time.Now().UnixNano())
	base := filepath.Dir(e.root) // the test's temp dir, outside GOCKER_ROOT
	up := strings.Repeat("../", 30)
	files := append(probeLayer(),
		itFile{Name: up + name + "-dotdot", Body: "x"},
		itFile{Name: "/" + name + "-abs", Body: "x"},
		itFile{Name: "up", Type: tar.TypeSymlink, Linkname: up},
		itFile{Name: "up/" + name + "-symlink", Body: "x"},
		itFile{Name: "out", Type: tar.TypeSymlink, Linkname: base},
		itFile{Name: "out/" + name + "-abs-symlink", Body: "x"},
		itFile{Name: "victim", Type: tar.TypeSymlink, Linkname: filepath.Join(base, name+"-victim")},
		itFile{Name: "victim", Body: "x"},
	)
	ref := reg.push("storage/hostile", "1", itImage{Layers: [][]itFile{files}})
	before := stSnapshot(t, base)

	r := stRun(e, []string{"--rm"}, ref, "ls", "/")
	if r.code == 0 {
		// Names are confined to the layer: they land at its root.
		for _, n := range []string{name + "-dotdot", name + "-abs", name + "-symlink", "victim"} {
			if !slices.Contains(lines(r.stdout), n) {
				t.Errorf("ls /: want %s (confined to the layer)\n%s", n, r)
			}
		}
	} else if r.stderr == "" {
		t.Errorf("refusing the layer must explain why\n%s", r)
	}

	for _, dir := range []string{"/", os.TempDir(), base, e.root, filepath.Join(e.root, "layers")} {
		for _, suffix := range []string{"-dotdot", "-abs", "-symlink", "-abs-symlink", "-victim"} {
			if _, err := os.Lstat(filepath.Join(dir, name+suffix)); !errors.Is(err, fs.ErrNotExist) {
				t.Errorf("the layer wrote outside its directory: %s (%v)", filepath.Join(dir, name+suffix), err)
			}
		}
	}
	// Outside GOCKER_ROOT nothing changed.
	if diff := stDiff(stWithout(before, "state"), stWithout(stSnapshot(t, base), "state")); len(diff) > 0 {
		t.Errorf("outside GOCKER_ROOT:\n%s", strings.Join(diff, "\n"))
	}
}

// TestStorageRmRemovesRootfs: rm deletes upper, work and merged and leaves
// no mount; layers stay for other containers.
func TestStorageRmRemovesRootfs(t *testing.T) {
	e := newEnv(t)
	reg := startRegistry(t)
	layer := probeLayer()
	ref := reg.push("storage/rm", "1", itImage{Layers: [][]itFile{layer}})

	id := stDetach(e, ref, "sleep", "30")
	cli2WaitStatus(e, id, "running")
	for _, name := range []string{"upper", "work", "merged"} {
		if fi, err := os.Lstat(stContainerPath(e, id, name)); err != nil || !fi.IsDir() {
			t.Errorf("running container: %s: %v", name, err)
		}
	}
	if !stMounted(t, stContainerPath(e, id, "merged")) {
		t.Errorf("running container: merged is not mounted")
	}
	e.mustRun("rm", "-f", id)
	for _, name := range []string{"upper", "work", "merged"} {
		if _, err := os.Lstat(stContainerPath(e, id, name)); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("after rm -f: %s still there (%v)", name, err)
		}
	}
	if leaked, err := mountsReferencing(e.root); err != nil || len(leaked) > 0 {
		t.Errorf("after rm -f: mounts left %q (%v)", leaked, err)
	}

	// A stopped container: its overlay is already unmounted, rm deletes it.
	id2 := stDetach(e, ref, "exit", "0")
	stWaitStopped(e, id2)
	if _, err := os.Lstat(stContainerPath(e, id2, "upper")); err != nil {
		t.Errorf("stopped container: the writable layer must stay until rm: %v", err)
	}
	e.mustRun("rm", id2)
	for _, name := range []string{"upper", "work", "merged"} {
		if _, err := os.Lstat(stContainerPath(e, id2, name)); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("after rm: %s still there (%v)", name, err)
		}
	}

	// run --rm cleans up after itself.
	stMustRun(e, ref, "pid")
	e.checkContainersDirEmpty()
	if leaked, err := mountsReferencing(e.root); err != nil || len(leaked) > 0 {
		t.Errorf("after run --rm: mounts left %q (%v)", leaked, err)
	}
	if fi, err := os.Stat(stLayerDir(e, layer)); err != nil || !fi.IsDir() {
		t.Errorf("rm deleted the image layer: %v", err)
	}
}

// TestStorageManyLayers: images with many layers mount (30 layers fit the
// one-page mount options with absolute paths under a short root, 70 do not
// and use the descriptor form), in the right order.
func TestStorageManyLayers(t *testing.T) {
	for _, n := range []int{30, 70} {
		t.Run(strconv.Itoa(n), func(t *testing.T) {
			e := newEnv(t)
			reg := startRegistry(t)
			layers := make([][]itFile, n)
			for i := range layers {
				layers[i] = []itFile{
					{Name: fmt.Sprintf("layers/l%02d", i), Body: strconv.Itoa(i)},
					{Name: "top", Body: strconv.Itoa(i)},
				}
			}
			layers[0] = append(layers[0], probeLayer()...)
			ref := reg.push(fmt.Sprintf("storage/many%d", n), "1", itImage{Layers: layers})

			if r := stMustRun(e, ref, "cat", "/top"); r.stdout != strconv.Itoa(n-1) {
				t.Errorf("cat /top = %q, want %d (the top layer wins)", r.stdout, n-1)
			}
			if r := stMustRun(e, ref, "ls", "/layers"); len(lines(r.stdout)) != n {
				t.Errorf("ls /layers: %d entries, want %d\n%s", len(lines(r.stdout)), n, r)
			}
			if leaked, err := mountsReferencing(e.root); err != nil || len(leaked) > 0 {
				t.Errorf("mounts left %q (%v)", leaked, err)
			}
		})
	}
}

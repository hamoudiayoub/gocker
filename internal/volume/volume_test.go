package volume

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/hamoudiayoub/gocker/internal/container"
	"github.com/hamoudiayoub/gocker/internal/types"
)

func TestParseSpec(t *testing.T) {
	ok := []struct {
		spec string
		want types.VolumeMount
	}{
		{"/src:/dst", types.VolumeMount{Source: "/src", Destination: "/dst"}},
		{"/src:/dst:rw", types.VolumeMount{Source: "/src", Destination: "/dst"}},
		{"/src:/dst:ro", types.VolumeMount{Source: "/src", Destination: "/dst", ReadOnly: true}},
		{"/a/b/../c/:/x/./y/", types.VolumeMount{Source: "/a/c", Destination: "/x/y"}},
		{"/:/host:ro", types.VolumeMount{Source: "/", Destination: "/host", ReadOnly: true}},
		{"//src//:/dst", types.VolumeMount{Source: "/src", Destination: "/dst"}},
		{"data:/data", types.VolumeMount{Name: "data", Destination: "/data"}},
		{"data:/data:ro", types.VolumeMount{Name: "data", Destination: "/data", ReadOnly: true}},
		{"My_vol.1-x:/v", types.VolumeMount{Name: "My_vol.1-x", Destination: "/v"}},
		{"0:/v", types.VolumeMount{Name: "0", Destination: "/v"}},
		{"data:/etc/app.conf", types.VolumeMount{Name: "data", Destination: "/etc/app.conf"}},
	}
	for _, tt := range ok {
		got, err := ParseSpec(tt.spec)
		if err != nil || got != tt.want {
			t.Errorf("ParseSpec(%q) = %+v, %v; want %+v", tt.spec, got, err, tt.want)
		}
	}

	bad := []string{
		"",
		":",
		"::",
		"/src",
		"data",
		"/src:",
		":/dst",
		"/src::ro",
		"/src:/dst:",
		"/src:/dst:ro:",
		"/src:/dst:ro:rw",
		"/a:b:/dst",
		"/src:/dst:RO",
		"/src:/dst:rx",
		"/src:/dst:z",
		"/src:/dst:ro,z",
		"/src:dst",
		"/src:./dst",
		"/src:/",
		"/src:/a/..",
		"/src:/a/../..",
		"data:relative",
		"./src:/dst",
		"src/sub:/dst",
		"../src:/dst",
		"~/src:/dst",
		".hidden:/dst",
		"_data:/dst",
		"-data:/dst",
		"da ta:/dst",
		"da/ta:/dst",
		strings.Repeat("a", 256) + ":/dst",
		"C:\\src:/dst",
	}
	for _, spec := range bad {
		if got, err := ParseSpec(spec); err == nil {
			t.Errorf("ParseSpec(%q) = %+v, nil; want an error", spec, got)
		}
	}
	if _, err := ParseSpec(strings.Repeat("a", 255) + ":/dst"); err != nil {
		t.Errorf("255-character name: %v", err)
	}
}

func TestValidName(t *testing.T) {
	for _, n := range []string{"a", "A", "0", "data", "a.b", "a_b", "a-b", "a..b", "x.", strings.Repeat("z", 255)} {
		if !validName(n) {
			t.Errorf("validName(%q) = false", n)
		}
	}
	for _, n := range []string{"", ".", "..", ".tmp-x", ".removing-x", "_x", "-x", "a/b", "a b", "é", "a:b", strings.Repeat("z", 256)} {
		if validName(n) {
			t.Errorf("validName(%q) = true", n)
		}
	}
}

func newTestStore(t *testing.T) (*Store, string) {
	t.Helper()
	root := t.TempDir()
	return New(root), root
}

func TestCreateGetList(t *testing.T) {
	s, root := newTestStore(t)
	if list, err := s.List(); err != nil || len(list) != 0 {
		t.Fatalf("List on an empty root = %v, %v", list, err)
	}
	if _, err := s.Get("data"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Get(missing) = %v, want ErrNotFound", err)
	}

	before := time.Now().Add(-time.Second)
	v, err := s.Create("data")
	if err != nil {
		t.Fatal(err)
	}
	mp := filepath.Join(root, "volumes", "data", "_data")
	if v.Name != "data" || v.Mountpoint != mp || v.CreatedAt.Before(before) || v.CreatedAt.After(time.Now()) {
		t.Errorf("Create = %+v, want name data, mountpoint %s, created now", v, mp)
	}
	fi, err := os.Stat(mp)
	if err != nil || !fi.IsDir() || fi.Mode().Perm() != 0o755 {
		t.Fatalf("mountpoint: %v, %v; want a 0755 directory", fi, err)
	}
	if _, err := os.Stat(filepath.Join(root, "volumes", "data", "volume.json")); err != nil {
		t.Errorf("metadata: %v", err)
	}

	// Idempotent: same volume, same creation time, data kept.
	if err := os.WriteFile(filepath.Join(mp, "f"), []byte("hi"), 0o644); err != nil {
		t.Fatal(err)
	}
	v2, err := s.Create("data")
	if err != nil || !reflect.DeepEqual(v, v2) {
		t.Errorf("second Create = %+v, %v; want %+v", v2, err, v)
	}
	if b, _ := os.ReadFile(filepath.Join(mp, "f")); string(b) != "hi" {
		t.Errorf("data lost by a second Create: %q", b)
	}
	g, err := s.Get("data")
	if err != nil || !reflect.DeepEqual(g, v) {
		t.Errorf("Get = %+v, %v; want %+v", g, err, v)
	}

	for _, n := range []string{"zeta", "alpha", "Beta"} {
		if _, err := s.Create(n); err != nil {
			t.Fatal(err)
		}
	}
	// Foreign entries are ignored: hidden ones, files, directories without _data.
	mustMkdirAll(t, filepath.Join(root, "volumes", ".tmp-123", "_data"))
	mustMkdirAll(t, filepath.Join(root, "volumes", ".removing-x", "_data"))
	mustMkdirAll(t, filepath.Join(root, "volumes", "nodata"))
	if err := os.WriteFile(filepath.Join(root, "volumes", "file"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	list, err := s.List()
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, v := range list {
		names = append(names, v.Name)
	}
	if want := []string{"Beta", "alpha", "data", "zeta"}; !reflect.DeepEqual(names, want) {
		t.Errorf("List names = %q, want %q", names, want)
	}
	for _, n := range []string{"nodata", "file", ".tmp-123", "../volumes/data", "data/_data"} {
		if _, err := s.Get(n); !errors.Is(err, ErrNotFound) {
			t.Errorf("Get(%q) = %v, want ErrNotFound", n, err)
		}
	}

	for _, n := range []string{"", ".x", "a/b", "../../etc"} {
		if _, err := s.Create(n); err == nil {
			t.Errorf("Create(%q): want an error", n)
		}
	}
	if _, err := s.Create("file"); err == nil {
		t.Error("Create over a file: want an error")
	}
	if _, err := s.Create("nodata"); err == nil || !strings.Contains(err.Error(), "is not a volume") {
		t.Errorf("Create over a directory without _data = %v, want an error", err)
	}
	if entries, _ := filepath.Glob(filepath.Join(root, "volumes", ".tmp-*")); len(entries) != 1 {
		t.Errorf("temporary directories left behind: %q", entries)
	}
}

func TestGetWithoutMetadata(t *testing.T) {
	// A volume directory without volume.json (or with a corrupt one) is
	// still a volume, dated by its directory.
	s, root := newTestStore(t)
	mustMkdirAll(t, filepath.Join(root, "volumes", "old", "_data"))
	mtime := time.Date(2025, 1, 2, 3, 4, 5, 0, time.UTC)
	if err := os.Chtimes(filepath.Join(root, "volumes", "old"), mtime, mtime); err != nil {
		t.Fatal(err)
	}
	v, err := s.Get("old")
	if err != nil || !v.CreatedAt.Equal(mtime) {
		t.Errorf("Get(old) = %+v, %v; want created %v", v, err, mtime)
	}
	if err := os.WriteFile(filepath.Join(root, "volumes", "old", "volume.json"), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(filepath.Join(root, "volumes", "old"), mtime, mtime); err != nil {
		t.Fatal(err)
	}
	if v, err := s.Get("old"); err != nil || !v.CreatedAt.Equal(mtime) {
		t.Errorf("Get(old) with corrupt metadata = %+v, %v", v, err)
	}
}

func TestConcurrentCreate(t *testing.T) {
	s, root := newTestStore(t)
	const n = 16
	var wg sync.WaitGroup
	vols := make([]*Volume, n)
	errs := make([]error, n)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			// Each goroutine has its own Store, like separate gocker processes.
			vols[i], errs[i] = New(root).Create("shared")
		}(i)
	}
	wg.Wait()
	for i := 0; i < n; i++ {
		if errs[i] != nil {
			t.Fatalf("Create #%d: %v", i, errs[i])
		}
		if !reflect.DeepEqual(vols[i], vols[0]) {
			t.Errorf("Create #%d = %+v, want the same volume as #0 %+v", i, vols[i], vols[0])
		}
	}
	entries, err := os.ReadDir(filepath.Join(root, "volumes"))
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Name() != "shared" {
		var names []string
		for _, e := range entries {
			names = append(names, e.Name())
		}
		t.Errorf("volumes dir = %q, want only shared", names)
	}
	if list, err := s.List(); err != nil || len(list) != 1 {
		t.Errorf("List = %+v, %v", list, err)
	}
}

func TestResolve(t *testing.T) {
	s, root := newTestStore(t)
	host := t.TempDir()
	file := filepath.Join(host, "file")
	if err := os.WriteFile(file, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(host, "link")
	if err := os.Symlink(file, link); err != nil {
		t.Fatal(err)
	}

	m := types.VolumeMount{Name: "data", Destination: "/data", ReadOnly: true}
	if err := s.Resolve(&m); err != nil {
		t.Fatal(err)
	}
	want := types.VolumeMount{Name: "data", Source: filepath.Join(root, "volumes", "data", "_data"), Destination: "/data", ReadOnly: true}
	if m != want {
		t.Errorf("Resolve(named) = %+v, want %+v", m, want)
	}
	if _, err := s.Get("data"); err != nil {
		t.Errorf("Resolve did not create the volume: %v", err)
	}

	for _, src := range []string{host, host + "/", file, link} {
		m := types.VolumeMount{Source: src, Destination: "/x"}
		if err := s.Resolve(&m); err != nil || m.Source != filepath.Clean(src) {
			t.Errorf("Resolve(%s) = %+v, %v", src, m, err)
		}
	}
	dangling := filepath.Join(host, "dangling")
	if err := os.Symlink(filepath.Join(host, "nowhere"), dangling); err != nil {
		t.Fatal(err)
	}
	for _, m := range []types.VolumeMount{
		{Source: filepath.Join(host, "missing"), Destination: "/x"},
		{Source: dangling, Destination: "/x"},
		{Source: "relative", Destination: "/x"},
		{Source: "", Destination: "/x"},
		{Source: host, Destination: "x"},
		{Source: host, Destination: "/"},
		{Name: "bad/name", Destination: "/x"},
	} {
		m := m
		if err := s.Resolve(&m); err == nil {
			t.Errorf("Resolve(%+v): want an error", m)
		}
	}
	if err := s.Resolve(nil); err == nil {
		t.Error("Resolve(nil): want an error")
	}
	// A failed resolution creates nothing.
	if _, err := s.Get("bad"); !errors.Is(err, ErrNotFound) {
		t.Errorf("Get(bad) = %v", err)
	}
}

// addContainer stores a container (config.json and state.json, through
// container.Store like gocker run does) mounting vols.
func addContainer(t *testing.T, root string, n int, vols ...types.VolumeMount) string {
	t.Helper()
	id := fmt.Sprintf("%064x", n+1)
	cfg := &types.ContainerConfig{ID: id, Name: fmt.Sprintf("c%d", n), Args: []string{"sh"}, Volumes: vols}
	if _, err := container.NewStore(filepath.Join(root, "containers")).Create(cfg); err != nil {
		t.Fatal(err)
	}
	return id
}

func TestRemove(t *testing.T) {
	s, root := newTestStore(t)
	if err := s.Remove("nope"); !errors.Is(err, ErrNotFound) {
		t.Errorf("Remove(missing) = %v, want ErrNotFound", err)
	}
	if err := s.Remove("a/b"); !errors.Is(err, ErrNotFound) {
		t.Errorf("Remove(invalid) = %v, want ErrNotFound", err)
	}

	data, err := s.Create("data")
	if err != nil {
		t.Fatal(err)
	}
	other, err := s.Create("other")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Create("free"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(data.Mountpoint, "f"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	host := t.TempDir()
	// "data" by name (stopped or running alike: only config.json counts),
	// "other" through its mountpoint as a host path, plus unrelated mounts.
	id1 := addContainer(t, root, 1, types.VolumeMount{Source: host, Destination: "/h"},
		types.VolumeMount{Name: "data", Source: data.Mountpoint, Destination: "/data"})
	id2 := addContainer(t, root, 2, types.VolumeMount{Source: other.Mountpoint + "/", Destination: "/o", ReadOnly: true})
	addContainer(t, root, 3)

	err = s.Remove("data")
	if !errors.Is(err, ErrInUse) || !strings.Contains(err.Error(), id1[:12]) {
		t.Errorf("Remove(data) = %v, want ErrInUse naming %s", err, id1[:12])
	}
	if !errors.Is(s.Remove("other"), ErrInUse) {
		t.Error("Remove(other): want ErrInUse (mounted by host path)")
	}
	if _, err := os.Stat(filepath.Join(data.Mountpoint, "f")); err != nil {
		t.Errorf("data touched by a refused Remove: %v", err)
	}

	if err := s.Remove("free"); err != nil {
		t.Errorf("Remove(free) = %v", err)
	}
	cs := container.NewStore(filepath.Join(root, "containers"))
	for _, id := range []string{id1, id2} {
		if err := cs.Delete(id); err != nil {
			t.Fatal(err)
		}
	}
	for _, n := range []string{"data", "other"} {
		if err := s.Remove(n); err != nil {
			t.Errorf("Remove(%s) once unused = %v", n, err)
		}
		if _, err := s.Get(n); !errors.Is(err, ErrNotFound) {
			t.Errorf("Get(%s) after Remove = %v", n, err)
		}
	}
	if err := s.Remove("data"); !errors.Is(err, ErrNotFound) {
		t.Errorf("second Remove = %v, want ErrNotFound", err)
	}
	entries, err := os.ReadDir(filepath.Join(root, "volumes"))
	if err != nil || len(entries) != 0 {
		t.Errorf("volumes dir after removing everything: %v, %v", entries, err)
	}
	// A removed volume can be created again, empty.
	v, err := s.Create("data")
	if err != nil {
		t.Fatal(err)
	}
	if entries, _ := os.ReadDir(v.Mountpoint); len(entries) != 0 {
		t.Errorf("recreated volume not empty: %v", entries)
	}
}

func TestNewMakesRootAbsolute(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	s := New("state")
	v, err := s.Create("v")
	if err != nil {
		t.Fatal(err)
	}
	if !filepath.IsAbs(v.Mountpoint) {
		t.Errorf("Mountpoint %q is not absolute", v.Mountpoint)
	}
	t.Setenv("GOCKER_ROOT", dir)
	if got := Default().root; got != dir {
		t.Errorf("Default().root = %q, want %q", got, dir)
	}
}

func mustMkdirAll(t *testing.T, p string) {
	t.Helper()
	if err := os.MkdirAll(p, 0o755); err != nil {
		t.Fatal(err)
	}
}

//go:build linux

package rootfs

// Like rootfs_test.go: pure helpers only, in t.TempDir(); no mount ever runs.

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/hamoudiayoub/gocker/internal/paths"
	"github.com/hamoudiayoub/gocker/internal/types"
)

func TestEtcFileMounts(t *testing.T) {
	dir := t.TempDir()
	if got, err := etcFileMounts(dir); err != nil || len(got) != 0 {
		t.Errorf("etcFileMounts(empty dir) = %v, %v; want nothing", got, err)
	}
	if got, err := etcFileMounts(filepath.Join(dir, "missing")); err != nil || len(got) != 0 {
		t.Errorf("etcFileMounts(missing dir) = %v, %v; want nothing", got, err)
	}

	// Only the files present are mounted, in a fixed order.
	mustWrite(t, filepath.Join(dir, "resolv.conf"))
	mustWrite(t, filepath.Join(dir, "hosts"))
	mustWrite(t, filepath.Join(dir, "config.json"))
	got, err := etcFileMounts(dir)
	if err != nil {
		t.Fatal(err)
	}
	want := []bindSpec{
		{source: filepath.Join(dir, "hosts"), dest: "/etc/hosts"},
		{source: filepath.Join(dir, "resolv.conf"), dest: "/etc/resolv.conf"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("etcFileMounts = %+v, want %+v", got, want)
	}

	mustWrite(t, filepath.Join(dir, "hostname"))
	got, err = etcFileMounts(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 3 || got[1] != (bindSpec{source: filepath.Join(dir, "hostname"), dest: "/etc/hostname"}) {
		t.Errorf("etcFileMounts = %+v, want hosts, hostname, resolv.conf", got)
	}
}

func TestEtcFileMountsRejectsNonRegular(t *testing.T) {
	for _, tc := range []struct {
		name string
		make func(p string)
	}{
		{"directory", func(p string) { mustMkdir(t, p) }},
		{"symlink", func(p string) { mustSymlink(t, "/etc/passwd", p) }},
	} {
		dir := t.TempDir()
		tc.make(filepath.Join(dir, "hosts"))
		if got, err := etcFileMounts(dir); err == nil || !strings.Contains(err.Error(), "not a regular file") {
			t.Errorf("%s as source: etcFileMounts = %v, %v; want an error", tc.name, got, err)
		}
	}
}

func TestMountEtcFilesWithoutFiles(t *testing.T) {
	// No file in the container directory (unit tests, or a shim that wrote
	// nothing): nothing is mounted and nothing is created in the root.
	t.Setenv("GOCKER_ROOT", t.TempDir())
	root := t.TempDir()
	id := strings.Repeat("a", 64)
	mustMkdir(t, paths.ContainerDir(id))
	for _, cfg := range []*types.ContainerConfig{{ID: id}, {}} {
		if err := mountEtcFiles(root, cfg); err != nil {
			t.Errorf("mountEtcFiles(ID %q) = %v", cfg.ID, err)
		}
	}
	if entries, _ := os.ReadDir(root); len(entries) != 0 {
		t.Errorf("root modified: %v", entries)
	}

	// A bad source fails before any mount.
	mustMkdir(t, filepath.Join(paths.ContainerDir(id), "hostname"))
	if err := mountEtcFiles(root, &types.ContainerConfig{ID: id}); err == nil {
		t.Error("mountEtcFiles with a directory as source: want an error")
	}
}

func TestEtcMountTargets(t *testing.T) {
	// The targets of the /etc mounts, created by fileInRoot in a root
	// without /etc, in a root whose /etc/hosts already exists, and through
	// a hostile /etc symlink.
	root, outside := newRootAndOutside(t)
	for _, name := range etcFiles {
		p, err := fileInRoot(root, "/etc/"+name)
		if err != nil {
			t.Fatalf("fileInRoot(/etc/%s): %v", name, err)
		}
		if p != filepath.Join(root, "etc", name) {
			t.Errorf("fileInRoot(/etc/%s) = %q", name, p)
		}
		if fi, err := os.Lstat(p); err != nil || !fi.Mode().IsRegular() || fi.Size() != 0 {
			t.Errorf("/etc/%s target: %v, %v; want an empty regular file", name, fi, err)
		}
	}
	// Existing targets are kept as they are.
	if err := os.WriteFile(filepath.Join(root, "etc", "hosts"), []byte("127.0.0.1 localhost\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := fileInRoot(root, "/etc/hosts"); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(filepath.Join(root, "etc", "hosts")); string(b) != "127.0.0.1 localhost\n" {
		t.Errorf("existing /etc/hosts changed to %q", b)
	}

	root2 := filepath.Join(root, "r2")
	mustMkdir(t, root2)
	mustSymlink(t, outside, filepath.Join(root2, "etc"))
	p, err := fileInRoot(root2, "/etc/resolv.conf")
	if err != nil || !strings.HasPrefix(p, root2+"/") {
		t.Errorf("fileInRoot through a hostile /etc = %q, %v; want a path inside %s", p, err, root2)
	}
}

func TestCreateEmptyFile(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "f")
	if err := createEmptyFile(p); err != nil {
		t.Fatal(err)
	}
	// Created meanwhile by a concurrent container: accepted.
	if err := createEmptyFile(p); err != nil {
		t.Errorf("createEmptyFile on an existing regular file: %v", err)
	}
	// Anything else in the way is refused, symlinks in particular.
	link := filepath.Join(dir, "link")
	mustSymlink(t, p, link)
	if err := createEmptyFile(link); err == nil {
		t.Error("createEmptyFile on a symlink: want an error")
	}
	sub := filepath.Join(dir, "sub")
	mustMkdir(t, sub)
	if err := createEmptyFile(sub); err == nil {
		t.Error("createEmptyFile on a directory: want an error")
	}
}

package storage

import (
	"archive/tar"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"sort"
	"testing"

	"golang.org/x/sys/unix"
)

// TestDiffTar builds an upper directory by hand (as OverlayFS leaves it)
// and checks its OCI tar: whiteouts, opaque directory, hard link, symlink,
// excluded mount targets; then extracts it again (round trip).
func TestDiffTar(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root: mknod and trusted.* xattrs")
	}
	s := New(t.TempDir())
	id := "c0ffee"
	upper := filepath.Join(s.containerDir(id), "upper")
	mk := func(rel string) string {
		p := filepath.Join(upper, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		return p
	}
	if err := os.WriteFile(mk("app/data.txt"), []byte("hello"), 0o640); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(mk("app/data.txt"), mk("app/hard")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("data.txt", mk("app/link")); err != nil {
		t.Fatal(err)
	}
	if err := unix.Mknod(mk("etc/removed"), unix.S_IFCHR, 0); err != nil { // whiteout
		t.Fatal(err)
	}
	if err := os.MkdirAll(mk("opq"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := unix.Setxattr(mk("opq"), "trusted.overlay.opaque", []byte("y"), 0); err != nil {
		t.Skipf("trusted xattrs unsupported here: %v", err)
	}
	if err := os.WriteFile(mk("opq/new"), []byte("n"), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{"etc/hosts", "etc/resolv.conf"} { // empty mount targets
		if err := os.WriteFile(mk(f), nil, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(mk("etc/hostname"), []byte("kept: not empty\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	tarPath := filepath.Join(t.TempDir(), "layer.tar")
	f, err := os.Create(tarPath)
	if err != nil {
		t.Fatal(err)
	}
	h := sha256.New()
	n, err := s.DiffTar(id, io.MultiWriter(f, h))
	f.Close()
	if err != nil {
		t.Fatal(err)
	}

	f, _ = os.Open(tarPath)
	tr := tar.NewReader(f)
	got := map[string]*tar.Header{}
	var names []string
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		got[hdr.Name] = hdr
		names = append(names, hdr.Name)
	}
	f.Close()
	sort.Strings(names)
	want := []string{"app/", "app/data.txt", "app/hard", "app/link", "etc/", "etc/.wh.removed",
		"etc/hostname", "opq/", "opq/.wh..wh..opq", "opq/new"}
	if len(names) != len(want) || n != len(want) {
		t.Fatalf("entries = %q (count %d), want %q", names, n, want)
	}
	for i := range want {
		if names[i] != want[i] {
			t.Fatalf("entries = %q, want %q", names, want)
		}
	}
	if got["app/hard"].Typeflag != tar.TypeLink && got["app/data.txt"].Typeflag != tar.TypeLink {
		t.Error("one of the two hard-linked names must be a tar hard link")
	}
	if got["app/link"].Typeflag != tar.TypeSymlink || got["app/link"].Linkname != "data.txt" {
		t.Errorf("symlink entry: %+v", got["app/link"])
	}
	if got["app/data.txt"].Mode&0o777 != 0o640 {
		t.Errorf("mode of app/data.txt = %o", got["app/data.txt"].Mode)
	}
	if _, ok := got["opq/"].PAXRecords["SCHILY.xattr.trusted.overlay.opaque"]; ok {
		t.Error("trusted.overlay.* xattrs must not be copied into the layer")
	}

	// Round trip: extracting the tar gives the OverlayFS form back.
	diffID := "sha256:" + hex.EncodeToString(h.Sum(nil))
	f, _ = os.Open(tarPath)
	defer f.Close()
	if err := s.ExtractLayer(diffID, f); err != nil {
		t.Fatal(err)
	}
	layer := s.LayerPath(diffID)
	var st unix.Stat_t
	if err := unix.Lstat(filepath.Join(layer, "etc", "removed"), &st); err != nil || st.Mode&unix.S_IFMT != unix.S_IFCHR || st.Rdev != 0 {
		t.Errorf("etc/removed is not a 0/0 whiteout after extraction: %v", err)
	}
	if v, err := getXattr(filepath.Join(layer, "opq"), "trusted.overlay.opaque"); err != nil || v != "y" {
		t.Errorf("opq is not opaque after extraction: %q, %v", v, err)
	}
	if b, err := os.ReadFile(filepath.Join(layer, "app", "hard")); err != nil || string(b) != "hello" {
		t.Errorf("app/hard = %q, %v", b, err)
	}

	// A container that changed nothing gives no entry.
	if err := os.RemoveAll(upper); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(upper, 0o755); err != nil {
		t.Fatal(err)
	}
	if n, err := s.DiffTar(id, io.Discard); err != nil || n != 0 {
		t.Errorf("empty upper: %d entries, %v", n, err)
	}
}

func getXattr(p, name string) (string, error) {
	buf := make([]byte, 64)
	n, err := unix.Lgetxattr(p, name, buf)
	if err != nil {
		return "", err
	}
	return string(buf[:n]), nil
}

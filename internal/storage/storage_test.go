package storage

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestParseDiffID(t *testing.T) {
	good := "sha256:" + strings.Repeat("ab", 32)
	if h, err := parseDiffID(good); err != nil || h != strings.Repeat("ab", 32) {
		t.Errorf("parseDiffID(%q) = %q, %v", good, h, err)
	}
	for _, bad := range []string{
		"",
		strings.Repeat("ab", 32),             // no algorithm
		"sha256:" + strings.Repeat("AB", 32), // uppercase
		"sha256:" + strings.Repeat("ab", 31), // short
		"sha256:" + strings.Repeat("ab", 32) + "a", // long
		"sha512:" + strings.Repeat("ab", 64),
		"sha256:" + strings.Repeat("ab", 31) + "/x",
		"sha256:../../../../../../../../../../../../../../../../../../../../../etc",
	} {
		if _, err := parseDiffID(bad); err == nil {
			t.Errorf("parseDiffID(%q): want an error", bad)
		}
	}
}

func TestLayerPathAndHasLayer(t *testing.T) {
	root := t.TempDir()
	s := New(root)
	d := "sha256:" + strings.Repeat("0f", 32)
	if want := filepath.Join(root, "layers", "sha256", strings.Repeat("0f", 32)); s.LayerPath(d) != want {
		t.Errorf("LayerPath = %s, want %s", s.LayerPath(d), want)
	}
	if s.HasLayer(d) {
		t.Error("HasLayer of a missing layer: want false")
	}
	if s.HasLayer("sha256:..") || s.HasLayer("") {
		t.Error("HasLayer of an invalid diffID: want false")
	}
}

func TestValidID(t *testing.T) {
	if err := validID(strings.Repeat("a", 64)); err != nil {
		t.Errorf("validID: %v", err)
	}
	for _, bad := range []string{"", ".", "..", "a/b", "../x", "a\x00b"} {
		if err := validID(bad); err == nil {
			t.Errorf("validID(%q): want an error", bad)
		}
	}
}

func TestDecompressDetection(t *testing.T) {
	raw := []byte("plain tar bytes")
	r, err := decompress(bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := io.ReadAll(r); !bytes.Equal(got, raw) {
		t.Errorf("plain stream: got %q", got)
	}

	r, err = decompress(bytes.NewReader(gzipBytes(t, raw)))
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := io.ReadAll(r); !bytes.Equal(got, raw) {
		t.Errorf("gzip stream: got %q", got)
	}

	zstd := append([]byte{0x28, 0xb5, 0x2f, 0xfd}, "frame"...)
	if _, err := decompress(bytes.NewReader(zstd)); err == nil || !strings.Contains(err.Error(), "zstd layers are not supported") {
		t.Errorf("zstd stream: want a clear error, got %v", err)
	}

	r, err = decompress(bytes.NewReader(nil))
	if err != nil {
		t.Fatalf("empty stream: %v", err)
	}
	if got, _ := io.ReadAll(r); len(got) != 0 {
		t.Errorf("empty stream: got %q", got)
	}
}

func TestExtractLayerRejectsZstdAndBadDiffID(t *testing.T) {
	root := t.TempDir()
	s := New(root)
	zstd := []byte{0x28, 0xb5, 0x2f, 0xfd, 0, 0, 0, 0}
	d := fmt.Sprintf("sha256:%x", sha256.Sum256(zstd))
	if err := s.ExtractLayer(d, bytes.NewReader(zstd)); err == nil || !strings.Contains(err.Error(), "zstd layers are not supported") {
		t.Errorf("zstd layer: want a clear error, got %v", err)
	}
	if err := s.ExtractLayer("sha256:nothex", bytes.NewReader(nil)); err == nil {
		t.Error("invalid diffID: want an error")
	}
	if s.HasLayer(d) {
		t.Error("HasLayer after a refused layer: want false")
	}
	checkNoTemp(t, s)
}

// realisticLowers returns n layer paths under a typical root.
func realisticLowers(root string, n int) []string {
	out := make([]string, n)
	for i := range out {
		sum := sha256.Sum256([]byte{byte(i), byte(i >> 8)})
		out[i] = filepath.Join(root, "layers", "sha256", fmt.Sprintf("%x", sum))
	}
	return out
}

func TestOverlayDataFewLayers(t *testing.T) {
	data, ok := absoluteOverlayData([]string{"index=off"}, []string{"/l/top", "/l/bottom"}, "/c/upper", "/c/work")
	if !ok {
		t.Fatal("two short layers: want absolute paths")
	}
	if want := "index=off,lowerdir=/l/top:/l/bottom,upperdir=/c/upper,workdir=/c/work"; data != want {
		t.Errorf("data = %q, want %q", data, want)
	}
	data, ok = absoluteOverlayData(nil, []string{"/l/one"}, "/c/upper", "/c/work")
	if want := "lowerdir=/l/one,upperdir=/c/upper,workdir=/c/work"; !ok || data != want {
		t.Errorf("one layer: data = %q (%v), want %q", data, ok, want)
	}
	// Typical image: a handful of layers under /var/lib/gocker fits.
	lowers := realisticLowers("/var/lib/gocker", 10)
	if _, ok := absoluteOverlayData([]string{"index=off"}, lowers, "/var/lib/gocker/containers/"+strings.Repeat("c", 64)+"/upper", "/var/lib/gocker/containers/"+strings.Repeat("c", 64)+"/work"); !ok {
		t.Error("10 layers: want absolute paths")
	}
}

func TestOverlayDataSpecialCharacters(t *testing.T) {
	for _, p := range []string{"/a,b", "/a:b", `/a\b`} {
		if _, ok := absoluteOverlayData(nil, []string{p}, "/u", "/w"); ok {
			t.Errorf("lower %q: want the descriptor form", p)
		}
		if _, ok := absoluteOverlayData(nil, []string{"/l"}, p, "/w"); ok {
			t.Errorf("upper %q: want the descriptor form", p)
		}
	}
}

func TestOverlayDataManyLayers(t *testing.T) {
	root := "/var/lib/gocker"
	upper := root + "/containers/" + strings.Repeat("c", 64) + "/upper"
	work := root + "/containers/" + strings.Repeat("c", 64) + "/work"
	for _, n := range []int{100, 128, 250, maxLayers} {
		lowers := realisticLowers(root, n)
		if data, ok := absoluteOverlayData([]string{"index=off"}, lowers, upper, work); ok {
			t.Errorf("%d layers: absolute options (%d bytes) must not be used", n, len(data))
		}
		// The descriptor form: fds 3.. for the lowers, then upper and work,
		// leaving room for descriptors a busy process already holds.
		fds := make([]int, n)
		for i := range fds {
			fds[i] = 1000 + i
		}
		data := fdOverlayData([]string{"index=off"}, fds, 1000+n, 1001+n)
		if !fitsMountData(data) || len(data) >= mountDataMax {
			t.Errorf("%d layers by descriptor: %d bytes, want < %d", n, len(data), mountDataMax)
		}
		if !strings.HasPrefix(data, "index=off,lowerdir=1000:1001:") || !strings.HasSuffix(data, fmt.Sprintf(",upperdir=%d,workdir=%d", 1000+n, 1001+n)) {
			t.Errorf("%d layers by descriptor: unexpected options %.80q...", n, data)
		}
		if got := strings.Count(strings.SplitN(strings.TrimPrefix(data, "index=off,lowerdir="), ",", 2)[0], ":") + 1; got != n {
			t.Errorf("%d layers by descriptor: %d lowers in the options", n, got)
		}
	}
	// The limit itself: 4095 bytes of data plus the NUL fit, 4096 do not.
	if !fitsMountData(strings.Repeat("x", mountDataMax-1)) || fitsMountData(strings.Repeat("x", mountDataMax)) {
		t.Error("fitsMountData: wrong boundary")
	}
}

func TestParseMountPoints(t *testing.T) {
	mi := `22 1 8:1 / / rw,relatime shared:1 - ext4 /dev/sda1 rw
25 22 0:22 / /proc rw,nosuid shared:12 - proc proc rw
40 22 0:35 / /var/lib/gocker/containers/abc/merged rw,relatime shared:20 - overlay overlay rw,lowerdir=/l1:/l2,upperdir=/u,workdir=/w
41 40 0:36 / /var/lib/gocker/containers/abc/merged/proc rw - proc proc rw
42 22 0:37 / /var/lib/gocker/containers/abc/merged2 rw - tmpfs tmpfs rw
43 40 0:38 / /var/lib/gocker/containers/abc/merged rw - overlay overlay rw
44 22 0:39 / /mnt/with\040space\134dir rw - tmpfs tmpfs rw
bogus line
`
	points, err := parseMountPoints(strings.NewReader(mi))
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"/", "/proc",
		"/var/lib/gocker/containers/abc/merged",
		"/var/lib/gocker/containers/abc/merged/proc",
		"/var/lib/gocker/containers/abc/merged2",
		"/var/lib/gocker/containers/abc/merged",
		`/mnt/with space\dir`,
	}
	if !slices.Equal(points, want) {
		t.Fatalf("parseMountPoints = %q, want %q", points, want)
	}
	below := mountsAtOrBelow(points, "/var/lib/gocker/containers/abc/merged")
	wantBelow := []string{
		"/var/lib/gocker/containers/abc/merged", // stacked on top: first
		"/var/lib/gocker/containers/abc/merged/proc",
		"/var/lib/gocker/containers/abc/merged",
	}
	if !slices.Equal(below, wantBelow) {
		t.Errorf("mountsAtOrBelow = %q, want %q", below, wantBelow)
	}
	if got := mountsAtOrBelow(points, "/var/lib/gocker/containers/abc/upper"); len(got) != 0 {
		t.Errorf("mountsAtOrBelow(upper) = %q, want none", got)
	}
}

func TestUnescapeMountinfo(t *testing.T) {
	for in, want := range map[string]string{
		`/plain`:          "/plain",
		`/a\040b`:         "/a b",
		`/tab\011nl\012`:  "/tab\tnl\n",
		`/back\134slash`:  `/back\slash`,
		`/trailing\04`:    `/trailing\04`,
		`/not\9octal\0x1`: `/not\9octal\0x1`,
	} {
		if got := unescapeMountinfo(in); got != want {
			t.Errorf("unescapeMountinfo(%q) = %q, want %q", in, got, want)
		}
	}
}

// gzipBytes returns b gzip-compressed.
func gzipBytes(t *testing.T, b []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	if _, err := zw.Write(b); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// checkNoTemp fails if a temporary layer directory was left behind.
func checkNoTemp(t *testing.T, s *Store) {
	t.Helper()
	entries, err := os.ReadDir(s.layersDir())
	if errors.Is(err, fs.ErrNotExist) {
		return
	}
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".tmp-") {
			t.Errorf("temporary layer directory left behind: %s", e.Name())
		}
	}
}

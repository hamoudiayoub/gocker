package storage

import (
	"archive/tar"
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// These tests create device nodes, change owners and set trusted.* extended
// attributes in t.TempDir(): they need root (scripts/test-linux.sh runs them
// as root in WSL). They never mount anything.

func requireRoot(t *testing.T) {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("needs root (mknod, chown, trusted.* xattrs)")
	}
}

// tEntry is one archive entry: a header and, for a regular file, its body.
type tEntry struct {
	hdr  tar.Header
	body string
}

var (
	t0 = time.Date(2020, 1, 2, 3, 4, 5, 0, time.UTC)
	t1 = time.Date(2021, 6, 7, 8, 9, 10, 0, time.UTC)
	t2 = time.Date(2022, 11, 12, 13, 14, 15, 0, time.UTC)
)

func tDir(name string, mode int64) tEntry {
	return tEntry{hdr: tar.Header{Typeflag: tar.TypeDir, Name: name, Mode: mode, ModTime: t0}}
}

func tFile(name string, mode int64, body string) tEntry {
	return tEntry{hdr: tar.Header{Typeflag: tar.TypeReg, Name: name, Mode: mode, ModTime: t1}, body: body}
}

func tSymlink(name, target string) tEntry {
	return tEntry{hdr: tar.Header{Typeflag: tar.TypeSymlink, Name: name, Linkname: target, Mode: 0o777, ModTime: t2}}
}

func tHardlink(name, target string) tEntry {
	return tEntry{hdr: tar.Header{Typeflag: tar.TypeLink, Name: name, Linkname: target, ModTime: t1}}
}

// tarOf builds an uncompressed PAX archive.
func tarOf(t *testing.T, entries ...tEntry) []byte {
	t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for _, e := range entries {
		hdr := e.hdr
		hdr.Format = tar.FormatPAX
		if hdr.Typeflag == tar.TypeReg {
			hdr.Size = int64(len(e.body))
		}
		if err := tw.WriteHeader(&hdr); err != nil {
			t.Fatalf("tar header %s: %v", hdr.Name, err)
		}
		if hdr.Typeflag == tar.TypeReg {
			if _, err := io.WriteString(tw, e.body); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func diffIDOf(raw []byte) string { return fmt.Sprintf("sha256:%x", sha256.Sum256(raw)) }

// mustExtract extracts raw (blob is raw or its gzip form) and returns the
// layer directory.
func mustExtract(t *testing.T, s *Store, raw, blob []byte) string {
	t.Helper()
	d := diffIDOf(raw)
	if err := s.ExtractLayer(d, bytes.NewReader(blob)); err != nil {
		t.Fatalf("ExtractLayer: %v", err)
	}
	if !s.HasLayer(d) {
		t.Fatal("HasLayer after ExtractLayer: want true")
	}
	checkNoTemp(t, s)
	return s.LayerPath(d)
}

func lstat(t *testing.T, p string) *unix.Stat_t {
	t.Helper()
	var st unix.Stat_t
	if err := unix.Lstat(p, &st); err != nil {
		t.Fatalf("lstat %s: %v", p, err)
	}
	return &st
}

func getxattr(p, name string) (string, error) {
	buf := make([]byte, 256)
	n, err := unix.Lgetxattr(p, name, buf)
	if err != nil {
		return "", err
	}
	return string(buf[:n]), nil
}

func readFile(t *testing.T, p string) string {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func checkMtime(t *testing.T, p string, want time.Time) {
	t.Helper()
	st := lstat(t, p)
	if got := time.Unix(st.Mtim.Sec, st.Mtim.Nsec); !got.Equal(want) {
		t.Errorf("%s: mtime %v, want %v", p, got.UTC(), want)
	}
}

// capNetBindService is a version 2 security.capability value granting
// CAP_NET_BIND_SERVICE (effective, permitted).
func capNetBindService() string {
	b := make([]byte, 20)
	binary.LittleEndian.PutUint32(b[0:], 0x02000001) // VFS_CAP_REVISION_2 | VFS_CAP_FLAGS_EFFECTIVE
	binary.LittleEndian.PutUint32(b[4:], 1<<10)      // permitted[0]: CAP_NET_BIND_SERVICE
	return string(b)
}

func TestExtractEntries(t *testing.T) {
	requireRoot(t)
	setuid := tFile("bin/su", 0o4755, "su binary")
	setgid := tFile("bin/sg", 0o2750, "sg binary")
	setgid.hdr.Uid, setgid.hdr.Gid = 1000, 1001
	link := tSymlink("link", "bin/su")
	link.hdr.Uid, link.hdr.Gid = 1000, 1000
	null := tEntry{hdr: tar.Header{Typeflag: tar.TypeChar, Name: "dev/null", Mode: 0o666, Devmajor: 1, Devminor: 3, ModTime: t1}}
	sda := tEntry{hdr: tar.Header{Typeflag: tar.TypeBlock, Name: "dev/sda", Mode: 0o660, Gid: 6, Devmajor: 8, Devminor: 0, ModTime: t1}}
	fifo := tEntry{hdr: tar.Header{Typeflag: tar.TypeFifo, Name: "run/fifo", Mode: 0o620, ModTime: t1}}
	xf := tFile("xattr-file", 0o755, "caps")
	xf.hdr.Uid, xf.hdr.Gid = 1000, 1000
	xf.hdr.PAXRecords = map[string]string{
		"SCHILY.xattr.user.test":                "hello",
		"SCHILY.xattr.trusted.test":             "trusted",
		"SCHILY.xattr.security.capability":      capNetBindService(),
		"SCHILY.xattr.trusted.overlay.redirect": "/elsewhere",
		"SCHILY.xattr.trusted.overlay.opaque":   "y",
	}
	xd := tDir("xattr-dir/", 0o750)
	xd.hdr.PAXRecords = map[string]string{"SCHILY.xattr.user.dir": "dv"}
	ro := tDir("ro/", 0o555)
	ro.hdr.ModTime = t2
	root := tDir("./", 0o751)

	raw := tarOf(t,
		root,
		tDir("bin/", 0o755),
		setuid,
		setgid,
		tDir("tmp/", 0o1777),
		ro,
		tFile("ro/f", 0o444, "read only"),
		link,
		tSymlink("abs-link", "/etc/passwd"),
		tHardlink("bin/su-hard", "bin/su"),
		tHardlink("./link-hard", "/link"),
		tDir("dev/", 0o755),
		null,
		sda,
		fifo,
		xf,
		xd,
		tFile("implicit/parents/file", 0o600, "deep"),
	)
	s := New(t.TempDir())
	layer := mustExtract(t, s, raw, raw)

	modes := map[string]uint32{
		"":           unix.S_IFDIR | 0o751,
		"bin":        unix.S_IFDIR | 0o755,
		"bin/su":     unix.S_IFREG | 0o4755,
		"bin/sg":     unix.S_IFREG | 0o2750,
		"tmp":        unix.S_IFDIR | 0o1777,
		"ro":         unix.S_IFDIR | 0o555,
		"ro/f":       unix.S_IFREG | 0o444,
		"link":       unix.S_IFLNK | 0o777,
		"dev/null":   unix.S_IFCHR | 0o666,
		"dev/sda":    unix.S_IFBLK | 0o660,
		"run":        unix.S_IFDIR | 0o755, // implicit parent
		"run/fifo":   unix.S_IFIFO | 0o620,
		"xattr-file": unix.S_IFREG | 0o755,
		"xattr-dir":  unix.S_IFDIR | 0o750,
		"implicit":   unix.S_IFDIR | 0o755,
	}
	for name, want := range modes {
		if st := lstat(t, filepath.Join(layer, name)); st.Mode != want {
			t.Errorf("%q: mode %o, want %o", name, st.Mode, want)
		}
	}
	owners := map[string][2]uint32{"bin/su": {0, 0}, "bin/sg": {1000, 1001}, "link": {1000, 1000}, "dev/sda": {0, 6}, "xattr-file": {1000, 1000}}
	for name, want := range owners {
		if st := lstat(t, filepath.Join(layer, name)); st.Uid != want[0] || st.Gid != want[1] {
			t.Errorf("%q: owner %d:%d, want %d:%d", name, st.Uid, st.Gid, want[0], want[1])
		}
	}
	if got := readFile(t, filepath.Join(layer, "bin/su")); got != "su binary" {
		t.Errorf("bin/su content %q", got)
	}
	if got := readFile(t, filepath.Join(layer, "implicit/parents/file")); got != "deep" {
		t.Errorf("implicit/parents/file content %q", got)
	}
	if got, err := os.Readlink(filepath.Join(layer, "link")); err != nil || got != "bin/su" {
		t.Errorf("link -> %q, %v", got, err)
	}
	if got, err := os.Readlink(filepath.Join(layer, "abs-link")); err != nil || got != "/etc/passwd" {
		t.Errorf("abs-link -> %q, %v (absolute targets are kept verbatim)", got, err)
	}
	su, hard := lstat(t, filepath.Join(layer, "bin/su")), lstat(t, filepath.Join(layer, "bin/su-hard"))
	if su.Ino != hard.Ino || su.Nlink != 2 {
		t.Errorf("bin/su-hard: inode %d (bin/su %d), nlink %d", hard.Ino, su.Ino, su.Nlink)
	}
	if l, lh := lstat(t, filepath.Join(layer, "link")), lstat(t, filepath.Join(layer, "link-hard")); l.Ino != lh.Ino || lh.Mode&unix.S_IFMT != unix.S_IFLNK {
		t.Errorf("link-hard: want a hard link to the symlink itself (mode %o)", lh.Mode)
	}
	for name, want := range map[string][2]uint32{"dev/null": {1, 3}, "dev/sda": {8, 0}} {
		st := lstat(t, filepath.Join(layer, name))
		if unix.Major(st.Rdev) != want[0] || unix.Minor(st.Rdev) != want[1] {
			t.Errorf("%s: device %d:%d, want %d:%d", name, unix.Major(st.Rdev), unix.Minor(st.Rdev), want[0], want[1])
		}
	}

	xpath := filepath.Join(layer, "xattr-file")
	for name, want := range map[string]string{"user.test": "hello", "trusted.test": "trusted", "security.capability": capNetBindService()} {
		if got, err := getxattr(xpath, name); err != nil || got != want {
			t.Errorf("xattr-file %s = %q, %v; want %q (set after chown)", name, got, err, want)
		}
	}
	for _, name := range []string{"trusted.overlay.redirect", "trusted.overlay.opaque"} {
		if _, err := getxattr(xpath, name); !errors.Is(err, unix.ENODATA) {
			t.Errorf("xattr-file %s: want it dropped, got %v", name, err)
		}
	}
	if got, err := getxattr(filepath.Join(layer, "xattr-dir"), "user.dir"); err != nil || got != "dv" {
		t.Errorf("xattr-dir user.dir = %q, %v", got, err)
	}

	// Times: files and symlinks from their header, directories too even
	// though entries were created in them afterwards.
	checkMtime(t, filepath.Join(layer, "bin/su"), t1)
	checkMtime(t, filepath.Join(layer, "link"), t2)
	checkMtime(t, filepath.Join(layer, "ro"), t2)
	checkMtime(t, filepath.Join(layer, "bin"), t0)
	checkMtime(t, filepath.Join(layer, "dev"), t0)
	checkMtime(t, layer, t0)
}

func TestExtractGzipAndPadding(t *testing.T) {
	requireRoot(t)
	raw := tarOf(t, tFile("hello", 0o644, "world"))
	// GNU tar pads archives to a 10 KiB record: the padding after the
	// end-of-archive marker is part of the DiffID.
	raw = append(raw, make([]byte, 10240)...)
	s := New(t.TempDir())
	layer := mustExtract(t, s, raw, gzipBytes(t, raw))
	if got := readFile(t, filepath.Join(layer, "hello")); got != "world" {
		t.Errorf("hello = %q", got)
	}
	if st := lstat(t, layer); st.Mode != unix.S_IFDIR|0o755 {
		t.Errorf("layer root without a ./ entry: mode %o, want 0755", st.Mode)
	}
}

func TestExtractEmptyLayer(t *testing.T) {
	requireRoot(t)
	raw := tarOf(t)
	s := New(t.TempDir())
	layer := mustExtract(t, s, raw, gzipBytes(t, raw))
	if entries, err := os.ReadDir(layer); err != nil || len(entries) != 0 {
		t.Errorf("empty layer: %v, %v", entries, err)
	}
}

func TestExtractWhiteouts(t *testing.T) {
	requireRoot(t)
	gone := tFile(".wh.gone", 0o644, "")
	gone.hdr.Uid, gone.hdr.Gid = 1000, 1000
	raw := tarOf(t,
		tDir("dir/", 0o755),
		tFile("dir/.wh..wh..opq", 0o644, ""),
		tFile("dir/keep", 0o644, "kept"),
		gone,
		tFile("sub/.wh.file", 0o644, ""),               // parent not in the archive
		tFile("newdir/.wh..wh..opq", 0o644, ""),        // opaque directory not in the archive
		tFile("replaced", 0o644, "first"),              // a whiteout replaces what is there
		tFile(".wh.replaced", 0o644, ""),               //
		tDir("tree/", 0o755),                           // ... even a whole directory
		tFile("tree/x", 0o644, "x"),                    //
		tFile(".wh.tree", 0o644, ""),                   //
		tFile("dir/.wh..wh.aufs", 0o644, ""),           // nested AUFS metadata: skipped
		tDir(".wh..wh.plnk/", 0o700),                   // AUFS hard link directory
		tFile(".wh..wh.plnk/1234.5678", 0o644, "aufs"), // ... a link target
		tHardlink("aufs-linked", ".wh..wh.plnk/1234.5678"),
	)
	s := New(t.TempDir())
	layer := mustExtract(t, s, raw, gzipBytes(t, raw))

	for _, name := range []string{"gone", "sub/file", "replaced", "tree"} {
		st := lstat(t, filepath.Join(layer, name))
		if st.Mode&unix.S_IFMT != unix.S_IFCHR || st.Rdev != 0 {
			t.Errorf("%s: want a 0/0 character device, got mode %o rdev %d", name, st.Mode, st.Rdev)
		}
	}
	if st := lstat(t, filepath.Join(layer, "gone")); st.Uid != 1000 || st.Gid != 1000 {
		t.Errorf("gone: owner %d:%d, want 1000:1000", st.Uid, st.Gid)
	}
	for _, name := range []string{"dir", "newdir"} {
		if got, err := getxattr(filepath.Join(layer, name), "trusted.overlay.opaque"); err != nil || got != "y" {
			t.Errorf("%s: trusted.overlay.opaque = %q, %v; want y", name, got, err)
		}
	}
	if st := lstat(t, filepath.Join(layer, "newdir")); st.Mode != unix.S_IFDIR|0o755 {
		t.Errorf("newdir: mode %o, want a 0755 directory", st.Mode)
	}
	if _, err := getxattr(filepath.Join(layer, "sub"), "trusted.overlay.opaque"); !errors.Is(err, unix.ENODATA) {
		t.Errorf("sub: want no opaque xattr, got %v", err)
	}
	if got := readFile(t, filepath.Join(layer, "dir/keep")); got != "kept" {
		t.Errorf("dir/keep = %q", got)
	}
	if got := readFile(t, filepath.Join(layer, "aufs-linked")); got != "aufs" {
		t.Errorf("aufs-linked = %q", got)
	}
	err := filepath.WalkDir(layer, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if strings.HasPrefix(d.Name(), ".wh.") {
			t.Errorf("whiteout entry extracted as such: %s", p)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

// snapshot returns every path below dir with its type and content.
func snapshot(t *testing.T, dir string) map[string]string {
	t.Helper()
	out := map[string]string{}
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(dir, p)
		switch {
		case d.Type()&fs.ModeSymlink != 0:
			target, _ := os.Readlink(p)
			out[rel] = "link:" + target
		case d.IsDir():
			out[rel] = "dir"
		default:
			b, _ := os.ReadFile(p)
			out[rel] = "file:" + string(b)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestExtractPathTraversal(t *testing.T) {
	requireRoot(t)
	outside := t.TempDir()
	if err := os.WriteFile(filepath.Join(outside, "orig"), []byte("orig"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(outside, 0o755); err != nil {
		t.Fatal(err)
	}
	before := snapshot(t, outside)
	root := t.TempDir()
	rel := strings.Repeat("../", 20)
	raw := tarOf(t,
		tFile("../../escape1", 0o644, "1"),
		tFile("/abs-escape", 0o644, "2"),
		tFile(rel+strings.TrimPrefix(outside, "/")+"/escape-rel", 0o644, "rel"),
		tSymlink("up", rel),
		tFile("up/escape2", 0o644, "3"),
		tSymlink("out", outside),
		tFile("out/escape3", 0o644, "4"),
		tSymlink("victim", filepath.Join(outside, "orig")),
		tFile("victim", 0o644, "pwned"),
		tSymlink("dirlink", outside),
		tDir("dirlink/", 0o700), // replaces the symlink, never chmods its target
		tSymlink("chain1", "chain2"),
		tSymlink("chain2", "/"+rel+strings.TrimPrefix(outside, "/")),
		tFile("chain1/escape4", 0o644, "5"),
	)
	s := New(root)
	layer := mustExtract(t, s, raw, raw)

	if after := snapshot(t, outside); !mapsEqual(before, after) {
		t.Errorf("outside directory changed:\nbefore %v\nafter  %v", before, after)
	}
	if st := lstat(t, outside); st.Mode&0o7777 != 0o755 {
		t.Errorf("outside directory mode changed to %o", st.Mode&0o7777)
	}
	inside := filepath.Join(layer, strings.TrimPrefix(outside, "/"))
	for p, want := range map[string]string{
		filepath.Join(layer, "escape1"):     "1",
		filepath.Join(layer, "abs-escape"):  "2",
		filepath.Join(inside, "escape-rel"): "rel",
		filepath.Join(layer, "escape2"):     "3",
		filepath.Join(inside, "escape3"):    "4",
		filepath.Join(layer, "victim"):      "pwned",
		filepath.Join(inside, "escape4"):    "5",
	} {
		if got := readFile(t, p); got != want {
			t.Errorf("%s = %q, want %q", p, got, want)
		}
	}
	if st := lstat(t, filepath.Join(layer, "victim")); st.Mode&unix.S_IFMT != unix.S_IFREG {
		t.Errorf("victim: want a regular file replacing the symlink, mode %o", st.Mode)
	}
	if st := lstat(t, filepath.Join(layer, "dirlink")); st.Mode != unix.S_IFDIR|0o700 {
		t.Errorf("dirlink: want a 0700 directory replacing the symlink, mode %o", st.Mode)
	}
	// Nothing next to the layer either.
	entries, err := os.ReadDir(root)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Name() != "layers" {
		t.Errorf("store root holds %v, want only layers", entries)
	}
	entries, err = os.ReadDir(filepath.Join(root, "layers"))
	if err != nil || len(entries) != 1 || entries[0].Name() != "sha256" {
		t.Errorf("layers holds %v (%v), want only sha256", entries, err)
	}
}

func mapsEqual(a, b map[string]string) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if w, ok := b[k]; !ok || w != v {
			return false
		}
	}
	return true
}

func TestExtractHardlinkEscape(t *testing.T) {
	requireRoot(t)
	outside := t.TempDir()
	secret := filepath.Join(outside, "secret")
	if err := os.WriteFile(secret, []byte("secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	cases := map[string][]tEntry{
		"dotdot":   {tHardlink("hl", strings.Repeat("../", 20)+strings.TrimPrefix(secret, "/"))},
		"absolute": {tHardlink("hl", secret)},
		"symlinked parent": {
			tSymlink("sl", outside),
			tHardlink("hl", "sl/secret"),
		},
		"symlinked parent, relative": {
			tSymlink("sl", strings.Repeat("../", 20)+strings.TrimPrefix(outside, "/")),
			tHardlink("hl", "sl/secret"),
		},
	}
	for name, entries := range cases {
		t.Run(name, func(t *testing.T) {
			s := New(t.TempDir())
			raw := tarOf(t, entries...)
			d := diffIDOf(raw)
			if err := s.ExtractLayer(d, bytes.NewReader(raw)); err == nil {
				t.Error("hard link to a file outside the layer: want an error")
			}
			if s.HasLayer(d) {
				t.Error("HasLayer after a failed extraction: want false")
			}
			checkNoTemp(t, s)
			if st := lstat(t, secret); st.Nlink != 1 {
				t.Errorf("outside file now has %d links", st.Nlink)
			}
		})
	}
}

func TestExtractDigestMismatch(t *testing.T) {
	requireRoot(t)
	raw := tarOf(t, tFile("a", 0o644, "a"), tDir("d/", 0o000), tFile("d/b", 0o644, "b"))
	wrong := diffIDOf([]byte("something else"))
	s := New(t.TempDir())
	err := s.ExtractLayer(wrong, bytes.NewReader(gzipBytes(t, raw)))
	if err == nil || !strings.Contains(err.Error(), diffIDOf(raw)) {
		t.Errorf("wrong diffID: want an error naming the actual digest, got %v", err)
	}
	if s.HasLayer(wrong) {
		t.Error("HasLayer after a mismatch: want false")
	}
	entries, err := os.ReadDir(s.layersDir())
	if err != nil || len(entries) != 0 {
		t.Errorf("layers directory after a mismatch: %v (%v), want empty", entries, err)
	}
}

func TestExtractInvalidArchive(t *testing.T) {
	requireRoot(t)
	garbage := bytes.Repeat([]byte("not a tar archive "), 100)
	s := New(t.TempDir())
	d := diffIDOf(garbage)
	if err := s.ExtractLayer(d, bytes.NewReader(garbage)); err == nil {
		t.Error("garbage layer: want an error")
	}
	if s.HasLayer(d) {
		t.Error("HasLayer after a failure: want false")
	}
	checkNoTemp(t, s)
}

func TestExtractConcurrent(t *testing.T) {
	requireRoot(t)
	var entries []tEntry
	for i := range 50 {
		entries = append(entries, tFile(fmt.Sprintf("dir%d/file%d", i%5, i), 0o644, strings.Repeat("x", i*100)))
	}
	raw := tarOf(t, entries...)
	blob := gzipBytes(t, raw)
	d := diffIDOf(raw)
	s := New(t.TempDir())

	const n = 8
	var wg sync.WaitGroup
	errs := make([]error, n)
	for i := range n {
		wg.Go(func() { errs[i] = s.ExtractLayer(d, bytes.NewReader(blob)) })
	}
	wg.Wait()
	for i, err := range errs {
		if err != nil {
			t.Errorf("extraction %d: %v", i, err)
		}
	}
	names, err := os.ReadDir(s.layersDir())
	if err != nil {
		t.Fatal(err)
	}
	if len(names) != 1 || names[0].Name() != hexOf(d) {
		t.Errorf("layers directory holds %v, want only %s", names, hexOf(d))
	}
	if got := readFile(t, filepath.Join(s.LayerPath(d), "dir4/file49")); got != strings.Repeat("x", 4900) {
		t.Errorf("dir4/file49: %d bytes", len(got))
	}
}

func TestExtractExistingLayerDrainsBlob(t *testing.T) {
	requireRoot(t)
	raw := tarOf(t, tFile("a", 0o644, "a"))
	s := New(t.TempDir())
	mustExtract(t, s, raw, raw)
	marker := filepath.Join(s.LayerPath(diffIDOf(raw)), "marker")
	if err := os.WriteFile(marker, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	r := bytes.NewReader(gzipBytes(t, raw))
	if err := s.ExtractLayer(diffIDOf(raw), r); err != nil {
		t.Fatalf("existing layer: %v", err)
	}
	if r.Len() != 0 {
		t.Errorf("existing layer: %d bytes of the blob left unread", r.Len())
	}
	if _, err := os.Stat(marker); err != nil {
		t.Errorf("existing layer was replaced: %v", err)
	}
}

func TestExtractReplacesEntries(t *testing.T) {
	requireRoot(t)
	raw := tarOf(t,
		tFile("x", 0o644, "file"),
		tDir("x/", 0o755), // a directory replaces a file
		tFile("x/y", 0o644, "y"),
		tDir("d/", 0o700),
		tFile("d/z", 0o644, "z"),
		tFile("d", 0o600, "now a file"), // a file replaces a directory tree
		tDir("keep/", 0o700),
		tFile("keep/a", 0o644, "a"),
		tDir("keep/", 0o755), // a directory entry again only updates it
	)
	s := New(t.TempDir())
	layer := mustExtract(t, s, raw, raw)
	if got := readFile(t, filepath.Join(layer, "x/y")); got != "y" {
		t.Errorf("x/y = %q", got)
	}
	if got := readFile(t, filepath.Join(layer, "d")); got != "now a file" {
		t.Errorf("d = %q", got)
	}
	if got := readFile(t, filepath.Join(layer, "keep/a")); got != "a" {
		t.Errorf("keep/a = %q", got)
	}
	if st := lstat(t, filepath.Join(layer, "keep")); st.Mode != unix.S_IFDIR|0o755 {
		t.Errorf("keep: mode %o, want 0755", st.Mode)
	}
}

func TestRootfsWithoutMounts(t *testing.T) {
	requireRoot(t)
	root := t.TempDir()
	s := New(root)
	id := strings.Repeat("c", 64)
	missing := diffIDOf([]byte("missing"))
	if _, err := s.PrepareRootfs(id, []string{missing}); err == nil || !strings.Contains(err.Error(), "not extracted") {
		t.Errorf("missing layer: got %v", err)
	}
	if _, err := s.PrepareRootfs(id, nil); err == nil {
		t.Error("no layers: want an error")
	}
	if _, err := s.PrepareRootfs("../evil", []string{missing}); err == nil {
		t.Error("invalid id: want an error")
	}
	if _, err := os.Stat(filepath.Join(root, "containers")); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("a refused PrepareRootfs created %s/containers: %v", root, err)
	}

	// Nothing mounted: unmount and remove are no-ops, then remove the
	// writable layer, including overlay's d--------- work/work.
	if err := s.UnmountRootfs(id); err != nil {
		t.Errorf("UnmountRootfs of an unknown container: %v", err)
	}
	if err := s.RemoveRootfs(id); err != nil {
		t.Errorf("RemoveRootfs of an unknown container: %v", err)
	}
	dir := filepath.Join(root, "containers", id)
	for _, p := range []string{"upper/etc", "work/work/inner", "merged"} {
		if err := os.MkdirAll(filepath.Join(dir, p), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(dir, "upper/etc/hostname"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "config.json"), []byte("{}"), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{"work/work/inner", "work/work"} {
		if err := os.Chmod(filepath.Join(dir, p), 0o000); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.UnmountRootfs(id); err != nil {
		t.Errorf("UnmountRootfs, not mounted: %v", err)
	}
	if err := s.RemoveRootfs(id); err != nil {
		t.Fatalf("RemoveRootfs: %v", err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	if !slices.Equal(names, []string{"config.json"}) {
		t.Errorf("container directory after RemoveRootfs holds %v, want only config.json", names)
	}
	if err := s.RemoveRootfs(id); err != nil {
		t.Errorf("RemoveRootfs again: %v", err)
	}
}

// TestFDDirResolvesDescriptors checks the naming used by the descriptor form
// of the overlay options (without mounting): from inFDDir, "<fd>" resolves
// to the directory the O_PATH descriptor refers to, and the working
// directory of the rest of the process is untouched.
func TestFDDirResolvesDescriptors(t *testing.T) {
	dir := t.TempDir()
	fd, err := unix.Open(dir, unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fd)
	cwd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	want := lstat(t, dir)
	for range 3 { // a fresh thread each time
		err = inFDDir(func() error {
			var st unix.Stat_t
			if err := unix.Stat(strconv.Itoa(fd), &st); err != nil {
				return err
			}
			if st.Ino != want.Ino || st.Dev != want.Dev {
				return fmt.Errorf("%d resolves to inode %d, want %d", fd, st.Ino, want.Ino)
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	if got, err := os.Getwd(); err != nil || got != cwd {
		t.Errorf("process working directory is now %q (%v), want %q", got, err, cwd)
	}
}

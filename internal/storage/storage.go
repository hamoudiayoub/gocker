// Package storage keeps extracted image layers, addressed by their DiffID
// (sha256 of the uncompressed tar), and builds each container's root
// filesystem as an OverlayFS mount of those layers plus a writable layer.
//
//	<root>/layers/sha256/<hex>/          one extracted layer (read-only lowerdir)
//	<root>/layers/sha256/.tmp-<hex>-*/   a layer being extracted (never used)
//	<root>/containers/<id>/upper|work    the container's writable layer
//	<root>/containers/<id>/merged        the overlay mount point (paths.ContainerMerged)
//
// # Extraction
//
// ExtractLayer accepts gzip-compressed or plain tar streams (detected from
// the first bytes; zstd is refused with a clear error). The uncompressed
// stream is hashed while it is extracted into a private temporary directory
// next to the final one; only when the sha256 matches the DiffID is the
// directory renamed into place (renameat2 RENAME_NOREPLACE), so a layer
// directory that exists is always complete and HasLayer needs no marker. A
// concurrent extraction of the same layer that loses the race drops its copy.
//
// Every entry path is resolved inside the layer directory: the name is
// cleaned as if the layer were "/" (so "../x" and "/x" both land on <layer>/x),
// its parent is resolved with filepath-securejoin (symlinks are followed as
// if the layer were "/"), and the last component is never followed: whatever
// is already there (a symlink, say) is replaced, files are created with
// O_EXCL|O_NOFOLLOW. Hard link targets are resolved the same way and must
// already exist in the layer. A hostile layer therefore cannot read or write
// outside its directory.
//
// Entry metadata is applied in this order: owner (lchown), then mode (chown
// clears setuid and setgid, so the exact mode including setuid, setgid and
// sticky is set after it), then extended attributes from
// PAX "SCHILY.xattr.*" records (chown also clears security.capability), then
// times (utimensat, AT_SYMLINK_NOFOLLOW). Directory times are applied after
// the whole archive, once their contents are written. Hard links get no
// metadata of their own: they share the target's inode.
//
// Extended attributes: "trusted.overlay.*" records are dropped (overlay
// metadata such as redirects or metacopy must only come from whiteout
// conversion, never from a layer); EPERM and ENOTSUP are ignored for
// "security.*" attributes only (an LSM may refuse e.g. security.selinux
// labels the host does not know); any other failure aborts the extraction.
//
// OCI whiteouts are converted to OverlayFS ones: ".wh.<name>" becomes a 0/0
// character device named <name> (replacing anything already there) and
// "<dir>/.wh..wh..opq" sets trusted.overlay.opaque=y on <dir> (created if
// needed). Other ".wh..wh.*" names are AUFS metadata: nested ones are
// skipped, top-level directories (".wh..wh.plnk" holds hard link targets)
// are extracted so links into them resolve, then deleted. No whiteout is
// left in a layer under its OCI name.
//
// # Root filesystems
//
// PrepareRootfs mounts overlay with lowerdir = layers top-first. mount(2)
// copies at most one page (4096 bytes) of options, which absolute layer paths
// (~100 bytes each) exceed past ~35 layers. When the absolute option string
// fits and no path holds ',', ':' or '\' (overlay's separators and escape),
// it is used as is (readable in /proc/self/mountinfo); otherwise every
// directory is opened with O_PATH and the mount is made from a locked OS
// thread with a private working directory (unshare(CLONE_FS)) chdir'ed to
// /proc/self/fd, with each directory named by its descriptor number
// ("lowerdir=12:11:10,upperdir=13,workdir=14"): a few bytes per layer, so the
// kernel's own limit of 500 layers fits in a page. This works on every kernel
// with overlay, unlike the "lowerdir+" key of the new mount API (Linux 6.8).
// "index=off" is added when the kernel knows the option, like Docker.
//
// The upper directory gets the mode and owner of the top layer's root, since
// it is the container's "/".
//
// UnmountRootfs reads /proc/thread-self/mountinfo and unmounts merged and
// anything mounted below it (deepest first), falling back to MNT_DETACH when
// the mount stays busy. RemoveRootfs unmounts first and refuses to delete a
// directory that still has a mount on or below it, so it never reaches into
// the lower layers. Both must run in the mount namespace that holds the mount.
//
// PHASE 3 CONTRACT — owned by the "storage" track. internal/image and
// internal/shim rely on the exported API below; keep these signatures.
package storage

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/hamoudiayoub/gocker/internal/paths"
)

// Store manages layers and container root filesystems under one root.
type Store struct {
	root string
}

// New returns a store rooted at root (normally paths.Root()). Layers live in
// <root>/layers/sha256 and container layers in <root>/containers/<id>.
func New(root string) *Store { return &Store{root: filepath.Clean(root)} }

// Default returns the store for paths.Root().
func Default() *Store { return New(paths.Root()) }

// LayerPath returns the directory of the extracted layer diffID
// ("sha256:<hex>"), whether or not it exists.
func (s *Store) LayerPath(diffID string) string {
	return filepath.Join(s.layersDir(), hexOf(diffID))
}

// HasLayer reports whether layer diffID is fully extracted.
func (s *Store) HasLayer(diffID string) bool {
	if _, err := parseDiffID(diffID); err != nil {
		return false
	}
	fi, err := os.Lstat(s.LayerPath(diffID))
	return err == nil && fi.IsDir()
}

// ExtractLayer extracts one layer blob, a tar stream that may be gzip
// compressed (detected from its first bytes), into LayerPath(diffID). The
// sha256 of the uncompressed tar must equal diffID, or nothing is kept. The
// layer appears atomically (extract to a temporary directory, then rename);
// a layer that already exists is left as is and nil is returned, so
// concurrent pulls of the same layer are safe.
//
// On success blob has been read to EOF (even when the layer already
// existed), so a caller hashing the compressed stream with an io.TeeReader
// sees all of it.
func (s *Store) ExtractLayer(diffID string, blob io.Reader) error {
	want, err := parseDiffID(diffID)
	if err != nil {
		return err
	}
	final := s.LayerPath(diffID)
	if s.HasLayer(diffID) {
		if _, err := io.Copy(io.Discard, blob); err != nil {
			return fmt.Errorf("read layer %s: %w", diffID, err)
		}
		return nil
	}
	parent := s.layersDir()
	if err := os.MkdirAll(parent, 0o700); err != nil {
		return fmt.Errorf("create layers directory %s: %w", parent, err)
	}
	tmp, err := os.MkdirTemp(parent, ".tmp-"+want+"-")
	if err != nil {
		return fmt.Errorf("create temporary directory for layer %s: %w", diffID, err)
	}
	keep := false
	defer func() {
		if !keep {
			_ = removeAll(tmp)
		}
	}()

	r, err := decompress(blob)
	if err != nil {
		return fmt.Errorf("layer %s: %w", diffID, err)
	}
	h := sha256.New()
	tee := io.TeeReader(r, h)
	if err := applyLayer(tmp, tar.NewReader(tee)); err != nil {
		return fmt.Errorf("extract layer %s: %w", diffID, err)
	}
	// The tar reader stops at the end-of-archive marker: the zero padding
	// after it is part of the uncompressed stream, hence of the DiffID.
	if _, err := io.Copy(io.Discard, tee); err != nil {
		return fmt.Errorf("read layer %s: %w", diffID, err)
	}
	if got := hex.EncodeToString(h.Sum(nil)); got != want {
		return fmt.Errorf("layer %s: uncompressed content has digest sha256:%s", diffID, got)
	}

	switch err := renameNoReplace(tmp, final); {
	case err == nil:
		keep = true
		return nil
	case errors.Is(err, fs.ErrExist):
		// Another pull extracted the same layer first: keep its copy.
		return nil
	default:
		return fmt.Errorf("install layer %s: %w", diffID, err)
	}
}

// PrepareRootfs creates the writable layer of container id and mounts
// OverlayFS on <root>/containers/<id>/merged with diffIDs as lower layers,
// given bottom to top (the image's rootfs.diff_ids order). It returns the
// merged path. Every layer must be extracted. Mounting an already mounted
// rootfs is an error.
func (s *Store) PrepareRootfs(id string, diffIDs []string) (string, error) {
	if err := validID(id); err != nil {
		return "", err
	}
	if len(diffIDs) == 0 {
		return "", fmt.Errorf("prepare rootfs of %s: the image has no layers", id)
	}
	if len(diffIDs) > maxLayers {
		return "", fmt.Errorf("prepare rootfs of %s: %d layers, overlay supports at most %d", id, len(diffIDs), maxLayers)
	}
	// lowerdir lists the top layer first.
	lowers := make([]string, 0, len(diffIDs))
	for i := len(diffIDs) - 1; i >= 0; i-- {
		d := diffIDs[i]
		if _, err := parseDiffID(d); err != nil {
			return "", fmt.Errorf("prepare rootfs of %s: %w", id, err)
		}
		if !s.HasLayer(d) {
			return "", fmt.Errorf("prepare rootfs of %s: layer %s is not extracted", id, d)
		}
		lowers = append(lowers, s.LayerPath(d))
	}
	return s.prepareRootfs(id, lowers)
}

// UnmountRootfs unmounts the overlay of container id, keeping its writable
// layer. Not mounted is not an error. Idempotent.
func (s *Store) UnmountRootfs(id string) error {
	if err := validID(id); err != nil {
		return err
	}
	return s.unmountRootfs(id)
}

// RemoveRootfs unmounts the overlay of container id if needed and deletes
// its upper, work and merged directories. Missing is not an error. Idempotent.
func (s *Store) RemoveRootfs(id string) error {
	if err := validID(id); err != nil {
		return err
	}
	return s.removeRootfs(id)
}

// maxLayers is OverlayFS's OVL_MAX_STACK: the most lower layers one mount
// accepts.
const maxLayers = 500

func (s *Store) layersDir() string { return filepath.Join(s.root, "layers", "sha256") }

func (s *Store) containerDir(id string) string { return filepath.Join(s.root, "containers", id) }

// hexOf strips the "sha256:" prefix of a digest.
func hexOf(digest string) string {
	const prefix = "sha256:"
	if len(digest) > len(prefix) && digest[:len(prefix)] == prefix {
		return digest[len(prefix):]
	}
	return digest
}

// parseDiffID checks that d is "sha256:" followed by 64 lowercase hex
// digits and returns the hex part.
func parseDiffID(d string) (string, error) {
	h, ok := strings.CutPrefix(d, "sha256:")
	if !ok || len(h) != sha256.Size*2 {
		return "", fmt.Errorf("invalid layer diffID %q: want sha256:<64 hex digits>", d)
	}
	for _, c := range h {
		if !('0' <= c && c <= '9' || 'a' <= c && c <= 'f') {
			return "", fmt.Errorf("invalid layer diffID %q: want sha256:<64 hex digits>", d)
		}
	}
	return h, nil
}

// validID rejects container IDs that are not a single path component.
func validID(id string) error {
	if id == "" || id == "." || id == ".." || strings.ContainsAny(id, "/\\\x00") {
		return fmt.Errorf("invalid container id %q", id)
	}
	return nil
}

// Magic numbers of the compressed layer formats.
var (
	gzipMagic = []byte{0x1f, 0x8b}
	zstdMagic = []byte{0x28, 0xb5, 0x2f, 0xfd}
)

// decompress returns the uncompressed tar stream of blob: gzip is detected
// from its magic number, zstd is refused, anything else is taken as a plain
// tar (an invalid one fails when it is read).
func decompress(blob io.Reader) (io.Reader, error) {
	br := bufio.NewReader(blob)
	head, err := br.Peek(len(zstdMagic))
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("read layer header: %w", err)
	}
	switch {
	case bytes.HasPrefix(head, gzipMagic):
		zr, err := gzip.NewReader(br)
		if err != nil {
			return nil, fmt.Errorf("open gzip stream: %w", err)
		}
		return zr, nil
	case bytes.HasPrefix(head, zstdMagic):
		return nil, errors.New("zstd layers are not supported")
	default:
		return br, nil
	}
}

// removeAll is os.RemoveAll that also copes with directories whose mode
// forbids listing or deleting their entries (overlay's work/work is
// d---------): on failure it makes every directory 0700 and retries.
// Symlinks are never followed.
func removeAll(p string) error {
	err := os.RemoveAll(p)
	if err == nil {
		return nil
	}
	_ = filepath.WalkDir(p, func(q string, d fs.DirEntry, werr error) error {
		if d != nil && d.IsDir() {
			_ = os.Chmod(q, 0o700)
		}
		return nil
	})
	if err := os.RemoveAll(p); err != nil {
		return fmt.Errorf("remove %s: %w", p, err)
	}
	return nil
}

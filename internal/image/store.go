package image

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/hamoudiayoub/gocker/internal/types"
)

// recordPrefix starts the file name of an image record,
// images/<repository>/@sha256:<hex>. Tags cannot start with it.
const recordPrefix = "@"

func (s *Store) blobsDir() string { return filepath.Join(s.root, "blobs", "sha256") }

func (s *Store) blobPath(digest string) string {
	return filepath.Join(s.blobsDir(), strings.TrimPrefix(digest, "sha256:"))
}

func (s *Store) imagesDir() string { return filepath.Join(s.root, "images") }

func (s *Store) repoDir(r Reference) string {
	return filepath.Join(s.imagesDir(), filepath.FromSlash(r.Repository()))
}

func (s *Store) tagPath(r Reference) string { return filepath.Join(s.repoDir(r), r.Tag) }

func (s *Store) recordPath(r Reference, digest string) string {
	return filepath.Join(s.repoDir(r), recordPrefix+digest)
}

// hasBlob reports whether blob digest is stored. Blobs are verified before
// they are renamed into place, so a present blob is complete.
func (s *Store) hasBlob(d descriptor) bool {
	fi, err := os.Stat(s.blobPath(d.Digest))
	return err == nil && fi.Mode().IsRegular() && (d.Size <= 0 || fi.Size() == d.Size)
}

// readBlob reads a stored blob of at most max bytes and checks its digest.
func (s *Store) readBlob(digest string, max int64) ([]byte, error) {
	f, err := os.Open(s.blobPath(digest))
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := readLimited(f, max)
	if err != nil {
		return nil, fmt.Errorf("read blob %s: %w", digest, err)
	}
	if got := digestOf(b); got != digest {
		return nil, fmt.Errorf("stored blob %s: %w: content is %s", digest, errDigestMismatch, got)
	}
	return b, nil
}

// writeBlob stores data (already verified to hash to digest) unless present.
func (s *Store) writeBlob(digest string, data []byte) error {
	if _, err := os.Stat(s.blobPath(digest)); err == nil {
		return nil
	}
	return writeFileAtomic(s.blobPath(digest), data)
}

// writeFileAtomic writes data to a temporary file next to path, syncs it and
// renames it over path, so readers see the old content or the new, never a
// partial file.
func writeFileAtomic(path string, data []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create %s: %w", dir, err)
	}
	f, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return fmt.Errorf("write %s: %w", path, err)
	}
	tmp := f.Name()
	_, err = f.Write(data)
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(tmp, path)
	}
	if err != nil {
		os.Remove(tmp)
		return fmt.Errorf("write %s: %w", path, err)
	}
	return nil
}

// writeRecord stores img as the record of manifest digest img.ManifestDigest.
func (s *Store) writeRecord(ref Reference, img *types.Image) error {
	rec := *img
	rec.Tag = ""
	b, err := json.Marshal(&rec)
	if err != nil {
		return fmt.Errorf("encode image record: %w", err)
	}
	return writeFileAtomic(s.recordPath(ref, img.ManifestDigest), append(b, '\n'))
}

// writeTag points ref's tag at manifest digest.
func (s *Store) writeTag(ref Reference, digest string) error {
	return writeFileAtomic(s.tagPath(ref), []byte(digest+"\n"))
}

// readTag returns the manifest digest ref's tag points at, or an error
// matching fs.ErrNotExist.
func (s *Store) readTag(ref Reference) (string, error) {
	if fi, err := os.Stat(s.tagPath(ref)); err == nil && fi.IsDir() {
		// A nested repository (<repository>/<tag>/...), not a tag.
		return "", fs.ErrNotExist
	}
	b, err := os.ReadFile(s.tagPath(ref))
	if err != nil {
		return "", err
	}
	d := strings.TrimSpace(string(b))
	if !validDigest(d) {
		return "", fmt.Errorf("corrupt tag file %s: %q is not a digest", s.tagPath(ref), d)
	}
	return d, nil
}

func (s *Store) readRecord(path string) (*types.Image, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var img types.Image
	if err := json.Unmarshal(b, &img); err != nil {
		return nil, fmt.Errorf("corrupt image record %s: %w", path, err)
	}
	return &img, nil
}

// lookup finds ref locally: by digest when it has one (a tag next to it only
// names the result if it points at the same digest), by tag otherwise.
func (s *Store) lookup(ref Reference) (*types.Image, error) {
	notFound := fmt.Errorf("%w: %s", ErrNotFound, ref.Familiar())
	digest, tag := ref.Digest, ""
	if digest == "" {
		d, err := s.readTag(ref)
		if errors.Is(err, fs.ErrNotExist) {
			return nil, notFound
		}
		if err != nil {
			return nil, err
		}
		digest, tag = d, ref.Tag
	} else if ref.Tag != "" {
		if d, err := s.readTag(ref); err == nil && d == digest {
			tag = ref.Tag
		}
	}
	img, err := s.readRecord(s.recordPath(ref, digest))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, notFound
	}
	if err != nil {
		return nil, err
	}
	img.Repository, img.Tag = ref.Repository(), tag
	return img, nil
}

// list walks images/: each directory holding tag files or records is a
// repository. Broken entries (a tag whose record is gone) are skipped so one
// bad file does not hide every image.
func (s *Store) list() ([]types.Image, error) {
	root := s.imagesDir()
	if _, err := os.Stat(root); errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	var out []types.Image
	err := filepath.WalkDir(root, func(dir string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !d.IsDir() || dir == root {
			return nil
		}
		rel, err := filepath.Rel(root, dir)
		if err != nil {
			return err
		}
		imgs, err := s.listRepo(dir, filepath.ToSlash(rel))
		out = append(out, imgs...)
		return err
	})
	if err != nil {
		return nil, fmt.Errorf("list images: %w", err)
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.Repository != b.Repository {
			return a.Repository < b.Repository
		}
		if a.Tag != b.Tag {
			return a.Tag < b.Tag
		}
		return a.ManifestDigest < b.ManifestDigest
	})
	return out, nil
}

func (s *Store) listRepo(dir, repository string) ([]types.Image, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var out []types.Image
	tagged := map[string]bool{}
	var records []string
	for _, e := range entries {
		name := e.Name()
		switch {
		case !e.Type().IsRegular() || strings.HasPrefix(name, "."):
		case strings.HasPrefix(name, recordPrefix):
			records = append(records, name)
		default:
			b, err := os.ReadFile(filepath.Join(dir, name))
			if err != nil {
				continue
			}
			digest := strings.TrimSpace(string(b))
			if !validDigest(digest) {
				continue
			}
			img, err := s.readRecord(filepath.Join(dir, recordPrefix+digest))
			if err != nil {
				continue
			}
			img.Repository, img.Tag = repository, name
			out = append(out, *img)
			tagged[digest] = true
		}
	}
	for _, name := range records {
		if digest := strings.TrimPrefix(name, recordPrefix); validDigest(digest) && !tagged[digest] {
			img, err := s.readRecord(filepath.Join(dir, name))
			if err != nil {
				continue
			}
			img.Repository, img.Tag = repository, ""
			out = append(out, *img)
		}
	}
	return out, nil
}

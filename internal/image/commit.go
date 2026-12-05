package image

// Commit stores images built locally (`gocker build`).

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"hash"
	"io"
	"os"
	goruntime "runtime"
	"time"

	"github.com/hamoudiayoub/gocker/internal/types"
)

// LayerBlob is a new layer of a committed image: an uncompressed tar file
// whose sha256 is DiffID.
type LayerBlob struct {
	DiffID string
	// Path is the tar file; Commit copies it into the blob store.
	Path string
}

// Commit stores a locally built image under ref (normalised like
// ParseReference; a tag, not a digest): the layers of base (nil for an image
// built FROM scratch) followed by layers, with runtime configuration cfg.
// New layers are stored as uncompressed tar blobs (their digest is their
// DiffID), base layers keep their stored blobs, so the image is fully
// described by an OCI manifest and config like a pulled one. The tag is
// recorded last.
func (s *Store) Commit(ref string, base *types.Image, layers []LayerBlob, cfg types.ImageConfig) (*types.Image, error) {
	r, err := ParseReference(ref)
	if err != nil {
		return nil, err
	}
	if r.Digest != "" {
		return nil, fmt.Errorf("commit %s: a tag is required, not a digest", ref)
	}

	var descs []descriptor
	var diffIDs []string
	plat := "linux/" + goruntime.GOARCH
	if base != nil {
		if descs, err = s.layerDescriptors(base); err != nil {
			return nil, fmt.Errorf("commit %s: layers of the base image: %w", ref, err)
		}
		diffIDs = append(diffIDs, base.DiffIDs...)
		if base.Platform != "" {
			plat = base.Platform
		}
	}
	for _, l := range layers {
		if !validDigest(l.DiffID) {
			return nil, fmt.Errorf("commit %s: invalid layer DiffID %q", ref, l.DiffID)
		}
		size, err := s.storeBlobFile(l.DiffID, l.Path)
		if err != nil {
			return nil, fmt.Errorf("commit %s: %w", ref, err)
		}
		descs = append(descs, descriptor{MediaType: mediaTypeOCILayer, Digest: l.DiffID, Size: size})
		diffIDs = append(diffIDs, l.DiffID)
	}

	p, err := parsePlatform(plat)
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	var conf configFile
	conf.Architecture, conf.OS, conf.Variant = p.Architecture, p.OS, p.Variant
	conf.Created = now.Format(time.RFC3339Nano)
	conf.Config.Env, conf.Config.Entrypoint, conf.Config.Cmd = cfg.Env, cfg.Entrypoint, cfg.Cmd
	conf.Config.WorkingDir, conf.Config.User, conf.Config.StopSignal = cfg.WorkingDir, cfg.User, cfg.StopSignal
	conf.RootFS.Type = "layers"
	conf.RootFS.DiffIDs = diffIDs
	confJSON, err := json.Marshal(&conf)
	if err != nil {
		return nil, err
	}
	confDigest := digestOf(confJSON)
	if err := s.writeBlob(confDigest, confJSON); err != nil {
		return nil, err
	}

	manifest := manifestDoc{
		SchemaVersion: 2,
		MediaType:     mediaTypeOCIManifest,
		Config:        &descriptor{MediaType: mediaTypeOCIConfig, Digest: confDigest, Size: int64(len(confJSON))},
		Layers:        descs,
	}
	if manifest.Layers == nil {
		manifest.Layers = []descriptor{}
	}
	manJSON, err := json.Marshal(&manifest)
	if err != nil {
		return nil, err
	}
	manDigest := digestOf(manJSON)
	if err := s.writeBlob(manDigest, manJSON); err != nil {
		return nil, err
	}

	img := &types.Image{
		Repository:     r.Repository(),
		Tag:            r.Tag,
		ManifestDigest: manDigest,
		ConfigDigest:   confDigest,
		DiffIDs:        diffIDs,
		Config:         cfg,
		Platform:       p.String(),
		Created:        now,
	}
	for _, d := range descs {
		img.Size += d.Size
	}
	if err := s.writeRecord(r, img); err != nil {
		return nil, err
	}
	if err := s.writeTag(r, manDigest); err != nil {
		return nil, err
	}
	return img, nil
}

// layerDescriptors returns the layer descriptors of a stored image, read
// from its manifest (through its index for a multi-platform image).
func (s *Store) layerDescriptors(img *types.Image) ([]descriptor, error) {
	body, err := s.readBlob(img.ManifestDigest, maxManifestSize)
	if err != nil {
		return nil, err
	}
	doc, err := parseManifest("", body)
	if err != nil {
		return nil, err
	}
	if doc.isIndex() {
		want, err := parsePlatform(img.Platform)
		if err != nil {
			return nil, err
		}
		d, err := selectManifest(doc, want)
		if err != nil {
			return nil, err
		}
		if body, err = s.readBlob(d.Digest, maxManifestSize); err != nil {
			return nil, err
		}
		if doc, err = parseManifest(d.MediaType, body); err != nil {
			return nil, err
		}
	}
	if len(doc.Layers) != len(img.DiffIDs) {
		return nil, fmt.Errorf("manifest %s has %d layers, the image %d", img.ManifestDigest, len(doc.Layers), len(img.DiffIDs))
	}
	return append([]descriptor(nil), doc.Layers...), nil
}

// digester hashes what is written to it.
type digester struct{ h hash.Hash }

func newDigester() *digester                    { return &digester{h: sha256.New()} }
func (d *digester) Write(p []byte) (int, error) { return d.h.Write(p) }
func (d *digester) digest() string              { return "sha256:" + hex.EncodeToString(d.h.Sum(nil)) }

// storeBlobFile copies the file at path into the blob store as blob digest,
// checking its digest while copying, and returns its size.
func (s *Store) storeBlobFile(digest, path string) (int64, error) {
	if fi, err := os.Stat(s.blobPath(digest)); err == nil {
		return fi.Size(), nil
	}
	src, err := os.Open(path)
	if err != nil {
		return 0, err
	}
	defer src.Close()
	if err := os.MkdirAll(s.blobsDir(), 0o700); err != nil {
		return 0, err
	}
	tmp, err := os.CreateTemp(s.blobsDir(), ".tmp-*")
	if err != nil {
		return 0, err
	}
	h := newDigester()
	n, err := io.Copy(tmp, io.TeeReader(src, h))
	if err == nil {
		err = tmp.Sync()
	}
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err == nil && h.digest() != digest {
		err = fmt.Errorf("layer %s: %w: content is %s", path, errDigestMismatch, h.digest())
	}
	if err == nil {
		err = os.Rename(tmp.Name(), s.blobPath(digest))
	}
	if err != nil {
		os.Remove(tmp.Name())
		return 0, err
	}
	return n, nil
}

// Package image pulls images from OCI / Docker registries (distribution
// spec v2) and keeps them locally:
//
//	<root>/blobs/sha256/<hex>                    manifests, indexes, configs, compressed layers
//	<root>/images/<repository>/<tag>             manifest digest of the tagged image ("sha256:<hex>\n")
//	<root>/images/<repository>/@sha256:<hex>     image record (types.Image JSON) of manifest <hex>
//
// <repository> is the normalised Domain/Path ("docker.io/library/alpine").
// The manifest digest is the one the reference resolves to on the registry:
// the index (manifest list) digest for a multi-platform image, the one
// "Digest:" prints and that name@digest pulls. Every pull writes the image
// record under that digest, so an image pulled by digest only (which records
// no tag) is still found by Get("name@sha256:..."). Tags never start with
// "@" or ".", so records and temporary files (".tmp-*") cannot clash with
// them. A tag that moves leaves its previous record behind, listed untagged.
//
// Layers are extracted by internal/storage. A pull normalises the reference
// (alpine → docker.io/library/alpine:latest), answers the registry's 401
// challenge with an anonymous Bearer token, picks the linux/<GOARCH> manifest
// from an index, downloads the config and the layers (3 at a time, sha256
// checked while streaming, layers already present skipped) and records the
// tag last, so an interrupted pull leaves no half image behind. Every file is
// written to a temporary name and renamed into place: concurrent pulls of the
// same image (several gocker processes) are safe.
//
// Registries on localhost, 127.0.0.1 or [::1] (any port) are reached over
// plain HTTP, like Docker's default insecure registries; all others over
// HTTPS. docker.io is served by registry-1.docker.io. Gzip and uncompressed
// tar layers are supported; zstd layers are rejected.
//
// PHASE 3 CONTRACT — owned by the "image" track. internal/cli relies on the
// exported API below; keep these signatures.
package image

import (
	"context"
	"errors"
	"io"
	"net/http"

	"github.com/hamoudiayoub/gocker/internal/paths"
	"github.com/hamoudiayoub/gocker/internal/storage"
	"github.com/hamoudiayoub/gocker/internal/types"
)

// ErrNotFound is returned by Get when the image is not stored locally.
var ErrNotFound = errors.New("image not found")

// Reference is a parsed image reference.
type Reference struct {
	// Domain is the registry host[:port], "docker.io" by default.
	Domain string
	// Path is the repository path, "library/alpine" for an official image.
	Path string
	// Tag is "latest" when neither a tag nor a digest is given.
	Tag string
	// Digest is "sha256:<hex>" when the reference pins one (name@sha256:...).
	Digest string
}

// ParseReference parses and normalises a reference such as "alpine",
// "alpine:3.20", "nginx@sha256:...", "ghcr.io/org/app:v1" or
// "localhost:5000/probe:1".
func ParseReference(s string) (Reference, error) { return parseReference(s) }

// String returns the full form, e.g. "docker.io/library/alpine:3.20"
// (or "...@sha256:..." when pinned by digest).
func (r Reference) String() string {
	if r.Path == "" {
		return ""
	}
	return r.Repository() + r.suffix()
}

// Familiar returns the short form Docker prints, e.g. "alpine:3.20" for
// docker.io/library/alpine:3.20, "ghcr.io/org/app:v1" otherwise.
func (r Reference) Familiar() string {
	if r.Path == "" {
		return ""
	}
	return r.familiarName() + r.suffix()
}

// Repository returns Domain + "/" + Path, e.g. "docker.io/library/alpine".
func (r Reference) Repository() string {
	if r.Path == "" {
		return ""
	}
	return r.Domain + "/" + r.Path
}

// Store keeps pulled images under one root.
type Store struct {
	root   string
	layers layerStore
	// client talks to registries; nil means defaultHTTPClient (tests inject one).
	client *http.Client
}

// layerStore is the part of *storage.Store a pull needs.
type layerStore interface {
	HasLayer(diffID string) bool
	ExtractLayer(diffID string, blob io.Reader) error
}

// NewStore returns an image store rooted at root (normally paths.Root())
// that extracts layers into layers.
func NewStore(root string, layers *storage.Store) *Store {
	s := &Store{root: root}
	if layers != nil {
		s.layers = layers
	}
	return s
}

// Default returns the store for paths.Root() and storage.Default().
func Default() *Store { return NewStore(paths.Root(), storage.Default()) }

// PullOptions control Pull.
type PullOptions struct {
	// Progress, if non-nil, receives human-readable progress lines
	// ("3.20: Pulling from library/alpine", "<layer>: Pull complete"...).
	Progress io.Writer
	// Platform is "os/arch[/variant]"; empty means linux/<runtime.GOARCH>.
	Platform string
}

// Pull downloads ref and stores it, then returns it. Layers already stored
// are not downloaded again. The tag is recorded only once everything is in
// place, so an interrupted pull leaves no half image behind.
//
// Progress lines follow Docker: "<tag>: Pulling from <path>", one
// "<12 hex>: Already exists" or "<12 hex>: Pull complete" per layer,
// "Digest: sha256:..." and finally "Status: Downloaded newer image for <ref>"
// or "Status: Image is up to date for <ref>" (ref in its Familiar form).
// A reference with a digest pulls that digest (a tag next to it is ignored)
// and records no tag.
func (s *Store) Pull(ctx context.Context, ref string, opts PullOptions) (*types.Image, error) {
	return s.pull(ctx, ref, opts)
}

// Get returns the locally stored image ref (normalised like ParseReference),
// or an error matching ErrNotFound.
func (s *Store) Get(ref string) (*types.Image, error) {
	r, err := ParseReference(ref)
	if err != nil {
		return nil, err
	}
	return s.lookup(r)
}

// List returns every stored image, sorted by repository then tag. An image
// whose record no tag points at (pulled by digest only, or left behind by a
// tag that moved) is listed once with an empty Tag.
func (s *Store) List() ([]types.Image, error) { return s.list() }

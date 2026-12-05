package image

import (
	"encoding/json"
	"errors"
	"fmt"
	"mime"
	"runtime"
	"strings"
	"time"

	"github.com/hamoudiayoub/gocker/internal/types"
)

// Manifest media types.
const (
	mediaTypeOCIIndex            = "application/vnd.oci.image.index.v1+json"
	mediaTypeOCIManifest         = "application/vnd.oci.image.manifest.v1+json"
	mediaTypeDockerList          = "application/vnd.docker.distribution.manifest.list.v2+json"
	mediaTypeDockerManifest      = "application/vnd.docker.distribution.manifest.v2+json"
	mediaTypeDockerSchema1       = "application/vnd.docker.distribution.manifest.v1+json"
	mediaTypeDockerSchema1Signed = "application/vnd.docker.distribution.manifest.v1+prettyjws"
)

// acceptManifests is the Accept header of manifest requests.
var acceptManifests = strings.Join([]string{
	mediaTypeOCIIndex, mediaTypeOCIManifest, mediaTypeDockerList, mediaTypeDockerManifest,
}, ", ")

// Config and layer media types.
const (
	mediaTypeOCIConfig           = "application/vnd.oci.image.config.v1+json"
	mediaTypeDockerConfig        = "application/vnd.docker.container.image.v1+json"
	mediaTypeOCILayer            = "application/vnd.oci.image.layer.v1.tar"
	mediaTypeOCILayerGzip        = "application/vnd.oci.image.layer.v1.tar+gzip"
	mediaTypeOCILayerZstd        = "application/vnd.oci.image.layer.v1.tar+zstd"
	mediaTypeDockerLayer         = "application/vnd.docker.image.rootfs.diff.tar.gzip"
	mediaTypeDockerLayerTar      = "application/vnd.docker.image.rootfs.diff.tar"
	mediaTypeDockerForeignLayer  = "application/vnd.docker.image.rootfs.foreign.diff.tar.gzip"
	mediaTypeOCINondistributable = "application/vnd.oci.image.layer.nondistributable.v1.tar"
)

// Size limits of the JSON documents read into memory.
const (
	maxManifestSize = 4 << 20
	maxConfigSize   = 32 << 20
)

// maxIndexDepth bounds indexes that point at other indexes.
const maxIndexDepth = 2

// descriptor points at a blob or a manifest.
type descriptor struct {
	MediaType string    `json:"mediaType"`
	Digest    string    `json:"digest"`
	Size      int64     `json:"size"`
	Platform  *platform `json:"platform,omitempty"`
}

// manifestDoc is the union of an image manifest and an index (manifest list).
type manifestDoc struct {
	SchemaVersion int          `json:"schemaVersion"`
	MediaType     string       `json:"mediaType"`
	Config        *descriptor  `json:"config"`
	Layers        []descriptor `json:"layers"`
	Manifests     []descriptor `json:"manifests"`
}

func (d *manifestDoc) isIndex() bool { return d.Config == nil && d.Manifests != nil }

// parseManifest decodes a manifest or an index. contentType is the type the
// registry announced (or the descriptor's); the document's own mediaType
// field and finally its shape are used when it is missing or generic.
func parseManifest(contentType string, body []byte) (*manifestDoc, error) {
	var doc manifestDoc
	if err := json.Unmarshal(body, &doc); err != nil {
		return nil, fmt.Errorf("parse manifest: %w", err)
	}
	mt := contentType
	if parsed, _, err := mime.ParseMediaType(mt); err == nil {
		mt = parsed
	}
	switch mt {
	case mediaTypeOCIIndex, mediaTypeDockerList, mediaTypeOCIManifest, mediaTypeDockerManifest,
		mediaTypeDockerSchema1, mediaTypeDockerSchema1Signed:
	default:
		mt = doc.MediaType
	}
	switch mt {
	case mediaTypeOCIIndex, mediaTypeDockerList:
		if doc.Manifests == nil {
			doc.Manifests = []descriptor{}
		}
		doc.Config = nil
	case mediaTypeOCIManifest, mediaTypeDockerManifest:
		if doc.Config == nil {
			return nil, errors.New("manifest has no config")
		}
		doc.Manifests = nil
	case mediaTypeDockerSchema1, mediaTypeDockerSchema1Signed:
		return nil, errors.New("Docker schema 1 manifests are not supported (image too old, push it again with a recent Docker)")
	default:
		switch {
		case doc.SchemaVersion == 1:
			return nil, errors.New("Docker schema 1 manifests are not supported (image too old, push it again with a recent Docker)")
		case doc.Config != nil:
			doc.Manifests = nil
		case doc.Manifests != nil:
		default:
			return nil, fmt.Errorf("unsupported manifest media type %q", mt)
		}
	}
	if doc.SchemaVersion != 2 {
		return nil, fmt.Errorf("unsupported manifest schema version %d", doc.SchemaVersion)
	}
	return &doc, nil
}

// checkImageManifest validates an image manifest before anything is
// downloaded: digests (they become file names) and media types.
func checkImageManifest(doc *manifestDoc) error {
	switch doc.Config.MediaType {
	case mediaTypeOCIConfig, mediaTypeDockerConfig, "":
	default:
		return fmt.Errorf("not a container image (config media type %q)", doc.Config.MediaType)
	}
	if !validDigest(doc.Config.Digest) {
		return fmt.Errorf("invalid config digest %q", doc.Config.Digest)
	}
	for i, l := range doc.Layers {
		if !validDigest(l.Digest) {
			return fmt.Errorf("layer %d: invalid digest %q", i, l.Digest)
		}
		if err := checkLayerMediaType(l.MediaType); err != nil {
			return fmt.Errorf("layer %s: %w", l.Digest, err)
		}
	}
	return nil
}

func checkLayerMediaType(mt string) error {
	switch mt {
	case mediaTypeOCILayer, mediaTypeOCILayerGzip, mediaTypeDockerLayer, mediaTypeDockerLayerTar, "":
		return nil
	case mediaTypeDockerForeignLayer, mediaTypeOCINondistributable, mediaTypeOCINondistributable + "+gzip":
		return fmt.Errorf("foreign (non-distributable) layers are not supported (%s)", mt)
	}
	if strings.HasSuffix(mt, "+zstd") {
		return fmt.Errorf("zstd-compressed layers are not supported (%s): only gzip and uncompressed tar", mt)
	}
	return fmt.Errorf("unsupported layer media type %q", mt)
}

// platform is an OCI platform; it also decodes descriptor platforms.
type platform struct {
	Architecture string `json:"architecture"`
	OS           string `json:"os"`
	Variant      string `json:"variant,omitempty"`
}

func (p platform) String() string {
	s := p.OS + "/" + p.Architecture
	if p.Variant != "" {
		s += "/" + p.Variant
	}
	return s
}

// normalize maps architecture aliases to Go names and makes equivalent
// variants equal: arm64 and arm64/v8 are the same platform, so are amd64 and
// amd64/v1.
func (p platform) normalize() platform {
	p.OS = strings.ToLower(p.OS)
	p.Variant = strings.ToLower(p.Variant)
	switch strings.ToLower(p.Architecture) {
	case "x86_64", "x86-64", "amd64":
		p.Architecture = "amd64"
		if p.Variant == "v1" {
			p.Variant = ""
		}
	case "aarch64", "arm64":
		p.Architecture = "arm64"
		if p.Variant == "" || p.Variant == "8" {
			p.Variant = "v8"
		}
	case "armhf":
		p.Architecture, p.Variant = "arm", "v7"
	case "armel":
		p.Architecture, p.Variant = "arm", "v6"
	case "i386", "386":
		p.Architecture = "386"
	default:
		p.Architecture = strings.ToLower(p.Architecture)
	}
	if p.Architecture == "arm" && len(p.Variant) == 1 && p.Variant[0] >= '5' && p.Variant[0] <= '8' {
		p.Variant = "v" + p.Variant
	}
	return p
}

// parsePlatform parses PullOptions.Platform ("os/arch[/variant]", empty for
// linux/<GOARCH>) into a normalised platform.
func parsePlatform(s string) (platform, error) {
	if s == "" {
		return platform{OS: "linux", Architecture: runtime.GOARCH}.normalize(), nil
	}
	parts := strings.Split(s, "/")
	if len(parts) < 2 || len(parts) > 3 || slicesContainEmpty(parts) {
		return platform{}, fmt.Errorf("invalid platform %q: want os/arch[/variant]", s)
	}
	p := platform{OS: parts[0], Architecture: parts[1]}
	if len(parts) == 3 {
		p.Variant = parts[2]
	}
	p = p.normalize()
	if p.OS != "linux" {
		return platform{}, fmt.Errorf("unsupported platform %q: gocker runs only linux images", s)
	}
	return p, nil
}

func slicesContainEmpty(ss []string) bool {
	for _, s := range ss {
		if s == "" {
			return true
		}
	}
	return false
}

// selectManifest picks the entry of index for want. An exact match wins; a
// platform asked without a variant also accepts any variant of its
// architecture. Entries without a platform (attestations...) are skipped.
func selectManifest(index *manifestDoc, want platform) (descriptor, error) {
	var fallback *descriptor
	var available []string
	for i, d := range index.Manifests {
		if d.Platform == nil {
			continue
		}
		c := d.Platform.normalize()
		if c.OS != "unknown" && c.Architecture != "unknown" {
			available = append(available, c.String())
		}
		if c.OS != want.OS || c.Architecture != want.Architecture {
			continue
		}
		if c.Variant == want.Variant {
			return checkDescriptor(d)
		}
		if want.Variant == "" && fallback == nil {
			fallback = &index.Manifests[i]
		}
	}
	if fallback != nil {
		return checkDescriptor(*fallback)
	}
	list := "none"
	if len(available) > 0 {
		list = strings.Join(available, ", ")
	}
	return descriptor{}, fmt.Errorf("no matching manifest for %s in the manifest list entries (available: %s)", want, list)
}

func checkDescriptor(d descriptor) (descriptor, error) {
	if !validDigest(d.Digest) {
		return descriptor{}, fmt.Errorf("invalid manifest digest %q in index", d.Digest)
	}
	switch d.MediaType {
	case mediaTypeOCIIndex, mediaTypeDockerList, mediaTypeOCIManifest, mediaTypeDockerManifest, "":
		return d, nil
	}
	return descriptor{}, fmt.Errorf("unsupported manifest media type %q in index", d.MediaType)
}

// configFile is the part of the OCI / Docker image config Gocker reads.
type configFile struct {
	Architecture string `json:"architecture"`
	OS           string `json:"os"`
	Variant      string `json:"variant"`
	// Created is kept as a string: a malformed date must not fail the pull.
	Created string `json:"created"`
	Config  struct {
		Env        []string `json:"Env"`
		Entrypoint []string `json:"Entrypoint"`
		Cmd        []string `json:"Cmd"`
		WorkingDir string   `json:"WorkingDir"`
		User       string   `json:"User"`
		StopSignal string   `json:"StopSignal"`
	} `json:"config"`
	RootFS struct {
		Type    string   `json:"type"`
		DiffIDs []string `json:"diff_ids"`
	} `json:"rootfs"`
}

// parseConfig decodes the config blob and checks it against the manifest.
func parseConfig(body []byte, doc *manifestDoc) (*configFile, error) {
	var c configFile
	if err := json.Unmarshal(body, &c); err != nil {
		return nil, fmt.Errorf("parse image config: %w", err)
	}
	if c.OS != "" && c.OS != "linux" {
		return nil, fmt.Errorf("image is for %s: gocker runs only linux images", c.OS)
	}
	if c.RootFS.Type != "" && c.RootFS.Type != "layers" {
		return nil, fmt.Errorf("unsupported rootfs type %q in image config", c.RootFS.Type)
	}
	if len(c.RootFS.DiffIDs) != len(doc.Layers) {
		return nil, fmt.Errorf("image config lists %d diff_ids but the manifest has %d layers",
			len(c.RootFS.DiffIDs), len(doc.Layers))
	}
	for _, d := range c.RootFS.DiffIDs {
		if !validDigest(d) {
			return nil, fmt.Errorf("invalid diff_id %q in image config", d)
		}
	}
	return &c, nil
}

// imageFromConfig builds the image record of a pulled manifest.
func imageFromConfig(ref Reference, manifestDigest string, doc *manifestDoc, c *configFile, want platform) *types.Image {
	img := &types.Image{
		Repository:     ref.Repository(),
		ManifestDigest: manifestDigest,
		ConfigDigest:   doc.Config.Digest,
		DiffIDs:        append([]string{}, c.RootFS.DiffIDs...),
		Config: types.ImageConfig{
			Env:        c.Config.Env,
			Entrypoint: c.Config.Entrypoint,
			Cmd:        c.Config.Cmd,
			WorkingDir: c.Config.WorkingDir,
			User:       c.Config.User,
			StopSignal: c.Config.StopSignal,
		},
	}
	if ref.Digest == "" {
		img.Tag = ref.Tag
	}
	for _, l := range doc.Layers {
		img.Size += l.Size
	}
	p := platform{OS: c.OS, Architecture: c.Architecture, Variant: c.Variant}
	if p.OS == "" {
		p.OS = want.OS
	}
	if p.Architecture == "" {
		p = want
	}
	img.Platform = p.String()
	if t, err := time.Parse(time.RFC3339Nano, c.Created); err == nil {
		img.Created = t.UTC()
	}
	return img
}

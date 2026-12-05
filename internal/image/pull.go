package image

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/hamoudiayoub/gocker/internal/types"
)

// maxParallelLayers bounds the layers downloaded (and extracted) at once.
const maxParallelLayers = 3

func (s *Store) httpClient() *http.Client {
	if s.client != nil {
		return s.client
	}
	return defaultHTTPClient
}

// puller is one Pull.
type puller struct {
	s    *Store
	ref  Reference
	reg  *registry
	want platform
	out  *progress
}

func (s *Store) pull(ctx context.Context, refStr string, opts PullOptions) (*types.Image, error) {
	ref, err := ParseReference(refStr)
	if err != nil {
		return nil, err
	}
	want, err := parsePlatform(opts.Platform)
	if err != nil {
		return nil, err
	}
	if s.layers == nil {
		return nil, errors.New("pull: image store has no layer store")
	}
	if ref.Digest != "" {
		// The digest wins: the tag next to it is neither resolved nor recorded.
		ref.Tag = ""
	}
	p := &puller{
		s:    s,
		ref:  ref,
		reg:  newRegistry(s.httpClient(), ref),
		want: want,
		out:  &progress{w: opts.Progress},
	}
	return p.run(ctx)
}

func (p *puller) run(ctx context.Context) (*types.Image, error) {
	before, _ := p.s.lookup(p.ref)

	reference := p.ref.Tag
	if p.ref.Digest != "" {
		reference = p.ref.Digest
	}
	p.out.printf("%s: Pulling from %s", reference, p.ref.Path)

	top, err := p.reg.manifest(ctx, reference, "manifest for "+p.ref.Familiar())
	if err != nil {
		return nil, err
	}
	doc, err := p.resolve(ctx, top)
	if err != nil {
		return nil, err
	}
	configBlob, err := p.config(ctx, *doc.Config)
	if err != nil {
		return nil, err
	}
	cfg, err := parseConfig(configBlob, doc)
	if err != nil {
		return nil, err
	}
	if err := p.layers(ctx, doc.Layers, cfg.RootFS.DiffIDs); err != nil {
		return nil, err
	}

	img := imageFromConfig(p.ref, top.digest, doc, cfg, p.want)
	if err := p.s.writeRecord(p.ref, img); err != nil {
		return nil, err
	}
	if p.ref.Digest == "" {
		// Last: the tag only ever points at a complete image.
		if err := p.s.writeTag(p.ref, top.digest); err != nil {
			return nil, err
		}
	}
	p.out.printf("Digest: %s", top.digest)
	if before != nil && before.ConfigDigest == img.ConfigDigest {
		p.out.printf("Status: Image is up to date for %s", p.ref.Familiar())
	} else {
		p.out.printf("Status: Downloaded newer image for %s", p.ref.Familiar())
	}
	return img, nil
}

// resolve follows top down to the image manifest: through an index, the
// entry for the wanted platform. Every manifest met is stored as a blob.
func (p *puller) resolve(ctx context.Context, top *fetchedManifest) (*manifestDoc, error) {
	m := top
	for depth := 0; ; depth++ {
		doc, err := parseManifest(m.mediaType, m.body)
		if err != nil {
			return nil, fmt.Errorf("manifest %s: %w", m.digest, err)
		}
		if err := p.s.writeBlob(m.digest, m.body); err != nil {
			return nil, err
		}
		if !doc.isIndex() {
			if err := checkImageManifest(doc); err != nil {
				return nil, fmt.Errorf("manifest %s: %w", m.digest, err)
			}
			return doc, nil
		}
		if depth == maxIndexDepth {
			return nil, fmt.Errorf("manifest %s: indexes nested too deep", m.digest)
		}
		d, err := selectManifest(doc, p.want)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", p.ref.Familiar(), err)
		}
		if m, err = p.manifestByDigest(ctx, d); err != nil {
			return nil, err
		}
	}
}

// manifestByDigest returns the manifest d from the local blobs, or fetches it.
func (p *puller) manifestByDigest(ctx context.Context, d descriptor) (*fetchedManifest, error) {
	if p.s.hasBlob(d) {
		if b, err := p.s.readBlob(d.Digest, maxManifestSize); err == nil {
			return &fetchedManifest{mediaType: d.MediaType, body: b, digest: d.Digest}, nil
		}
	}
	m, err := p.reg.manifest(ctx, d.Digest, "manifest "+d.Digest)
	if err != nil {
		return nil, err
	}
	if d.Size > 0 && int64(len(m.body)) != d.Size {
		return nil, fmt.Errorf("manifest %s: size %d, index says %d", d.Digest, len(m.body), d.Size)
	}
	if m.mediaType == "" || m.mediaType == "application/json" || m.mediaType == "application/octet-stream" {
		m.mediaType = d.MediaType
	}
	return m, nil
}

// config returns the config blob d from the local blobs, or fetches and
// stores it.
func (p *puller) config(ctx context.Context, d descriptor) ([]byte, error) {
	if p.s.hasBlob(d) {
		if b, err := p.s.readBlob(d.Digest, maxConfigSize); err == nil {
			return b, nil
		}
	}
	rc, err := p.reg.blob(ctx, d.Digest)
	if err != nil {
		return nil, fmt.Errorf("image config: %w", err)
	}
	defer rc.Close()
	b, err := readLimited(rc, maxConfigSize)
	if err != nil {
		return nil, fmt.Errorf("read image config %s: %w", d.Digest, err)
	}
	if got := digestOf(b); got != d.Digest {
		return nil, fmt.Errorf("image config %s: %w: content is %s", d.Digest, errDigestMismatch, got)
	}
	if err := p.s.writeBlob(d.Digest, b); err != nil {
		return nil, err
	}
	return b, nil
}

// layers makes every layer available in the layer store: layers already
// extracted are skipped, the others downloaded and extracted by at most
// maxParallelLayers workers. The first error cancels the rest.
func (p *puller) layers(ctx context.Context, layers []descriptor, diffIDs []string) error {
	var todo []int
	for i, l := range layers {
		if p.s.layers.HasLayer(diffIDs[i]) {
			p.out.printf("%s: Already exists", shortDigest(l.Digest))
			continue
		}
		todo = append(todo, i)
	}
	if len(todo) == 0 {
		return nil
	}

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var (
		once     sync.Once
		firstErr error
		wg       sync.WaitGroup
	)
	jobs := make(chan int)
	for range min(maxParallelLayers, len(todo)) {
		wg.Go(func() {
			for i := range jobs {
				if ctx.Err() != nil {
					continue
				}
				if err := p.layer(ctx, layers[i], diffIDs[i]); err != nil {
					once.Do(func() { firstErr = err; cancel() })
					continue
				}
				p.out.printf("%s: Pull complete", shortDigest(layers[i].Digest))
			}
		})
	}
feed:
	for _, i := range todo {
		select {
		case jobs <- i:
		case <-ctx.Done():
			break feed
		}
	}
	close(jobs)
	wg.Wait()
	if firstErr != nil {
		return firstErr
	}
	return ctx.Err()
}

// layer downloads (unless the blob is already stored) and extracts one layer.
func (p *puller) layer(ctx context.Context, d descriptor, diffID string) error {
	path, err := p.download(ctx, d)
	if err != nil {
		return fmt.Errorf("layer %s: %w", d.Digest, err)
	}
	f, err := os.Open(path)
	if err != nil {
		return fmt.Errorf("layer %s: %w", d.Digest, err)
	}
	defer f.Close()
	if err := p.s.layers.ExtractLayer(diffID, f); err != nil {
		return fmt.Errorf("extract layer %s: %w", d.Digest, err)
	}
	return nil
}

// downloadAttempts bounds the tries of one blob download.
const downloadAttempts = 4

// downloadRetryDelay is the wait before the second try, doubled before
// each following one (unit tests shorten it).
var downloadRetryDelay = time.Second

// download is downloadOnce, retried on transient failures: registries and
// their CDNs time out or reset connections now and then (Docker retries
// too). A digest mismatch or a 4xx answer other than 408 is final.
func (p *puller) download(ctx context.Context, d descriptor) (string, error) {
	delay := downloadRetryDelay
	for attempt := 1; ; attempt++ {
		path, err := p.downloadOnce(ctx, d)
		if err == nil || attempt == downloadAttempts || ctx.Err() != nil || !transientDownloadError(err) {
			return path, err
		}
		select {
		case <-ctx.Done():
			return "", err
		case <-time.After(delay):
		}
		delay *= 2
	}
}

// transientDownloadError reports whether a failed download may succeed if
// tried again: network errors, timeouts and truncated bodies, HTTP 5xx and
// 408. Not: content that does not match its digest, other HTTP errors (404,
// 401, and 429: Docker Hub's rate limit lasts hours, not seconds).
func transientDownloadError(err error) bool {
	if errors.Is(err, errDigestMismatch) {
		return false
	}
	var se *statusErr
	if errors.As(err, &se) {
		return se.code >= 500 || se.code == http.StatusRequestTimeout
	}
	return true
}

// downloadOnce streams blob d into blobs/sha256/<hex>.partial-<random> while
// hashing it, and renames it to blobs/sha256/<hex> only if its size and
// sha256 match d. It returns the final path.
func (p *puller) downloadOnce(ctx context.Context, d descriptor) (path string, err error) {
	final := p.s.blobPath(d.Digest)
	if p.s.hasBlob(d) {
		return final, nil
	}
	dir := filepath.Dir(final)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	f, err := os.CreateTemp(dir, filepath.Base(final)+".partial-*")
	if err != nil {
		return "", err
	}
	tmp := f.Name()
	defer func() {
		if err != nil {
			f.Close()
			os.Remove(tmp)
		}
	}()

	body, err := p.reg.blob(ctx, d.Digest)
	if err != nil {
		return "", err
	}
	defer body.Close()
	var src io.Reader = body
	if d.Size > 0 {
		src = io.LimitReader(body, d.Size+1)
	}
	h := sha256.New()
	n, err := io.Copy(f, io.TeeReader(src, h))
	if err != nil {
		return "", fmt.Errorf("download: %w", err)
	}
	if d.Size > 0 && n != d.Size {
		return "", fmt.Errorf("size mismatch: got %d bytes, manifest says %d", n, d.Size)
	}
	if got := "sha256:" + hex.EncodeToString(h.Sum(nil)); got != d.Digest {
		return "", fmt.Errorf("%w: content is %s", errDigestMismatch, got)
	}
	if err = f.Sync(); err == nil {
		err = f.Close()
	}
	if err != nil {
		return "", err
	}
	if err = os.Rename(tmp, final); err != nil {
		return "", err
	}
	return final, nil
}

// shortDigest is the 12-hex form Docker shows for a layer.
func shortDigest(d string) string {
	h := strings.TrimPrefix(d, "sha256:")
	if len(h) > 12 {
		h = h[:12]
	}
	return h
}

// progress writes whole lines to an optional writer, from any goroutine.
type progress struct {
	mu sync.Mutex
	w  io.Writer
}

func (p *progress) printf(format string, a ...any) {
	if p.w == nil {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	fmt.Fprintf(p.w, format+"\n", a...)
}

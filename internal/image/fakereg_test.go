package image

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"runtime"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeToken is the only Bearer token the fake registry accepts.
const fakeToken = "fake-token-123"

// fakeRegistry is an in-memory distribution API v2 server on 127.0.0.1
// (plain HTTP, like every local registry) with optional token auth and
// failure injection.
type fakeRegistry struct {
	t    *testing.T
	srv  *httptest.Server
	host string

	mu        sync.Mutex
	manifests map[string]fakeManifest // "<name>@<tag or digest>"
	blobs     map[string][]byte
	// served overrides the content served for a blob (corruption).
	served   map[string][]byte
	blobGets map[string]int
	tokens   int
	// auth requires Bearer fakeToken on /v2/ (401 + challenge otherwise).
	auth bool
	// status, when non-zero, is returned for every manifest request.
	status     int
	statusBody string
	// badDigestHeader announces a wrong Docker-Content-Digest.
	badDigestHeader bool
	// blobHook runs inside blob GETs (after counting) to block or fail them;
	// returning false aborts the response with a 500.
	blobHook func(r *http.Request, digest string) bool
	// override, if set, serves every request instead.
	override http.HandlerFunc
}

// set changes the registry's behaviour under its lock (the fields above are
// read by the server goroutines).
func (r *fakeRegistry) set(f func(r *fakeRegistry)) {
	r.mu.Lock()
	defer r.mu.Unlock()
	f(r)
}

type fakeManifest struct {
	mediaType string
	body      []byte
	digest    string
}

func newFakeRegistry(t *testing.T) *fakeRegistry {
	t.Helper()
	r := &fakeRegistry{
		t:         t,
		manifests: map[string]fakeManifest{},
		blobs:     map[string][]byte{},
		served:    map[string][]byte{},
		blobGets:  map[string]int{},
	}
	r.srv = httptest.NewServer(http.HandlerFunc(r.serve))
	t.Cleanup(r.srv.Close)
	r.host = strings.TrimPrefix(r.srv.URL, "http://")
	return r
}

// fakeImage describes an image to push.
type fakeImage struct {
	// layers are uncompressed tars, bottom to top.
	layers [][]byte
	config map[string]any
	docker bool
	// uncompressed serves the layers as plain tar (OCI only).
	uncompressed bool
	// layerType overrides every layer media type.
	layerType string
	// platforms, if set, serves an index with one image per platform
	// ("linux/arm64/v8"...), all with the same layers.
	platforms []string
	// missingFirst adds a first index entry for another architecture whose
	// manifest the registry does not have.
	missingFirst bool
}

// pushed is what push stored.
type pushed struct {
	ref       string
	digest    string // top manifest (index if any)
	manifests map[string]string
	configs   map[string]string // platform → config digest
	layers    []string          // layer blob digests
	diffIDs   []string
	size      int64
}

func (r *fakeRegistry) push(name, tag string, img fakeImage) pushed {
	r.t.Helper()
	manifestType, configType, layerType, indexType := mediaTypeOCIManifest, mediaTypeOCIConfig, mediaTypeOCILayerGzip, mediaTypeOCIIndex
	if img.uncompressed {
		layerType = mediaTypeOCILayer
	}
	if img.docker {
		manifestType, configType, layerType, indexType = mediaTypeDockerManifest, mediaTypeDockerConfig, mediaTypeDockerLayer, mediaTypeDockerList
	}
	if img.layerType != "" {
		layerType = img.layerType
	}
	p := pushed{ref: r.host + "/" + name + ":" + tag, manifests: map[string]string{}, configs: map[string]string{}}
	var layers []descriptor
	for _, raw := range img.layers {
		blob := raw
		if !img.uncompressed {
			blob = gzipBytes(raw)
		}
		d := r.addBlob(blob)
		p.layers = append(p.layers, d)
		p.diffIDs = append(p.diffIDs, digestOf(raw))
		p.size += int64(len(blob))
		layers = append(layers, descriptor{MediaType: layerType, Digest: d, Size: int64(len(blob))})
	}
	platforms := img.platforms
	if len(platforms) == 0 {
		platforms = []string{"linux/" + runtime.GOARCH}
	}
	var entries []descriptor
	for _, pl := range platforms {
		parts := strings.Split(pl, "/")
		cfg := map[string]any{
			"os":           parts[0],
			"architecture": parts[1],
			"created":      "2026-01-02T03:04:05.123456789Z",
			"config":       img.config,
			"rootfs":       map[string]any{"type": "layers", "diff_ids": p.diffIDs},
		}
		if len(parts) == 3 {
			cfg["variant"] = parts[2]
		}
		cb := mustJSON(r.t, cfg)
		cd := r.addBlob(cb)
		p.configs[pl] = cd
		body := mustJSON(r.t, map[string]any{
			"schemaVersion": 2,
			"mediaType":     manifestType,
			"config":        descriptor{MediaType: configType, Digest: cd, Size: int64(len(cb))},
			"layers":        layers,
		})
		m := fakeManifest{mediaType: manifestType, body: body, digest: digestOf(body)}
		r.setManifest(name, m.digest, m)
		p.manifests[pl] = m.digest
		pp := &platform{OS: parts[0], Architecture: parts[1]}
		if len(parts) == 3 {
			pp.Variant = parts[2]
		}
		entries = append(entries, descriptor{MediaType: manifestType, Digest: m.digest, Size: int64(len(body)), Platform: pp})
	}
	top := fakeManifest{}
	if len(img.platforms) == 0 && !img.missingFirst {
		top = r.manifestOf(name, p.manifests[platforms[0]])
	} else {
		if img.missingFirst {
			missing := descriptor{MediaType: manifestType, Digest: digestOf([]byte("missing " + name + tag)), Size: 99,
				Platform: &platform{OS: "linux", Architecture: "s390x"}}
			entries = append([]descriptor{missing}, entries...)
		}
		// An attestation entry, as Docker Hub serves them.
		entries = append(entries, descriptor{MediaType: mediaTypeOCIManifest, Digest: digestOf([]byte("att")), Size: 10,
			Platform: &platform{OS: "unknown", Architecture: "unknown"}})
		body := mustJSON(r.t, map[string]any{"schemaVersion": 2, "mediaType": indexType, "manifests": entries})
		top = fakeManifest{mediaType: indexType, body: body, digest: digestOf(body)}
		r.setManifest(name, top.digest, top)
	}
	r.setManifest(name, tag, top)
	p.digest = top.digest
	return p
}

func (r *fakeRegistry) setManifest(name, ref string, m fakeManifest) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.manifests[name+"@"+ref] = m
}

func (r *fakeRegistry) manifestOf(name, ref string) fakeManifest {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.manifests[name+"@"+ref]
}

func (r *fakeRegistry) addBlob(b []byte) string {
	d := digestOf(b)
	r.mu.Lock()
	r.blobs[d] = b
	r.mu.Unlock()
	return d
}

// corrupt serves other bytes for blob digest.
func (r *fakeRegistry) corrupt(digest string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	b := append([]byte{}, r.blobs[digest]...)
	b[len(b)/2] ^= 0xff
	r.served[digest] = b
}

func (r *fakeRegistry) blobGetCount(digest string) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.blobGets[digest]
}

func (r *fakeRegistry) totalBlobGets() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	n := 0
	for _, c := range r.blobGets {
		n += c
	}
	return n
}

func (r *fakeRegistry) tokenCount() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.tokens
}

func (r *fakeRegistry) serve(w http.ResponseWriter, req *http.Request) {
	r.mu.Lock()
	override := r.override
	r.mu.Unlock()
	if override != nil {
		override(w, req)
		return
	}
	if req.URL.Path == "/token" {
		r.mu.Lock()
		r.tokens++
		r.mu.Unlock()
		if req.URL.Query().Get("service") != "fake-registry" || !strings.HasPrefix(req.URL.Query().Get("scope"), "repository:") {
			http.Error(w, "bad token request "+req.URL.RawQuery, http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"token":%q,"expires_in":300}`, fakeToken)
		return
	}
	rest, ok := strings.CutPrefix(req.URL.Path, "/v2/")
	if !ok {
		http.NotFound(w, req)
		return
	}
	r.mu.Lock()
	auth, status, statusBody, badHeader, hook := r.auth, r.status, r.statusBody, r.badDigestHeader, r.blobHook
	r.mu.Unlock()
	if auth && req.Header.Get("Authorization") != "Bearer "+fakeToken {
		name := rest
		if i := strings.LastIndex(rest, "/manifests/"); i > 0 {
			name = rest[:i]
		} else if i := strings.LastIndex(rest, "/blobs/"); i > 0 {
			name = rest[:i]
		}
		w.Header().Set("WWW-Authenticate", fmt.Sprintf(`Bearer realm="%s/token",service="fake-registry",scope="repository:%s:pull"`, r.srv.URL, name))
		writeRegError(w, http.StatusUnauthorized, "UNAUTHORIZED", "authentication required")
		return
	}
	if i := strings.LastIndex(rest, "/manifests/"); i > 0 {
		if status != 0 {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(status)
			io.WriteString(w, statusBody)
			return
		}
		name, ref := rest[:i], rest[i+len("/manifests/"):]
		m := r.manifestOf(name, ref)
		found := m.body != nil
		if !found {
			writeRegError(w, http.StatusNotFound, "MANIFEST_UNKNOWN", "manifest unknown")
			return
		}
		if !strings.Contains(req.Header.Get("Accept"), m.mediaType) {
			writeRegError(w, http.StatusNotFound, "MANIFEST_UNKNOWN", "manifest unknown (not in Accept)")
			return
		}
		w.Header().Set("Content-Type", m.mediaType)
		if badHeader {
			w.Header().Set("Docker-Content-Digest", digestOf([]byte("other")))
		} else {
			w.Header().Set("Docker-Content-Digest", m.digest)
		}
		w.Write(m.body)
		return
	}
	if i := strings.LastIndex(rest, "/blobs/"); i > 0 {
		digest := rest[i+len("/blobs/"):]
		r.mu.Lock()
		b, found := r.blobs[digest]
		if s, ok := r.served[digest]; ok {
			b = s
		}
		if found {
			r.blobGets[digest]++
		}
		r.mu.Unlock()
		if !found {
			writeRegError(w, http.StatusNotFound, "BLOB_UNKNOWN", "blob unknown to registry")
			return
		}
		if hook != nil && !hook(req, digest) {
			http.Error(w, "injected failure", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Content-Length", fmt.Sprint(len(b)))
		w.Write(b)
		return
	}
	http.NotFound(w, req)
}

func writeRegError(w http.ResponseWriter, status int, code, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	fmt.Fprintf(w, `{"errors":[{"code":%q,"message":%q}]}`, code, msg)
}

// makeTar builds an uncompressed tar of files (name → content).
func makeTar(t *testing.T, files map[string]string) []byte {
	t.Helper()
	names := make([]string, 0, len(files))
	for n := range files {
		names = append(names, n)
	}
	sort.Strings(names)
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for _, n := range names {
		hdr := &tar.Header{Name: n, Mode: 0o644, Size: int64(len(files[n])), Typeflag: tar.TypeReg,
			ModTime: time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatal(err)
		}
		if _, err := io.WriteString(tw, files[n]); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func gzipBytes(b []byte) []byte {
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	zw.Write(b)
	zw.Close()
	return buf.Bytes()
}

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// fakeLayers is an in-memory layer store that checks the diffID of what it
// is given, like storage.ExtractLayer.
type fakeLayers struct {
	mu        sync.Mutex
	have      map[string]bool
	extracted []string
}

func newFakeLayers(have ...string) *fakeLayers {
	f := &fakeLayers{have: map[string]bool{}}
	for _, d := range have {
		f.have[d] = true
	}
	return f
}

func (f *fakeLayers) HasLayer(diffID string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.have[diffID]
}

func (f *fakeLayers) ExtractLayer(diffID string, blob io.Reader) error {
	br := bufio.NewReader(blob)
	var src io.Reader = br
	if magic, err := br.Peek(2); err == nil && magic[0] == 0x1f && magic[1] == 0x8b {
		zr, err := gzip.NewReader(br)
		if err != nil {
			return err
		}
		src = zr
	}
	h := sha256.New()
	if _, err := io.Copy(h, src); err != nil {
		return err
	}
	if got := "sha256:" + hex.EncodeToString(h.Sum(nil)); got != diffID {
		return fmt.Errorf("diffID mismatch: got %s, want %s", got, diffID)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.have[diffID] = true
	f.extracted = append(f.extracted, diffID)
	return nil
}

func (f *fakeLayers) extractedCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.extracted)
}

// testStore is an image store under a temp dir talking to reg.
func testStore(t *testing.T, root string, layers layerStore) *Store {
	t.Helper()
	if root == "" {
		root = t.TempDir()
	}
	return &Store{root: root, layers: layers, client: &http.Client{Timeout: 30 * time.Second}}
}

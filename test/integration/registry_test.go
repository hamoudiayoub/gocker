//go:build integration && linux

package integration

// A minimal OCI distribution registry for the image tests (phase 3): it
// serves images built in memory from itImage descriptions over plain HTTP on
// 127.0.0.1, which gocker treats as an insecure local registry. No Docker Hub
// access, no rate limits, and full control over the corner cases (whiteouts,
// multi-platform indexes, Docker vs OCI media types).
//
//	reg := startRegistry(t)
//	ref := reg.push("probe", "1", itImage{Layers: [][]itFile{probeLayer()}})
//	e.mustRun("run", ref, "/probe", "pid")

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

// Media types served by the test registry.
const (
	ociManifest   = "application/vnd.oci.image.manifest.v1+json"
	ociIndex      = "application/vnd.oci.image.index.v1+json"
	ociConfig     = "application/vnd.oci.image.config.v1+json"
	ociLayerGzip  = "application/vnd.oci.image.layer.v1.tar+gzip"
	dockerManifst = "application/vnd.docker.distribution.manifest.v2+json"
	dockerList    = "application/vnd.docker.distribution.manifest.list.v2+json"
	dockerConfig  = "application/vnd.docker.container.image.v1+json"
	dockerLayer   = "application/vnd.docker.image.rootfs.diff.tar.gzip"
)

// itFile is one entry of a test layer.
type itFile struct {
	// Name is the path inside the image, without a leading "/" ("etc/passwd").
	// Whiteouts are plain entries named ".wh.<name>" or "<dir>/.wh..wh..opq".
	Name string
	// Type is a tar type flag; zero means tar.TypeReg.
	Type byte
	// Body is the content of a regular file.
	Body string
	// HostPath, for a regular file, copies this host file instead of Body.
	HostPath string
	// Mode is the permission bits; zero means 0644 (0755 for directories).
	Mode int64
	// Linkname is the target of a symlink or hard link.
	Linkname string
	Uid, Gid int
}

// itConfig is the runtime part of an image config ("config" in the OCI
// image config JSON).
type itConfig struct {
	Env        []string `json:"Env,omitempty"`
	Entrypoint []string `json:"Entrypoint,omitempty"`
	Cmd        []string `json:"Cmd,omitempty"`
	WorkingDir string   `json:"WorkingDir,omitempty"`
	User       string   `json:"User,omitempty"`
	StopSignal string   `json:"StopSignal,omitempty"`
}

// itImage describes a test image.
type itImage struct {
	// Layers, bottom to top.
	Layers [][]itFile
	Config itConfig
	// Docker serves Docker schema 2 media types instead of OCI ones.
	Docker bool
	// Index serves a multi-platform index (OCI index or Docker manifest
	// list) whose first entry is another architecture pointing at a manifest
	// the registry does not have, so choosing the wrong entry fails the pull.
	Index bool
}

// itRegistry is a running test registry.
type itRegistry struct {
	t    *testing.T
	srv  *httptest.Server
	host string // 127.0.0.1:<port>

	mu        sync.Mutex
	manifests map[string]servedManifest // "<name>@<tag or digest>"
	blobs     map[string][]byte         // digest → content
	blobGets  map[string]int            // digest → number of GETs
}

type servedManifest struct {
	mediaType string
	body      []byte
	digest    string
}

// startRegistry starts a registry on 127.0.0.1, stopped when the test ends.
func startRegistry(t *testing.T) *itRegistry {
	t.Helper()
	r := &itRegistry{
		t:         t,
		manifests: map[string]servedManifest{},
		blobs:     map[string][]byte{},
		blobGets:  map[string]int{},
	}
	r.srv = httptest.NewServer(http.HandlerFunc(r.serve))
	t.Cleanup(r.srv.Close)
	r.host = strings.TrimPrefix(r.srv.URL, "http://")
	return r
}

// push stores img as <name>:<tag> and returns the reference to pull, e.g.
// "127.0.0.1:41234/name:tag". name may contain slashes.
func (r *itRegistry) push(name, tag string, img itImage) string {
	r.t.Helper()
	var diffIDs []string
	type descriptor struct {
		MediaType string            `json:"mediaType"`
		Digest    string            `json:"digest"`
		Size      int               `json:"size"`
		Platform  map[string]string `json:"platform,omitempty"`
	}
	manifestType, configType, layerType, indexType := ociManifest, ociConfig, ociLayerGzip, ociIndex
	if img.Docker {
		manifestType, configType, layerType, indexType = dockerManifst, dockerConfig, dockerLayer, dockerList
	}
	var layers []descriptor
	for i, files := range img.Layers {
		raw, err := buildTar(files)
		if err != nil {
			r.t.Fatalf("test registry: layer %d of %s: %v", i, name, err)
		}
		diffIDs = append(diffIDs, digestOf(raw))
		gz := gzipBytes(raw)
		layers = append(layers, descriptor{MediaType: layerType, Digest: r.addBlob(gz), Size: len(gz)})
	}
	config := map[string]any{
		"architecture": runtime.GOARCH,
		"os":           "linux",
		"created":      time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC),
		"config":       img.Config,
		"rootfs":       map[string]any{"type": "layers", "diff_ids": diffIDs},
	}
	configJSON := mustJSON(r.t, config)
	manifest := map[string]any{
		"schemaVersion": 2,
		"mediaType":     manifestType,
		"config":        descriptor{MediaType: configType, Digest: r.addBlob(configJSON), Size: len(configJSON)},
		"layers":        layers,
	}
	body := mustJSON(r.t, manifest)
	top := servedManifest{mediaType: manifestType, body: body, digest: digestOf(body)}

	r.mu.Lock()
	defer r.mu.Unlock()
	r.manifests[name+"@"+top.digest] = top
	if img.Index {
		other := "arm64"
		if runtime.GOARCH == "arm64" {
			other = "amd64"
		}
		missing := digestOf([]byte("a manifest this registry does not have: " + name + tag))
		index := map[string]any{
			"schemaVersion": 2,
			"mediaType":     indexType,
			"manifests": []descriptor{
				{MediaType: manifestType, Digest: missing, Size: 1234, Platform: map[string]string{"architecture": other, "os": "linux"}},
				{MediaType: manifestType, Digest: top.digest, Size: len(body), Platform: map[string]string{"architecture": runtime.GOARCH, "os": "linux"}},
			},
		}
		ib := mustJSON(r.t, index)
		top = servedManifest{mediaType: indexType, body: ib, digest: digestOf(ib)}
		r.manifests[name+"@"+top.digest] = top
	}
	r.manifests[name+"@"+tag] = top
	return r.host + "/" + name + ":" + tag
}

// blobGetCount returns how many times blob digest was downloaded (GET).
func (r *itRegistry) blobGetCount(digest string) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.blobGets[digest]
}

// totalBlobGets returns the number of blob downloads so far.
func (r *itRegistry) totalBlobGets() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	n := 0
	for _, c := range r.blobGets {
		n += c
	}
	return n
}

func (r *itRegistry) addBlob(b []byte) string {
	d := digestOf(b)
	r.mu.Lock()
	r.blobs[d] = b
	r.mu.Unlock()
	return d
}

func (r *itRegistry) serve(w http.ResponseWriter, req *http.Request) {
	if req.Method != http.MethodGet && req.Method != http.MethodHead {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	p := req.URL.Path
	if p == "/v2/" || p == "/v2" {
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, "{}")
		return
	}
	rest, ok := strings.CutPrefix(p, "/v2/")
	if !ok {
		http.NotFound(w, req)
		return
	}
	if i := strings.LastIndex(rest, "/manifests/"); i > 0 {
		name, ref := rest[:i], rest[i+len("/manifests/"):]
		r.mu.Lock()
		m, found := r.manifests[name+"@"+ref]
		r.mu.Unlock()
		if !found {
			writeRegistryError(w, http.StatusNotFound, "MANIFEST_UNKNOWN", "manifest unknown: "+name+":"+ref)
			return
		}
		w.Header().Set("Content-Type", m.mediaType)
		w.Header().Set("Docker-Content-Digest", m.digest)
		w.Header().Set("Content-Length", fmt.Sprint(len(m.body)))
		if req.Method == http.MethodGet {
			w.Write(m.body)
		}
		return
	}
	if i := strings.LastIndex(rest, "/blobs/"); i > 0 {
		digest := rest[i+len("/blobs/"):]
		r.mu.Lock()
		b, found := r.blobs[digest]
		if found && req.Method == http.MethodGet {
			r.blobGets[digest]++
		}
		r.mu.Unlock()
		if !found {
			writeRegistryError(w, http.StatusNotFound, "BLOB_UNKNOWN", "blob unknown: "+digest)
			return
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Docker-Content-Digest", digest)
		w.Header().Set("Content-Length", fmt.Sprint(len(b)))
		if req.Method == http.MethodGet {
			w.Write(b)
		}
		return
	}
	http.NotFound(w, req)
}

func writeRegistryError(w http.ResponseWriter, status int, code, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	fmt.Fprintf(w, `{"errors":[{"code":%q,"message":%q}]}`, code, msg)
}

// probeLayer is a layer holding only /probe.
func probeLayer() []itFile {
	return []itFile{{Name: "probe", HostPath: probeBin, Mode: 0o755}}
}

// buildTar writes files as an uncompressed tar archive.
func buildTar(files []itFile) ([]byte, error) {
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	mtime := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	for _, f := range files {
		typ := f.Type
		if typ == 0 {
			typ = tar.TypeReg
		}
		mode := f.Mode
		if mode == 0 {
			mode = 0o644
			if typ == tar.TypeDir {
				mode = 0o755
			}
		}
		body := []byte(f.Body)
		if typ == tar.TypeReg && f.HostPath != "" {
			b, err := os.ReadFile(f.HostPath)
			if err != nil {
				return nil, err
			}
			body = b
		}
		hdr := &tar.Header{
			Name: f.Name, Typeflag: typ, Mode: mode, Linkname: f.Linkname,
			Uid: f.Uid, Gid: f.Gid, ModTime: mtime, Format: tar.FormatPAX,
		}
		if typ == tar.TypeReg {
			hdr.Size = int64(len(body))
		}
		if err := tw.WriteHeader(hdr); err != nil {
			return nil, fmt.Errorf("%s: %w", f.Name, err)
		}
		if typ == tar.TypeReg {
			if _, err := tw.Write(body); err != nil {
				return nil, err
			}
		}
	}
	if err := tw.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func gzipBytes(b []byte) []byte {
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	zw.Write(b)
	zw.Close()
	return buf.Bytes()
}

func digestOf(b []byte) string {
	sum := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(sum[:])
}

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// TestRegistryHelperSelfCheck checks the test registry itself with a plain
// HTTP client: manifests, index, blobs and digests are consistent.
func TestRegistryHelperSelfCheck(t *testing.T) {
	reg := startRegistry(t)
	ref := reg.push("selfcheck/img", "v1", itImage{
		Layers: [][]itFile{{{Name: "hello", Body: "world"}}},
		Config: itConfig{Cmd: []string{"/hello"}},
		Index:  true,
	})
	if want := reg.host + "/selfcheck/img:v1"; ref != want {
		t.Fatalf("push returned %q, want %q", ref, want)
	}
	get := func(path string) (*http.Response, []byte) {
		t.Helper()
		resp, err := http.Get(reg.srv.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp, b
	}
	resp, body := get("/v2/selfcheck/img/manifests/v1")
	if resp.StatusCode != 200 || resp.Header.Get("Content-Type") != ociIndex {
		t.Fatalf("index: status %d, type %q", resp.StatusCode, resp.Header.Get("Content-Type"))
	}
	if d := resp.Header.Get("Docker-Content-Digest"); d != digestOf(body) {
		t.Fatalf("index digest header %s != content digest %s", d, digestOf(body))
	}
	var index struct {
		Manifests []struct {
			Digest   string            `json:"digest"`
			Platform map[string]string `json:"platform"`
		} `json:"manifests"`
	}
	if err := json.Unmarshal(body, &index); err != nil || len(index.Manifests) != 2 {
		t.Fatalf("index: %v, %s", err, body)
	}
	if resp, _ := get("/v2/selfcheck/img/manifests/" + index.Manifests[0].Digest); resp.StatusCode != 404 {
		t.Fatalf("the other-architecture manifest must be missing, got %d", resp.StatusCode)
	}
	resp, body = get("/v2/selfcheck/img/manifests/" + index.Manifests[1].Digest)
	if resp.StatusCode != 200 || digestOf(body) != index.Manifests[1].Digest {
		t.Fatalf("platform manifest: status %d, digest mismatch", resp.StatusCode)
	}
	var manifest struct {
		Config struct{ Digest string }   `json:"config"`
		Layers []struct{ Digest string } `json:"layers"`
	}
	if err := json.Unmarshal(body, &manifest); err != nil || len(manifest.Layers) != 1 {
		t.Fatalf("manifest: %v, %s", err, body)
	}
	_, cfg := get("/v2/selfcheck/img/blobs/" + manifest.Config.Digest)
	var config struct {
		RootFS struct {
			DiffIDs []string `json:"diff_ids"`
		} `json:"rootfs"`
		Config itConfig `json:"config"`
	}
	if err := json.Unmarshal(cfg, &config); err != nil || len(config.Config.Cmd) != 1 {
		t.Fatalf("config: %v, %s", err, cfg)
	}
	_, layer := get("/v2/selfcheck/img/blobs/" + manifest.Layers[0].Digest)
	if digestOf(layer) != manifest.Layers[0].Digest {
		t.Fatal("layer blob digest mismatch")
	}
	zr, err := gzip.NewReader(bytes.NewReader(layer))
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := io.ReadAll(zr)
	if digestOf(raw) != config.RootFS.DiffIDs[0] {
		t.Fatal("diff_id is not the sha256 of the uncompressed layer")
	}
	if reg.blobGetCount(manifest.Layers[0].Digest) != 1 {
		t.Fatal("blob GET counter not updated")
	}
}

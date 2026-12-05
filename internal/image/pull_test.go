package image

import (
	"bytes"
	"context"
	"errors"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hamoudiayoub/gocker/internal/storage"
	"github.com/hamoudiayoub/gocker/internal/types"
)

// twoLayers is a small image with distinct layers.
func twoLayers(t *testing.T) [][]byte {
	return [][]byte{
		makeTar(t, map[string]string{"etc/os-release": "fake", "bin/sh": "#!"}),
		makeTar(t, map[string]string{"app/run": "run"}),
	}
}

func pullOK(t *testing.T, s *Store, ref string, opts PullOptions) (*types.Image, []string) {
	t.Helper()
	var out bytes.Buffer
	if opts.Progress == nil {
		opts.Progress = &out
	}
	img, err := s.Pull(context.Background(), ref, opts)
	if err != nil {
		t.Fatalf("Pull(%s): %v\nprogress:\n%s", ref, err, out.String())
	}
	return img, strings.Split(strings.TrimSuffix(out.String(), "\n"), "\n")
}

// checkProgress checks the Docker-like progress lines of a pull.
func checkProgress(t *testing.T, lines []string, first string, layers []string, digest, status string) {
	t.Helper()
	if len(lines) != len(layers)+3 {
		t.Fatalf("progress: got %d lines, want %d:\n%s", len(lines), len(layers)+3, strings.Join(lines, "\n"))
	}
	if lines[0] != first {
		t.Errorf("progress line 1 = %q, want %q", lines[0], first)
	}
	got := slices.Clone(lines[1 : len(lines)-2])
	want := slices.Clone(layers)
	sort.Strings(got)
	sort.Strings(want)
	if !reflect.DeepEqual(got, want) {
		t.Errorf("layer progress lines = %q, want %q", got, want)
	}
	if l := lines[len(lines)-2]; l != "Digest: "+digest {
		t.Errorf("progress digest line = %q, want %q", l, "Digest: "+digest)
	}
	if l := lines[len(lines)-1]; l != status {
		t.Errorf("progress status line = %q, want %q", l, status)
	}
}

func layerLines(digests []string, what string) []string {
	var out []string
	for _, d := range digests {
		out = append(out, shortDigest(d)+": "+what)
	}
	return out
}

func TestPullOCIWithTokenAuth(t *testing.T) {
	reg := newFakeRegistry(t)
	reg.set(func(r *fakeRegistry) { r.auth = true })
	p := reg.push("test/app", "v1", fakeImage{
		layers: twoLayers(t),
		config: map[string]any{
			"Env": []string{"PATH=/bin", "A=1"}, "Entrypoint": []string{"/app/run"}, "Cmd": []string{"-x"},
			"WorkingDir": "/app", "User": "1000:1000", "StopSignal": "SIGQUIT",
		},
	})
	layers := newFakeLayers()
	s := testStore(t, "", layers)
	img, lines := pullOK(t, s, p.ref, PullOptions{})

	if reg.tokenCount() == 0 {
		t.Error("no token was fetched")
	}
	want := &types.Image{
		Repository:     reg.host + "/test/app",
		Tag:            "v1",
		ManifestDigest: p.digest,
		ConfigDigest:   p.configs["linux/"+runtime.GOARCH],
		DiffIDs:        p.diffIDs,
		Config: types.ImageConfig{
			Env: []string{"PATH=/bin", "A=1"}, Entrypoint: []string{"/app/run"}, Cmd: []string{"-x"},
			WorkingDir: "/app", User: "1000:1000", StopSignal: "SIGQUIT",
		},
		Size:     p.size,
		Platform: "linux/" + runtime.GOARCH,
		Created:  time.Date(2026, 1, 2, 3, 4, 5, 123456789, time.UTC),
	}
	if !reflect.DeepEqual(img, want) {
		t.Errorf("Pull returned\n%+v\nwant\n%+v", img, want)
	}
	checkProgress(t, lines, "v1: Pulling from test/app", layerLines(p.layers, "Pull complete"), p.digest,
		"Status: Downloaded newer image for "+reg.host+"/test/app:v1")
	if layers.extractedCount() != 2 {
		t.Errorf("extracted %d layers, want 2", layers.extractedCount())
	}

	// On disk: blobs, record, tag.
	for _, d := range append([]string{p.digest, want.ConfigDigest}, p.layers...) {
		if _, err := os.Stat(s.blobPath(d)); err != nil {
			t.Errorf("blob %s not stored: %v", d, err)
		}
	}
	ref, _ := ParseReference(p.ref)
	tag, err := os.ReadFile(filepath.Join(s.root, "images", reg.host, "test", "app", "v1"))
	if err != nil || string(tag) != p.digest+"\n" {
		t.Errorf("tag file = %q, %v; want %q", tag, err, p.digest+"\n")
	}
	if _, err := os.Stat(s.recordPath(ref, p.digest)); err != nil {
		t.Errorf("record missing: %v", err)
	}
	checkNoTempFiles(t, s.root)

	got, err := s.Get(p.ref)
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Errorf("Get = %+v, %v; want %+v", got, err, want)
	}
}

func TestPullDockerMediaTypes(t *testing.T) {
	reg := newFakeRegistry(t)
	p := reg.push("library/busy", "1.0", fakeImage{layers: twoLayers(t), docker: true, config: map[string]any{"Cmd": []string{"sh"}}})
	layers := newFakeLayers()
	s := testStore(t, "", layers)
	img, _ := pullOK(t, s, p.ref, PullOptions{})
	if img.ManifestDigest != p.digest || !reflect.DeepEqual(img.DiffIDs, p.diffIDs) || !reflect.DeepEqual(img.Config.Cmd, []string{"sh"}) {
		t.Errorf("unexpected image %+v", img)
	}
	if layers.extractedCount() != 2 {
		t.Errorf("extracted %d layers, want 2", layers.extractedCount())
	}
	// A non-docker.io domain keeps library/ in its familiar form.
	ref, _ := ParseReference(p.ref)
	if ref.Familiar() != reg.host+"/library/busy:1.0" {
		t.Errorf("Familiar = %q", ref.Familiar())
	}
}

func TestPullUncompressedLayers(t *testing.T) {
	reg := newFakeRegistry(t)
	p := reg.push("raw", "1", fakeImage{layers: twoLayers(t), uncompressed: true})
	layers := newFakeLayers()
	s := testStore(t, "", layers)
	img, _ := pullOK(t, s, p.ref, PullOptions{})
	if !reflect.DeepEqual(img.DiffIDs, p.diffIDs) || layers.extractedCount() != 2 {
		t.Errorf("image %+v, %d extracted", img, layers.extractedCount())
	}
}

func TestPullIndexPlatform(t *testing.T) {
	reg := newFakeRegistry(t)
	other := "arm64"
	if runtime.GOARCH == "arm64" {
		other = "amd64"
	}
	for _, docker := range []bool{false, true} {
		name := "multi/oci"
		if docker {
			name = "multi/docker"
		}
		p := reg.push(name, "latest", fakeImage{
			layers:       twoLayers(t),
			docker:       docker,
			platforms:    []string{"linux/" + other, "linux/" + runtime.GOARCH},
			missingFirst: true,
		})
		s := testStore(t, "", newFakeLayers())
		img, lines := pullOK(t, s, reg.host+"/"+name, PullOptions{})
		if img.ConfigDigest != p.configs["linux/"+runtime.GOARCH] {
			t.Errorf("%s: picked config %s, want the %s one", name, img.ConfigDigest, runtime.GOARCH)
		}
		if img.ManifestDigest != p.digest {
			t.Errorf("%s: ManifestDigest = %s, want the index digest %s", name, img.ManifestDigest, p.digest)
		}
		if img.Platform != "linux/"+runtime.GOARCH || img.Tag != "latest" {
			t.Errorf("%s: platform %q tag %q", name, img.Platform, img.Tag)
		}
		if lines[0] != "latest: Pulling from "+name || lines[len(lines)-2] != "Digest: "+p.digest {
			t.Errorf("%s: progress %q", name, lines)
		}
		// Both the index and the platform manifest are stored.
		for _, d := range []string{p.digest, p.manifests["linux/"+runtime.GOARCH]} {
			if _, err := os.Stat(s.blobPath(d)); err != nil {
				t.Errorf("%s: manifest %s not stored", name, d)
			}
		}

		// An explicit platform picks the other entry.
		s2 := testStore(t, "", newFakeLayers())
		img, _ = pullOK(t, s2, reg.host+"/"+name, PullOptions{Platform: "linux/" + other})
		if img.ConfigDigest != p.configs["linux/"+other] {
			t.Errorf("%s: --platform linux/%s picked %s", name, other, img.ConfigDigest)
		}
	}

	// No entry for the platform: a clear error listing what exists.
	reg.push("multi/none", "1", fakeImage{layers: twoLayers(t), platforms: []string{"linux/s390x", "linux/ppc64le"}})
	s := testStore(t, "", newFakeLayers())
	_, err := s.Pull(context.Background(), reg.host+"/multi/none:1", PullOptions{})
	if err == nil || !strings.Contains(err.Error(), "no matching manifest for linux/"+runtime.GOARCH) ||
		!strings.Contains(err.Error(), "linux/s390x, linux/ppc64le") {
		t.Errorf("want a no-matching-manifest error, got %v", err)
	}
	checkNothingRecorded(t, s)
}

func TestPullLayerDigestMismatch(t *testing.T) {
	reg := newFakeRegistry(t)
	p := reg.push("bad/layer", "1", fakeImage{layers: twoLayers(t)})
	reg.corrupt(p.layers[1])
	layers := newFakeLayers()
	s := testStore(t, "", layers)
	_, err := s.Pull(context.Background(), p.ref, PullOptions{})
	if !errors.Is(err, errDigestMismatch) || !strings.Contains(err.Error(), p.layers[1]) {
		t.Fatalf("want a digest mismatch naming %s, got %v", p.layers[1], err)
	}
	if _, err := os.Stat(s.blobPath(p.layers[1])); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("the corrupt blob was kept: %v", err)
	}
	for _, d := range layers.extracted {
		if d == p.diffIDs[1] {
			t.Error("the corrupt layer was extracted")
		}
	}
	checkNothingRecorded(t, s)
	checkNoTempFiles(t, s.root)
}

func TestPullConfigDigestMismatch(t *testing.T) {
	reg := newFakeRegistry(t)
	p := reg.push("bad/config", "1", fakeImage{layers: twoLayers(t)})
	reg.corrupt(p.configs["linux/"+runtime.GOARCH])
	s := testStore(t, "", newFakeLayers())
	if _, err := s.Pull(context.Background(), p.ref, PullOptions{}); !errors.Is(err, errDigestMismatch) {
		t.Fatalf("want a digest mismatch, got %v", err)
	}
	checkNothingRecorded(t, s)
}

func TestPullManifestDigestMismatch(t *testing.T) {
	reg := newFakeRegistry(t)
	p := reg.push("bad/manifest", "1", fakeImage{layers: twoLayers(t)})

	// By tag: the announced Docker-Content-Digest does not match.
	reg.set(func(r *fakeRegistry) { r.badDigestHeader = true })
	s := testStore(t, "", newFakeLayers())
	if _, err := s.Pull(context.Background(), p.ref, PullOptions{}); !errors.Is(err, errDigestMismatch) {
		t.Fatalf("by tag: want a digest mismatch, got %v", err)
	}
	checkNothingRecorded(t, s)
	reg.set(func(r *fakeRegistry) { r.badDigestHeader = false })

	// By digest: the registry serves other content for the digest.
	other := reg.push("bad/manifest", "2", fakeImage{layers: twoLayers(t)[:1]})
	reg.setManifest("bad/manifest", p.digest, reg.manifestOf("bad/manifest", other.digest))
	if _, err := s.Pull(context.Background(), reg.host+"/bad/manifest@"+p.digest, PullOptions{}); !errors.Is(err, errDigestMismatch) {
		t.Fatalf("by digest: want a digest mismatch, got %v", err)
	}
	checkNothingRecorded(t, s)
}

func TestPullSkipsStoredLayers(t *testing.T) {
	reg := newFakeRegistry(t)
	p := reg.push("skip/me", "1", fakeImage{layers: twoLayers(t)})
	layers := newFakeLayers(p.diffIDs[0])
	s := testStore(t, "", layers)
	_, lines := pullOK(t, s, p.ref, PullOptions{})
	checkProgress(t, lines, "1: Pulling from skip/me",
		[]string{shortDigest(p.layers[0]) + ": Already exists", shortDigest(p.layers[1]) + ": Pull complete"},
		p.digest, "Status: Downloaded newer image for "+reg.host+"/skip/me:1")
	if n := reg.blobGetCount(p.layers[0]); n != 0 {
		t.Errorf("stored layer downloaded %d times", n)
	}
	if n := reg.blobGetCount(p.layers[1]); n != 1 {
		t.Errorf("missing layer downloaded %d times, want 1", n)
	}
}

func TestPullTwiceIsUpToDate(t *testing.T) {
	reg := newFakeRegistry(t)
	p := reg.push("again", "1", fakeImage{layers: twoLayers(t)})
	s := testStore(t, "", newFakeLayers())
	pullOK(t, s, p.ref, PullOptions{})
	gets := reg.totalBlobGets()

	_, lines := pullOK(t, s, p.ref, PullOptions{})
	checkProgress(t, lines, "1: Pulling from again", layerLines(p.layers, "Already exists"), p.digest,
		"Status: Image is up to date for "+reg.host+"/again:1")
	if n := reg.totalBlobGets(); n != gets {
		t.Errorf("second pull downloaded %d blobs", n-gets)
	}

	// The tag moves to a new image: downloaded newer image.
	p2 := reg.push("again", "1", fakeImage{layers: twoLayers(t), config: map[string]any{"Cmd": []string{"new"}}})
	img, lines := pullOK(t, s, p.ref, PullOptions{})
	if img.ManifestDigest != p2.digest || lines[len(lines)-1] != "Status: Downloaded newer image for "+reg.host+"/again:1" {
		t.Errorf("after the tag moved: %s, %q", img.ManifestDigest, lines)
	}
}

func TestPullSharedLayerOnce(t *testing.T) {
	reg := newFakeRegistry(t)
	base := makeTar(t, map[string]string{"base": "shared"})
	a := reg.push("shared/a", "1", fakeImage{layers: [][]byte{base, makeTar(t, map[string]string{"a": "a"})}})
	b := reg.push("shared/b", "1", fakeImage{layers: [][]byte{base, makeTar(t, map[string]string{"b": "b"})}})
	if a.layers[0] != b.layers[0] {
		t.Fatal("test images do not share their base layer")
	}
	s := testStore(t, "", newFakeLayers())
	pullOK(t, s, a.ref, PullOptions{})
	_, lines := pullOK(t, s, b.ref, PullOptions{})
	if n := reg.blobGetCount(a.layers[0]); n != 1 {
		t.Errorf("shared layer downloaded %d times, want 1", n)
	}
	if !slices.Contains(lines, shortDigest(a.layers[0])+": Already exists") {
		t.Errorf("progress %q lacks Already exists for the shared layer", lines)
	}
}

func TestPullByDigest(t *testing.T) {
	reg := newFakeRegistry(t)
	p := reg.push("pinned/app", "1", fakeImage{layers: twoLayers(t), platforms: []string{"linux/" + runtime.GOARCH}})
	s := testStore(t, "", newFakeLayers())
	byDigest := reg.host + "/pinned/app@" + p.digest
	img, lines := pullOK(t, s, byDigest, PullOptions{})
	if img.Tag != "" || img.ManifestDigest != p.digest {
		t.Errorf("Tag %q ManifestDigest %s", img.Tag, img.ManifestDigest)
	}
	checkProgress(t, lines, p.digest+": Pulling from pinned/app", layerLines(p.layers, "Pull complete"), p.digest,
		"Status: Downloaded newer image for "+byDigest)

	// No tag recorded, but the digest resolves.
	ref, _ := ParseReference(reg.host + "/pinned/app:1")
	if _, err := os.Stat(s.tagPath(ref)); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("a digest pull recorded a tag: %v", err)
	}
	if _, err := s.Get(reg.host + "/pinned/app:latest"); !errors.Is(err, ErrNotFound) {
		t.Errorf("Get(latest) = %v, want ErrNotFound", err)
	}
	got, err := s.Get(byDigest)
	if err != nil || got.ConfigDigest != img.ConfigDigest || got.Tag != "" || got.Repository != reg.host+"/pinned/app" {
		t.Errorf("Get(by digest) = %+v, %v", got, err)
	}
	// name:tag@digest: the digest wins, the tag is not recorded.
	img, lines = pullOK(t, s, reg.host+"/pinned/app:nope@"+p.digest, PullOptions{})
	if img.Tag != "" || lines[len(lines)-1] != "Status: Image is up to date for "+reg.host+"/pinned/app@"+p.digest {
		t.Errorf("tag@digest pull: tag %q, %q", img.Tag, lines)
	}
	list, err := s.List()
	if err != nil || len(list) != 1 || list[0].Tag != "" || list[0].ManifestDigest != p.digest {
		t.Errorf("List = %+v, %v", list, err)
	}

	// Then pull by tag: the same image, now tagged and listed once.
	pullOK(t, s, p.ref, PullOptions{})
	list, err = s.List()
	if err != nil || len(list) != 1 || list[0].Tag != "1" {
		t.Errorf("List after tag pull = %+v, %v", list, err)
	}
	if got, err := s.Get(reg.host + "/pinned/app:1@" + p.digest); err != nil || got.Tag != "1" {
		t.Errorf("Get(tag@digest) = %+v, %v", got, err)
	}
}

func TestPullRegistryErrors(t *testing.T) {
	reg := newFakeRegistry(t)
	reg.push("known", "1", fakeImage{layers: twoLayers(t)})
	s := testStore(t, "", newFakeLayers())
	ctx := context.Background()

	_, err := s.Pull(ctx, reg.host+"/known:nope", PullOptions{})
	if err == nil || !strings.Contains(err.Error(), "manifest for "+reg.host+"/known:nope not found: manifest unknown") {
		t.Errorf("unknown tag: %v", err)
	}

	setStatus(reg, http.StatusTooManyRequests, `{"errors":[{"code":"TOOMANYREQUESTS","message":"slow down"}]}`)
	_, err = s.Pull(ctx, reg.host+"/known:1", PullOptions{})
	if err == nil || !strings.Contains(err.Error(), "too many requests (HTTP 429)") || !strings.Contains(err.Error(), "slow down") {
		t.Errorf("429: %v", err)
	}
	setStatus(reg, http.StatusNotFound, `{"errors":[{"code":"NAME_UNKNOWN","message":"repository name not known to registry"}]}`)
	_, err = s.Pull(ctx, reg.host+"/known:1", PullOptions{})
	if err == nil || !strings.Contains(err.Error(), "repository "+reg.host+"/known not found") {
		t.Errorf("unknown repository: %v", err)
	}
	setStatus(reg, http.StatusInternalServerError, "boom")
	_, err = s.Pull(ctx, reg.host+"/known:1", PullOptions{})
	if err == nil || !strings.Contains(err.Error(), "HTTP 500: boom") {
		t.Errorf("500: %v", err)
	}
	setStatus(reg, 0, "")
	checkNothingRecorded(t, s)

	// zstd layers are refused before anything is downloaded.
	reg.push("zstd", "1", fakeImage{layers: twoLayers(t), uncompressed: true, layerType: mediaTypeOCILayerZstd})
	gets := reg.totalBlobGets()
	_, err = s.Pull(ctx, reg.host+"/zstd:1", PullOptions{})
	if err == nil || !strings.Contains(err.Error(), "zstd-compressed layers are not supported") {
		t.Errorf("zstd: %v", err)
	}
	if reg.totalBlobGets() != gets {
		t.Error("zstd: blobs downloaded before the manifest was refused")
	}

	if _, err := s.Pull(ctx, "Not A Ref", PullOptions{}); err == nil || !strings.Contains(err.Error(), "invalid reference format") {
		t.Errorf("bad reference: %v", err)
	}
	if _, err := s.Pull(ctx, reg.host+"/known:1", PullOptions{Platform: "windows/amd64"}); err == nil || !strings.Contains(err.Error(), "only linux") {
		t.Errorf("windows platform: %v", err)
	}
	if _, err := (&Store{root: t.TempDir()}).Pull(ctx, reg.host+"/known:1", PullOptions{}); err == nil {
		t.Error("a store without layer store pulled")
	}
}

func TestPullAccessDenied(t *testing.T) {
	reg := newFakeRegistry(t)
	reg.push("private", "1", fakeImage{layers: twoLayers(t)})
	reg.set(func(r *fakeRegistry) { r.auth = true })
	// The token endpoint answers, but the registry rejects every token.
	srv := reg.srv
	var tokens atomic.Int32
	deny := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/token" {
			tokens.Add(1)
			io.WriteString(w, `{"access_token":"useless"}`)
			return
		}
		w.Header().Set("WWW-Authenticate", `Bearer realm="`+srv.URL+`/token",service="fake-registry"`)
		writeRegError(w, http.StatusUnauthorized, "UNAUTHORIZED", "authentication required")
	})
	reg.set(func(r *fakeRegistry) { r.override = deny })
	s := testStore(t, "", newFakeLayers())
	_, err := s.Pull(context.Background(), reg.host+"/private:1", PullOptions{})
	if err == nil || !strings.Contains(err.Error(), "pull access denied for "+reg.host+"/private") {
		t.Errorf("want access denied, got %v", err)
	}
	if tokens.Load() != 1 {
		t.Errorf("fetched %d tokens, want exactly 1 (no retry loop)", tokens.Load())
	}

	// Basic auth is not supported.
	basic := func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("WWW-Authenticate", `Basic realm="private"`)
		w.WriteHeader(http.StatusUnauthorized)
	}
	reg.set(func(r *fakeRegistry) { r.override = basic })
	_, err = s.Pull(context.Background(), reg.host+"/private:1", PullOptions{})
	if err == nil || !strings.Contains(err.Error(), "Basic authentication") {
		t.Errorf("want a Basic auth error, got %v", err)
	}
}

func TestPullBoundedParallelism(t *testing.T) {
	reg := newFakeRegistry(t)
	var layers [][]byte
	for i := range 8 {
		layers = append(layers, makeTar(t, map[string]string{"f": strings.Repeat("x", i+1)}))
	}
	p := reg.push("parallel", "1", fakeImage{layers: layers})
	isLayer := map[string]bool{}
	for _, d := range p.layers {
		isLayer[d] = true
	}
	var (
		mu       sync.Mutex
		inflight int
		maxSeen  int
	)
	full := make(chan struct{})
	var once sync.Once
	hook := func(r *http.Request, digest string) bool {
		if !isLayer[digest] {
			return true
		}
		mu.Lock()
		inflight++
		maxSeen = max(maxSeen, inflight)
		if inflight == maxParallelLayers {
			once.Do(func() { close(full) })
		}
		mu.Unlock()
		// The first requests wait until the pool is full, proving that
		// maxParallelLayers downloads run at once.
		select {
		case <-full:
		case <-time.After(5 * time.Second):
		}
		time.Sleep(10 * time.Millisecond)
		mu.Lock()
		inflight--
		mu.Unlock()
		return true
	}
	reg.set(func(r *fakeRegistry) { r.blobHook = hook })
	s := testStore(t, "", newFakeLayers())
	pullOK(t, s, p.ref, PullOptions{})
	if maxSeen != maxParallelLayers {
		t.Errorf("at most %d layers downloaded at once, want %d", maxSeen, maxParallelLayers)
	}
}

func TestPullFirstErrorCancelsTheRest(t *testing.T) {
	reg := newFakeRegistry(t)
	var layers [][]byte
	for i := range 6 {
		layers = append(layers, makeTar(t, map[string]string{"f": strings.Repeat("y", i+1)}))
	}
	p := reg.push("cancel", "1", fakeImage{layers: layers})
	failing := p.layers[0]
	hook := func(r *http.Request, digest string) bool {
		if digest == failing {
			return false
		}
		if slices.Contains(p.layers, digest) {
			// Other layers hang until the client gives up on them.
			select {
			case <-r.Context().Done():
			case <-time.After(10 * time.Second):
			}
		}
		return true
	}
	reg.set(func(r *fakeRegistry) { r.blobHook = hook })
	layerStore := newFakeLayers()
	s := testStore(t, "", layerStore)
	start := time.Now()
	_, err := s.Pull(context.Background(), p.ref, PullOptions{})
	if err == nil || !strings.Contains(err.Error(), failing) || !strings.Contains(err.Error(), "HTTP 500") {
		t.Fatalf("want the failing layer's error, got %v", err)
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Errorf("pull took %v: the other downloads were not cancelled", d)
	}
	if layerStore.extractedCount() != 0 {
		t.Errorf("%d layers extracted", layerStore.extractedCount())
	}
	checkNothingRecorded(t, s)
	checkNoTempFiles(t, s.root)
}

func TestPullContextCancelled(t *testing.T) {
	reg := newFakeRegistry(t)
	p := reg.push("ctx", "1", fakeImage{layers: twoLayers(t)})
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	s := testStore(t, "", newFakeLayers())
	if _, err := s.Pull(ctx, p.ref, PullOptions{}); !errors.Is(err, context.Canceled) {
		t.Errorf("want context.Canceled, got %v", err)
	}
}

func TestPullConcurrentSameImage(t *testing.T) {
	reg := newFakeRegistry(t)
	p := reg.push("race", "1", fakeImage{layers: twoLayers(t)})
	root := t.TempDir()
	var wg sync.WaitGroup
	errs := make([]error, 4)
	for i := range errs {
		wg.Go(func() {
			// Separate stores and layer stores: like separate processes.
			_, errs[i] = testStore(t, root, newFakeLayers()).Pull(context.Background(), p.ref, PullOptions{})
		})
	}
	wg.Wait()
	for i, err := range errs {
		if err != nil {
			t.Errorf("pull %d: %v", i, err)
		}
	}
	img, err := testStore(t, root, nil).Get(p.ref)
	if err != nil || img.ManifestDigest != p.digest {
		t.Errorf("Get = %+v, %v", img, err)
	}
	checkNoTempFiles(t, root)
}

func TestGetAndList(t *testing.T) {
	reg := newFakeRegistry(t)
	s := testStore(t, "", newFakeLayers())
	if list, err := s.List(); err != nil || len(list) != 0 {
		t.Fatalf("empty store: List = %v, %v", list, err)
	}
	if _, err := s.Get("alpine"); !errors.Is(err, ErrNotFound) || !strings.Contains(err.Error(), "alpine:latest") {
		t.Fatalf("Get(alpine) = %v, want ErrNotFound", err)
	}
	b := reg.push("zeta/b", "2", fakeImage{layers: twoLayers(t)})
	a1 := reg.push("alpha", "v1", fakeImage{layers: twoLayers(t)[:1]})
	pullOK(t, s, b.ref, PullOptions{})
	pullOK(t, s, a1.ref, PullOptions{})
	a2 := reg.push("alpha", "v0", fakeImage{layers: twoLayers(t)[1:]})
	pullOK(t, s, a2.ref, PullOptions{})
	// latest points at the same image as v1.
	reg.setManifest("alpha", "latest", reg.manifestOf("alpha", "v1"))
	pullOK(t, s, reg.host+"/alpha", PullOptions{})

	list, err := s.List()
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, img := range list {
		got = append(got, img.Repository+":"+img.Tag+"="+img.ManifestDigest)
	}
	want := []string{
		reg.host + "/alpha:latest=" + a1.digest,
		reg.host + "/alpha:v0=" + a2.digest,
		reg.host + "/alpha:v1=" + a1.digest,
		reg.host + "/zeta/b:2=" + b.digest,
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("List =\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	for _, img := range list {
		if len(img.DiffIDs) == 0 || img.ConfigDigest == "" || img.Created.IsZero() {
			t.Errorf("incomplete listed image %+v", img)
		}
	}

	img, err := s.Get(reg.host + "/alpha:v0")
	if err != nil || img.ManifestDigest != a2.digest || img.Tag != "v0" {
		t.Errorf("Get(alpha:v0) = %+v, %v", img, err)
	}
	if _, err := s.Get(reg.host + "/alpha:v9"); !errors.Is(err, ErrNotFound) {
		t.Errorf("Get(alpha:v9) = %v, want ErrNotFound", err)
	}
	if _, err := s.Get("UPPER"); err == nil || errors.Is(err, ErrNotFound) {
		t.Errorf("Get(UPPER) = %v, want a reference error", err)
	}
	// Temporary files are not listed.
	os.WriteFile(filepath.Join(s.root, "images", reg.host, "alpha", ".tmp-123"), []byte("x"), 0o600)
	if list2, _ := s.List(); len(list2) != len(list) {
		t.Errorf("a temporary file was listed: %+v", list2)
	}
}

// TestPullRealStorage pulls into a real storage.Store when its extraction
// is implemented (it is developed alongside this package).
func TestPullRealStorage(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("storage extracts layers on Linux only")
	}
	root := t.TempDir()
	st := storage.New(root)
	probe := makeTar(t, map[string]string{"hello": "world"})
	if err := st.ExtractLayer(digestOf(probe), bytes.NewReader(probe)); err != nil {
		if strings.Contains(err.Error(), "not implemented") {
			t.Skipf("storage.ExtractLayer: %v", err)
		}
		t.Fatalf("storage.ExtractLayer: %v", err)
	}
	reg := newFakeRegistry(t)
	p := reg.push("real", "1", fakeImage{layers: twoLayers(t)})
	s := NewStore(root, st)
	s.client = &http.Client{Timeout: 30 * time.Second}
	img, _ := pullOK(t, s, p.ref, PullOptions{})
	for _, d := range img.DiffIDs {
		if !st.HasLayer(d) {
			t.Errorf("layer %s not extracted", d)
		}
	}
	if b, err := os.ReadFile(filepath.Join(st.LayerPath(img.DiffIDs[1]), "app", "run")); err != nil || string(b) != "run" {
		t.Errorf("extracted file: %q, %v", b, err)
	}
	_, lines := pullOK(t, s, p.ref, PullOptions{})
	if lines[len(lines)-1] != "Status: Image is up to date for "+reg.host+"/real:1" {
		t.Errorf("second pull: %q", lines)
	}
}

// setStatus makes every manifest request answer status with body (0: normal).
func setStatus(reg *fakeRegistry, status int, body string) {
	reg.set(func(r *fakeRegistry) { r.status, r.statusBody = status, body })
}

// checkNothingRecorded fails if any tag or record exists.
func checkNothingRecorded(t *testing.T, s *Store) {
	t.Helper()
	list, err := s.List()
	if err != nil || len(list) != 0 {
		t.Errorf("images recorded after a failed pull: %+v, %v", list, err)
	}
	filepath.WalkDir(s.imagesDir(), func(p string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			t.Errorf("file left in images/: %s", p)
		}
		return nil
	})
}

// checkNoTempFiles fails if a temporary or partial file is left under root.
func checkNoTempFiles(t *testing.T, root string) {
	t.Helper()
	filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err == nil && (strings.Contains(d.Name(), ".partial-") || strings.HasPrefix(d.Name(), ".tmp-")) {
			t.Errorf("temporary file left: %s", p)
		}
		return nil
	})
}

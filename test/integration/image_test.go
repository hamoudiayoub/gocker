//go:build integration && linux

package integration

// Phase 3 image tests: `gocker pull` and `gocker images` against the
// in-memory test registry (registry_test.go), Docker Hub only with
// GOCKER_IT_HUB=1. Pull prints Docker-like progress on stdout, then the
// Status line, then the full reference.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"os/exec"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

var imgIDRe = regexp.MustCompile(`^[0-9a-f]{12}$`)

// imgSetup returns a fresh env and a test registry.
func imgSetup(t *testing.T) (*env, *itRegistry) {
	t.Helper()
	return newEnv(t), startRegistry(t)
}

// imgPull runs `gocker pull ref`, requires exit 0 and checks the end of the
// output: "Digest: sha256:...", the status line, then the full reference.
// It returns the stdout lines.
func imgPull(e *env, ref, status, full string) []string {
	e.t.Helper()
	r := e.mustRun("pull", ref)
	ls := lines(r.stdout)
	n := len(ls)
	if n < 3 || ls[n-1] != full || ls[n-2] != status || !strings.HasPrefix(ls[n-3], "Digest: sha256:") {
		e.t.Fatalf("pull %s: want ...\"Digest: sha256:...\", %q, %q at the end of stdout\n%s", ref, status, full, r)
	}
	return ls
}

func imgDownloaded(full string) string { return "Status: Downloaded newer image for " + full }
func imgUpToDate(full string) string   { return "Status: Image is up to date for " + full }

// imgRunProbe runs `gocker run --rm ref /probe pid` and requires PID 1.
func imgRunProbe(e *env, ref string) {
	e.t.Helper()
	r := e.gocker("", "run", "--rm", ref, "/probe", "pid")
	if r.code != 0 || strings.TrimSpace(r.stdout) != "1" {
		e.t.Fatalf("run %s /probe pid: want exit 0 and PID 1\n%s", ref, r)
	}
}

// imgLayerDigest is the digest of the gzip blob the test registry serves
// for a layer made of files (tar and gzip output are deterministic).
func imgLayerDigest(t *testing.T, files []itFile) string {
	t.Helper()
	raw, err := buildTar(files)
	if err != nil {
		t.Fatal(err)
	}
	return digestOf(gzipBytes(raw))
}

// imgResolve asks the registry for name:ref like gocker does on this
// machine and returns the top manifest digest and the config digest of the
// linux/<GOARCH> image. Manifest requests are not counted as blob GETs.
func imgResolve(t *testing.T, reg *itRegistry, name, ref string) (digest, config string) {
	t.Helper()
	get := func(ref string) ([]byte, string) {
		resp, err := http.Get(reg.srv.URL + "/v2/" + name + "/manifests/" + ref)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, err := io.ReadAll(resp.Body)
		if err != nil || resp.StatusCode != http.StatusOK {
			t.Fatalf("manifest %s:%s: HTTP %d %v", name, ref, resp.StatusCode, err)
		}
		return b, resp.Header.Get("Docker-Content-Digest")
	}
	var doc struct {
		Manifests []struct {
			Digest   string            `json:"digest"`
			Platform map[string]string `json:"platform"`
		} `json:"manifests"`
		Config struct{ Digest string } `json:"config"`
	}
	body, digest := get(ref)
	if err := json.Unmarshal(body, &doc); err != nil {
		t.Fatal(err)
	}
	for _, m := range doc.Manifests {
		if m.Platform["os"] == "linux" && m.Platform["architecture"] == runtime.GOARCH {
			b, _ := get(m.Digest)
			if err := json.Unmarshal(b, &doc); err != nil {
				t.Fatal(err)
			}
			break
		}
	}
	if doc.Config.Digest == "" {
		t.Fatalf("manifest %s:%s: no config for linux/%s", name, ref, runtime.GOARCH)
	}
	return digest, doc.Config.Digest
}

// imgRow is one row of `gocker images`.
type imgRow struct{ repo, tag, id string }

// imgImages runs `gocker images` and parses it, checking the header.
func imgImages(e *env) []imgRow {
	e.t.Helper()
	r := e.mustRun("images")
	ls := lines(r.stdout)
	if len(ls) == 0 || strings.Join(strings.Fields(ls[0]), " ") != "REPOSITORY TAG IMAGE ID CREATED SIZE" {
		e.t.Fatalf("images: want the header REPOSITORY TAG IMAGE ID CREATED SIZE\n%s", r)
	}
	var rows []imgRow
	for _, l := range ls[1:] {
		f := strings.Fields(l)
		if len(f) < 5 || !imgIDRe.MatchString(f[2]) {
			e.t.Fatalf("images: malformed row %q (want a 12-hex IMAGE ID in the 3rd column)\n%s", l, r)
		}
		rows = append(rows, imgRow{f[0], f[1], f[2]})
	}
	return rows
}

// imgGocker runs gocker like env.gocker but with its own timeout and
// without failing the test, so it can run on several goroutines.
func imgGocker(e *env, timeout time.Duration, args ...string) (result, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, gockerBin, args...)
	cmd.Env = append(hostEnv(), "GOCKER_ROOT="+e.root, hostOnlyVar+"=1")
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	cmd.WaitDelay = 5 * time.Second
	err := cmd.Run()
	r := result{args: args, stdout: stdout.String(), stderr: stderr.String()}
	var exitErr *exec.ExitError
	switch {
	case ctx.Err() != nil:
		return r, ctx.Err()
	case errors.As(err, &exitErr):
		r.code = exitErr.ExitCode()
	case err != nil:
		return r, err
	}
	return r, nil
}

func TestImagePullOCI(t *testing.T) {
	e, reg := imgSetup(t)
	ref := reg.push("img/oci", "1", itImage{Layers: [][]itFile{probeLayer()}})
	ls := imgPull(e, ref, imgDownloaded(ref), ref)
	if ls[0] != "1: Pulling from img/oci" {
		t.Errorf("first progress line %q, want %q", ls[0], "1: Pulling from img/oci")
	}
	short := strings.TrimPrefix(imgLayerDigest(t, probeLayer()), "sha256:")[:12]
	if !strings.Contains(strings.Join(ls, "\n"), short+": Pull complete") {
		t.Errorf("no %q line in %q", short+": Pull complete", ls)
	}
	imgRunProbe(e, ref)
}

func TestImagePullDockerMediaTypes(t *testing.T) {
	e, reg := imgSetup(t)
	ref := reg.push("img/docker", "v2", itImage{Layers: [][]itFile{probeLayer()}, Docker: true})
	imgPull(e, ref, imgDownloaded(ref), ref)
	imgRunProbe(e, ref)
}

func TestImagePullIndexPicksPlatform(t *testing.T) {
	e, reg := imgSetup(t)
	for _, docker := range []bool{false, true} {
		name := "img/index-oci"
		if docker {
			name = "img/index-docker"
		}
		// The index's first entry is another architecture whose manifest
		// the registry does not have: picking it fails the pull.
		ref := reg.push(name, "multi", itImage{Layers: [][]itFile{probeLayer()}, Docker: docker, Index: true})
		ls := imgPull(e, ref, imgDownloaded(ref), ref)
		digest, _ := imgResolve(t, reg, name, "multi")
		if ls[len(ls)-3] != "Digest: "+digest {
			t.Errorf("%s: %q, want the index digest %s", name, ls[len(ls)-3], digest)
		}
		imgRunProbe(e, ref)
	}
}

func TestImagePullTwiceIsUpToDate(t *testing.T) {
	e, reg := imgSetup(t)
	ref := reg.push("img/again", "1", itImage{Layers: [][]itFile{probeLayer(), {{Name: "etc/x", Body: "x"}}}})
	imgPull(e, ref, imgDownloaded(ref), ref)
	gets := reg.totalBlobGets()
	if gets != 3 { // config + 2 layers
		t.Errorf("first pull: %d blob downloads, want 3", gets)
	}
	ls := imgPull(e, ref, imgUpToDate(ref), ref)
	if n := reg.totalBlobGets(); n != gets {
		t.Errorf("second pull downloaded %d blobs, want none", n-gets)
	}
	if c := strings.Count(strings.Join(ls, "\n"), ": Already exists"); c != 2 {
		t.Errorf("second pull: %d \"Already exists\" lines, want 2\n%s", c, strings.Join(ls, "\n"))
	}
}

func TestImageSharedLayerDownloadedOnce(t *testing.T) {
	e, reg := imgSetup(t)
	refA := reg.push("img/a", "1", itImage{Layers: [][]itFile{probeLayer(), {{Name: "a", Body: "a"}}}})
	refB := reg.push("img/b", "1", itImage{Layers: [][]itFile{probeLayer(), {{Name: "b", Body: "b"}}}})
	shared := imgLayerDigest(t, probeLayer())
	imgPull(e, refA, imgDownloaded(refA), refA)
	ls := imgPull(e, refB, imgDownloaded(refB), refB)
	if n := reg.blobGetCount(shared); n != 1 {
		t.Errorf("shared layer downloaded %d times, want 1", n)
	}
	want := strings.TrimPrefix(shared, "sha256:")[:12] + ": Already exists"
	if !strings.Contains(strings.Join(ls, "\n"), want) {
		t.Errorf("second image: no %q line in %q", want, ls)
	}
	imgRunProbe(e, refB)
}

func TestImagePullUnknownTag(t *testing.T) {
	e, reg := imgSetup(t)
	reg.push("img/known", "1", itImage{Layers: [][]itFile{probeLayer()}})
	ref := reg.host + "/img/known:nope"
	r := e.gocker("", "pull", ref)
	if r.code == 0 || !strings.Contains(r.stderr, "not found") || !strings.Contains(r.stderr, "manifest unknown") ||
		!strings.Contains(r.stderr, "img/known:nope") {
		t.Errorf("want a non-zero exit and a \"manifest ... not found: manifest unknown\" error naming the reference\n%s", r)
	}
	if strings.Contains(r.stdout, "Status:") {
		t.Errorf("a failed pull printed a status line\n%s", r)
	}
	if rows := imgImages(e); len(rows) != 0 {
		t.Errorf("images after a failed pull: %v", rows)
	}
	if reg.totalBlobGets() != 0 {
		t.Errorf("%d blobs downloaded for an unknown tag", reg.totalBlobGets())
	}
}

func TestImageImagesLists(t *testing.T) {
	e, reg := imgSetup(t)
	if rows := imgImages(e); len(rows) != 0 {
		t.Fatalf("images on an empty store: %v", rows)
	}
	refB := reg.push("img/zeta", "2", itImage{Layers: [][]itFile{probeLayer()}, Config: itConfig{Cmd: []string{"/probe"}}})
	refA := reg.push("img/alpha", "1", itImage{Layers: [][]itFile{probeLayer()}})
	imgPull(e, refB, imgDownloaded(refB), refB)
	imgPull(e, refA, imgDownloaded(refA), refA)
	_, cfgA := imgResolve(t, reg, "img/alpha", "1")
	_, cfgB := imgResolve(t, reg, "img/zeta", "2")
	want := []imgRow{
		{reg.host + "/img/alpha", "1", strings.TrimPrefix(cfgA, "sha256:")[:12]},
		{reg.host + "/img/zeta", "2", strings.TrimPrefix(cfgB, "sha256:")[:12]},
	}
	rows := imgImages(e)
	if len(rows) != len(want) {
		t.Fatalf("images: got %v, want %v", rows, want)
	}
	for _, w := range want {
		if !slices.Contains(rows, w) {
			t.Errorf("images: no row %v in %v", w, rows)
		}
	}
}

func TestImagePullByDigest(t *testing.T) {
	e, reg := imgSetup(t)
	reg.push("img/pinned", "1", itImage{Layers: [][]itFile{probeLayer()}, Index: true})
	digest, _ := imgResolve(t, reg, "img/pinned", "1")
	ref := reg.host + "/img/pinned@" + digest
	ls := imgPull(e, ref, imgDownloaded(ref), ref)
	if ls[0] != digest+": Pulling from img/pinned" || ls[len(ls)-3] != "Digest: "+digest {
		t.Errorf("progress %q", ls)
	}
	imgRunProbe(e, ref)
	imgPull(e, ref, imgUpToDate(ref), ref)
	// The digest pull recorded no tag: :1 is not stored. (How an untagged
	// image is shown is the CLI's choice, so only the tag column is read.)
	r := e.mustRun("images")
	for _, l := range lines(r.stdout)[1:] {
		if f := strings.Fields(l); len(f) > 1 && f[1] == "1" {
			t.Errorf("a digest pull recorded the tag: %q\n%s", l, r)
		}
	}
}

// TestImageConcurrentPulls runs two gocker processes pulling the same
// image at the same time: both must succeed.
func TestImageConcurrentPulls(t *testing.T) {
	e, reg := imgSetup(t)
	var layers [][]itFile
	layers = append(layers, probeLayer())
	for i := range 5 {
		layers = append(layers, []itFile{{Name: "f" + strings.Repeat("x", i), Body: strings.Repeat("data", 1000*(i+1))}})
	}
	ref := reg.push("img/race", "1", itImage{Layers: layers})
	var wg sync.WaitGroup
	results := make([]result, 3)
	errs := make([]error, 3)
	for i := range results {
		wg.Go(func() { results[i], errs[i] = imgGocker(e, commandTimeout, "pull", ref) })
	}
	wg.Wait()
	for i, r := range results {
		if errs[i] != nil || r.code != 0 {
			t.Errorf("concurrent pull %d: %v\n%s", i, errs[i], r)
		}
	}
	imgPull(e, ref, imgUpToDate(ref), ref)
	imgRunProbe(e, ref)
}

// TestImageDockerHub pulls a real image. It needs Internet access: set
// GOCKER_IT_HUB=1.
func TestImageDockerHub(t *testing.T) {
	if os.Getenv("GOCKER_IT_HUB") != "1" {
		t.Skip("Docker Hub test: set GOCKER_IT_HUB=1 (needs Internet access)")
	}
	e := newEnv(t)
	r, err := imgGocker(e, 10*time.Minute, "pull", "alpine:3.20")
	if err != nil || r.code != 0 {
		t.Fatalf("pull alpine:3.20: %v\n%s", err, r)
	}
	ls := lines(r.stdout)
	if n := len(ls); n < 3 || ls[0] != "3.20: Pulling from library/alpine" || ls[n-2] != imgDownloaded("alpine:3.20") ||
		ls[n-1] != "docker.io/library/alpine:3.20" {
		t.Errorf("unexpected pull output\n%s", r)
	}
	rows := imgImages(e)
	if len(rows) != 1 || (rows[0].repo != "alpine" && rows[0].repo != "docker.io/library/alpine") || rows[0].tag != "3.20" {
		t.Errorf("images: got %v, want one alpine 3.20 row", rows)
	}
	r, err = imgGocker(e, 2*time.Minute, "pull", "alpine:3.20")
	if err != nil || r.code != 0 || !strings.Contains(r.stdout, imgUpToDate("alpine:3.20")) {
		t.Errorf("second pull: want up to date (%v)\n%s", err, r)
	}
}

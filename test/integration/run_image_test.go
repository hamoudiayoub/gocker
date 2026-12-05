//go:build integration && linux

package integration

import (
	"archive/tar"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"
)

// Phase 3 CLI: pull, run IMAGE (Entrypoint, Cmd, Env, WorkingDir, User,
// StopSignal from the image config; --entrypoint, -e, -w, -u), auto-pull,
// ps IMAGE, rm -f of an image container. Images come from the in-memory
// test registry (registry_test.go); Docker Hub only with GOCKER_IT_HUB=1.

// riWait bounds every wait for a container to change.
const riWait = 20 * time.Second

var riFullIDRe = regexp.MustCompile(`^[0-9a-f]{64}$`)

// riSetup returns a fresh env and a test registry holding one image named
// name:1 made of /probe (and the extra files) with the runtime config cfg.
func riSetup(t *testing.T, name string, cfg itConfig, extra ...itFile) (*env, string) {
	t.Helper()
	e := newEnv(t)
	reg := startRegistry(t)
	layer := append(probeLayer(), extra...)
	return e, reg.push(name, "1", itImage{Layers: [][]itFile{layer}, Config: cfg})
}

// riPull runs `gocker pull ref`, which must print the full reference last.
func riPull(e *env, ref string) {
	e.t.Helper()
	r := e.mustRun("pull", ref)
	if ls := lines(r.stdout); len(ls) == 0 || ls[len(ls)-1] != ref {
		e.t.Fatalf("pull: want the full reference %q as the last line of stdout\n%s", ref, r)
	}
}

// riRun runs `gocker run <args...>` and requires exit 0 and nothing on stderr.
func riRun(e *env, args ...string) result {
	e.t.Helper()
	r := e.gocker("", append([]string{"run"}, args...)...)
	if r.code != 0 || r.stderr != "" {
		e.t.Fatalf("want exit 0 and an empty stderr\n%s", r)
	}
	return r
}

// riDetach runs `gocker run -d <args...>`, checks that it printed only the
// full ID on stdout, and removes the container (rm -f) when the test ends.
func riDetach(e *env, args ...string) string {
	e.t.Helper()
	r := e.gocker("", append([]string{"run", "-d"}, args...)...)
	if r.code != 0 {
		e.t.Fatalf("run -d: want exit 0\n%s", r)
	}
	id := strings.TrimSuffix(r.stdout, "\n")
	if !riFullIDRe.MatchString(id) || r.stdout != id+"\n" {
		e.t.Fatalf("run -d: want the full 64-hex ID alone on stdout\n%s", r)
	}
	e.t.Cleanup(func() { e.gocker("", "rm", "-f", id) })
	return id
}

// riWaitLog polls `gocker logs id` until its stdout contains want.
func riWaitLog(e *env, id, want string) string {
	e.t.Helper()
	deadline := time.Now().Add(riWait)
	for {
		r := e.mustRun("logs", id)
		if strings.Contains(r.stdout, want) {
			return r.stdout
		}
		if time.Now().After(deadline) {
			e.t.Fatalf("logs %s: no %q after %v\n%s", id, want, riWait, r)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// riState is the part of `gocker inspect` the tests read.
type riState struct {
	Config struct {
		Image       string   `json:"image"`
		ImageDigest string   `json:"imageDigest"`
		DiffIDs     []string `json:"diffIds"`
		RootfsDir   string   `json:"rootfsDir"`
		StopSignal  string   `json:"stopSignal"`
	} `json:"Config"`
	State struct {
		Status   string `json:"status"`
		ExitCode *int   `json:"exitCode"`
	} `json:"State"`
}

func riInspect(e *env, ref string) riState {
	e.t.Helper()
	r := e.mustRun("inspect", ref)
	var list []riState
	if err := json.Unmarshal([]byte(r.stdout), &list); err != nil || len(list) != 1 {
		e.t.Fatalf("inspect %s: want a JSON array of one element (%v)\n%s", ref, err, r)
	}
	return list[0]
}

// riMerged is the overlay mount point of container id (paths.ContainerMerged).
func riMerged(e *env, id string) string { return filepath.Join(e.root, "containers", id, "merged") }

func TestRunImageEntrypointAndCmd(t *testing.T) {
	e, ref := riSetup(t, "ri/pid", itConfig{Entrypoint: []string{"/probe"}, Cmd: []string{"pid"}})
	riPull(e, ref)
	if r := riRun(e, ref); r.stdout != "1\n" {
		t.Errorf("Entrypoint /probe + Cmd pid: want 1\n%s", r)
	}
	// A command replaces the image Cmd, after the entrypoint.
	r := riRun(e, ref, "hostname")
	if ls := lines(r.stdout); len(ls) != 1 || !shortIDRe.MatchString(ls[0]) {
		t.Errorf("run <ref> hostname: want the short ID\n%s", r)
	}
	// The config records the image as typed, its digest and its layers.
	ids := e.psIDs(true)
	if len(ids) != 2 {
		t.Fatalf("ps -a -q: want 2 containers, got %q", ids)
	}
	c := riInspect(e, ids[0])
	if c.Config.Image != ref || !strings.HasPrefix(c.Config.ImageDigest, "sha256:") ||
		len(c.Config.DiffIDs) != 1 || c.Config.RootfsDir != "" {
		t.Errorf("config = %+v, want image %s with its digest and 1 layer", c.Config, ref)
	}
}

func TestRunImageEnv(t *testing.T) {
	e, ref := riSetup(t, "ri/env", itConfig{
		Entrypoint: []string{"/probe"},
		Cmd:        []string{"pid"},
		Env:        []string{"PATH=/img/bin:/bin", "IMG_VAR=from-image", "SHARED=image"},
	})
	riPull(e, ref)
	got := lines(riRun(e, ref, "env").stdout) // CMD override: env instead of pid
	for _, kv := range []string{"PATH=/img/bin:/bin", "IMG_VAR=from-image", "SHARED=image"} {
		if !slices.Contains(got, kv) {
			t.Errorf("%q missing from the environment %q", kv, got)
		}
	}
	got = lines(riRun(e, "-e", "SHARED=flag", "-e", "NEW=1", ref, "env").stdout)
	for _, kv := range []string{"IMG_VAR=from-image", "SHARED=flag", "NEW=1"} {
		if !slices.Contains(got, kv) {
			t.Errorf("-e: %q missing from the environment %q", kv, got)
		}
	}
	if slices.Contains(got, "SHARED=image") {
		t.Errorf("-e SHARED=flag did not override the image value: %q", got)
	}
	for _, kv := range got {
		if strings.HasPrefix(kv, hostOnlyVar+"=") || strings.HasPrefix(kv, "GOCKER_ROOT=") || strings.HasPrefix(kv, "_GOCKER") {
			t.Errorf("host/runtime variable leaked into the container: %q", kv)
		}
	}
}

func TestRunImageEntrypointOverride(t *testing.T) {
	e, ref := riSetup(t, "ri/entry", itConfig{Entrypoint: []string{"/not-there"}, Cmd: []string{"pid"}})
	riPull(e, ref)
	if r := riRun(e, "--entrypoint", "/probe", ref, "hostname"); len(lines(r.stdout)) != 1 {
		t.Errorf("--entrypoint /probe <ref> hostname: want one line\n%s", r)
	}
	// --entrypoint drops the image Cmd: /probe alone prints its usage.
	r := e.gocker("", "run", "--entrypoint", "/probe", ref)
	if r.code != 1 || !strings.Contains(r.stderr, "usage: probe") {
		t.Errorf("--entrypoint without a command: want the probe usage and exit 1 (image Cmd dropped)\n%s", r)
	}
	// Without the override, the image entrypoint does not exist.
	if r := e.gocker("", "run", ref); r.code != 127 {
		t.Errorf("image entrypoint /not-there: want exit 127\n%s", r)
	}
}

func TestRunImageWorkingDir(t *testing.T) {
	e, ref := riSetup(t, "ri/wd", itConfig{Entrypoint: []string{"/probe"}, Cmd: []string{"pwd"}, WorkingDir: "/work/dir"},
		itFile{Name: "work/", Type: tar.TypeDir}, itFile{Name: "work/dir/", Type: tar.TypeDir})
	riPull(e, ref)
	if r := riRun(e, ref); r.stdout != "/work/dir\n" {
		t.Errorf("image WorkingDir: want /work/dir\n%s", r)
	}
	if r := riRun(e, "-w", "/dev", ref); r.stdout != "/dev\n" {
		t.Errorf("-w /dev: want /dev\n%s", r)
	}
}

func TestRunImageUser(t *testing.T) {
	e, ref := riSetup(t, "ri/user", itConfig{Entrypoint: []string{"/probe"}, Cmd: []string{"id"}, User: "1000:1000"})
	riPull(e, ref)
	if r := riRun(e, ref); !strings.HasPrefix(r.stdout, "uid=1000 gid=1000 ") {
		t.Errorf("image User 1000:1000: want uid=1000 gid=1000\n%s", r)
	}
	if r := riRun(e, "-u", "0:0", ref); !strings.HasPrefix(r.stdout, "uid=0 gid=0 ") {
		t.Errorf("-u 0:0: want uid=0 gid=0\n%s", r)
	}
}

func TestRunImageAutoPull(t *testing.T) {
	e, ref := riSetup(t, "ri/auto", itConfig{Entrypoint: []string{"/probe"}, Cmd: []string{"pid"}})
	r := e.gocker("", "run", ref)
	if r.code != 0 || r.stdout != "1\n" {
		t.Fatalf("first run: want exit 0 and only the container output on stdout\n%s", r)
	}
	if !strings.Contains(r.stderr, "Unable to find image '"+ref+"' locally") {
		t.Errorf("first run: want \"Unable to find image\" on stderr\n%s", r)
	}
	// Stored now: no pull.
	if r := riRun(e, ref); r.stdout != "1\n" {
		t.Errorf("second run: want 1\n%s", r)
	}
	images := e.mustRun("images")
	if ls := lines(images.stdout); len(ls) != 2 || !strings.HasPrefix(ls[1], strings.TrimSuffix(ref, ":1")+" ") ||
		!strings.Contains(ls[1], " 1 ") {
		t.Errorf("images: want the header and %s with tag 1\n%s", ref, images)
	}

	// Detached: stdout carries only the ID, the pull goes to stderr.
	e2, ref2 := riSetup(t, "ri/auto-d", itConfig{Entrypoint: []string{"/probe"}, Cmd: []string{"pid"}})
	r = e2.gocker("", "run", "-d", ref2)
	if id := strings.TrimSuffix(r.stdout, "\n"); r.code != 0 || !riFullIDRe.MatchString(id) || r.stdout != id+"\n" ||
		!strings.Contains(r.stderr, "Unable to find image") {
		t.Fatalf("run -d with a pull: want the ID alone on stdout and the pull on stderr\n%s", r)
	}
	id := strings.TrimSpace(r.stdout)
	t.Cleanup(func() { e2.gocker("", "rm", "-f", id) })
	riWaitLog(e2, id, "1")
}

func TestRunImagePullFailure(t *testing.T) {
	e, ref := riSetup(t, "ri/exists", itConfig{Cmd: []string{"/probe", "pid"}})
	missing := strings.Replace(ref, "ri/exists", "ri/missing", 1)
	r := e.gocker("", "run", missing)
	if r.code != 125 || r.stdout != "" || !strings.Contains(r.stderr, "Unable to find image") {
		t.Errorf("run of a missing image: want exit 125 and the error on stderr\n%s", r)
	}
	if r := e.gocker("", "pull", missing); r.code != 1 || !strings.HasPrefix(r.stderr, "gocker: ") {
		t.Errorf("pull of a missing image: want exit 1 and the error\n%s", r)
	}
	if ids := e.psIDs(true); len(ids) != 0 {
		t.Errorf("containers created by a failed run: %q", ids)
	}
}

func TestRunImagePsShowsImage(t *testing.T) {
	e, ref := riSetup(t, "ri/ps", itConfig{Entrypoint: []string{"/probe"}, Cmd: []string{"sleep", "30"}})
	riPull(e, ref)
	id := riDetach(e, "--name", "ri_ps", ref)
	ps := e.mustRun("ps")
	var row string
	for _, l := range lines(ps.stdout) {
		if strings.HasPrefix(l, id[:12]+" ") {
			row = l
		}
	}
	if fields := strings.Fields(row); len(fields) < 2 || fields[1] != ref || !strings.HasSuffix(row, "ri_ps") {
		t.Errorf("ps: want a row for %s with IMAGE %s\n%s", id[:12], ref, ps)
	}
}

func TestRunImageRmForce(t *testing.T) {
	e, ref := riSetup(t, "ri/rm", itConfig{Entrypoint: []string{"/probe"}, Cmd: []string{"sleep", "30"}})
	riPull(e, ref)
	id := riDetach(e, ref)
	dir := filepath.Join(e.root, "containers", id)
	// The root filesystem is an overlay mounted on the host while it runs.
	if mounts, err := mountsReferencing(riMerged(e, id)); err != nil || len(mounts) == 0 {
		t.Errorf("no overlay mounted on %s while the container runs (%v)", riMerged(e, id), err)
	}
	// Stopped: unmounted, but the directory (and writable layer) stays.
	e.mustRun("stop", "-t", "0", id)
	if st := riInspect(e, id); st.State.Status != "stopped" {
		t.Fatalf("after stop: status %q", st.State.Status)
	}
	if mounts, _ := mountsReferencing(riMerged(e, id)); len(mounts) != 0 {
		t.Errorf("overlay still mounted after stop:\n%s", strings.Join(mounts, "\n"))
	}
	if _, err := os.Stat(dir); err != nil {
		t.Errorf("a stopped container keeps its directory: %v", err)
	}

	id2 := riDetach(e, ref)
	if r := e.mustRun("rm", "-f", id, id2); r.stdout != id+"\n"+id2+"\n" {
		t.Errorf("rm -f: want both references echoed\n%s", r)
	}
	for _, cid := range []string{id, id2} {
		if _, err := os.Stat(filepath.Join(e.root, "containers", cid)); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("containers/%s still exists after rm -f (%v)", cid[:12], err)
		}
	}
	if mounts, err := mountsReferencing(e.root); err != nil || len(mounts) != 0 {
		t.Errorf("mounts left under GOCKER_ROOT after rm -f (%v):\n%s", err, strings.Join(mounts, "\n"))
	}
	e.checkContainersDirEmpty()

	// --rm in the foreground removes everything too.
	riRun(e, "--rm", ref, "pid")
	e.checkContainersDirEmpty()
	if mounts, _ := mountsReferencing(e.root); len(mounts) != 0 {
		t.Errorf("mounts left under GOCKER_ROOT after run --rm:\n%s", strings.Join(mounts, "\n"))
	}
}

func TestRunImageStopSignal(t *testing.T) {
	e, ref := riSetup(t, "ri/stopsig", itConfig{Entrypoint: []string{"/probe"}, Cmd: []string{"trap"}, StopSignal: "SIGINT"})
	riPull(e, ref)
	id := riDetach(e, ref)
	if st := riInspect(e, id); st.Config.StopSignal != "SIGINT" {
		t.Errorf("config stopSignal = %q, want SIGINT", st.Config.StopSignal)
	}
	// PID 1 only gets the signal once its handler is installed: wait for "ready".
	riWaitLog(e, id, "ready")
	start := time.Now()
	e.mustRun("stop", id)
	if d := time.Since(start); d > 5*time.Second {
		t.Errorf("stop took %v for a container that handles its stop signal", d)
	}
	if out := riWaitLog(e, id, "got "); !strings.Contains(out, "got SIGINT") {
		t.Errorf("logs = %q, want got SIGINT (the image StopSignal)", out)
	}
	if st := riInspect(e, id); st.State.Status != "stopped" || st.State.ExitCode == nil || *st.State.ExitCode != 0 {
		t.Errorf("state = %+v, want stopped with exit 0", st.State)
	}
}

// riGockerLong runs gocker like env.gocker, with a longer timeout (Docker
// Hub pulls).
func riGockerLong(e *env, timeout time.Duration, args ...string) result {
	e.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, gockerBin, args...)
	cmd.Env = append(hostEnv(), "GOCKER_ROOT="+e.root)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	cmd.WaitDelay = 5 * time.Second
	err := cmd.Run()
	r := result{args: args, stdout: stdout.String(), stderr: stderr.String()}
	var exitErr *exec.ExitError
	switch {
	case ctx.Err() != nil:
		e.t.Fatalf("timed out after %v\n%s", timeout, r)
	case err == nil:
	case errors.As(err, &exitErr):
		r.code = exitErr.ExitCode()
	default:
		e.t.Fatalf("gocker %s: %v", strings.Join(args, " "), err)
	}
	e.t.Logf("%s", r)
	return r
}

// TestRunImageDockerHub is the phase 3 demo on real images. It needs
// Internet access: set GOCKER_IT_HUB=1.
func TestRunImageDockerHub(t *testing.T) {
	if os.Getenv("GOCKER_IT_HUB") != "1" {
		t.Skip("Docker Hub demo: set GOCKER_IT_HUB=1 (needs Internet access)")
	}
	e := newEnv(t)
	for _, tc := range []struct {
		image  string
		cmd    []string
		output string // expected in stdout+stderr
	}{
		{"alpine:3.20", []string{"cat", "/etc/alpine-release"}, "3.20."},
		{"busybox", []string{"echo", "hi"}, "hi"},
		{"python:3.12-slim", []string{"python", "-c", "print(1)"}, "1"},
		{"redis:7-alpine", []string{"redis-server", "--version"}, "Redis server v=7."},
		{"nginx:alpine", []string{"nginx", "-v"}, "nginx version: nginx/"},
		// Phase 6 compatibility matrix: a glibc distribution and a database.
		{"debian:bookworm-slim", []string{"cat", "/etc/debian_version"}, "12."},
		{"postgres:16-alpine", []string{"postgres", "--version"}, "postgres (PostgreSQL) 16"},
	} {
		t.Run(tc.image, func(t *testing.T) {
			se := &env{t: t, rootfs: e.rootfs, root: e.root} // same state, subtest's t
			if r := riGockerLong(se, 10*time.Minute, "pull", tc.image); r.code != 0 {
				t.Fatalf("pull %s: want exit 0\n%s", tc.image, r)
			}
			r := se.gocker("", append([]string{"run", "--rm", tc.image}, tc.cmd...)...)
			if r.code != 0 || !strings.Contains(r.stdout+r.stderr, tc.output) {
				t.Errorf("run %s %s: want exit 0 and %q\n%s", tc.image, strings.Join(tc.cmd, " "), tc.output, r)
			}
		})
	}
	e.checkContainersDirEmpty()
	if r := e.mustRun("images"); len(lines(r.stdout)) != 8 {
		t.Errorf("images: want 7 images\n%s", r)
	}
}

// TestRunNginxServesPublishedPort is the phase 4 demo on a real image:
// nginx in the background, its port 80 published on the host, reached from
// the host through 127.0.0.1, then stopped gracefully with its StopSignal
// (SIGQUIT). Needs Internet access: set GOCKER_IT_HUB=1.
func TestRunNginxServesPublishedPort(t *testing.T) {
	if os.Getenv("GOCKER_IT_HUB") != "1" {
		t.Skip("Docker Hub demo: set GOCKER_IT_HUB=1 (needs Internet access)")
	}
	e := newEnv(t)
	if r := riGockerLong(e, 10*time.Minute, "pull", "nginx:alpine"); r.code != 0 {
		t.Fatalf("pull nginx:alpine: want exit 0\n%s", r)
	}
	id := strings.TrimSpace(e.mustRun("run", "-d", "-p", "18088:80", "nginx:alpine").stdout)
	t.Cleanup(func() { e.gocker("", "rm", "-f", id) })

	var body string
	client := &http.Client{Timeout: 2 * time.Second}
	for deadline := time.Now().Add(20 * time.Second); time.Now().Before(deadline); time.Sleep(200 * time.Millisecond) {
		resp, err := client.Get("http://127.0.0.1:18088/")
		if err != nil {
			continue
		}
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		body = string(b)
		break
	}
	if !strings.Contains(body, "Welcome to nginx") {
		t.Fatalf("GET http://127.0.0.1:18088/ did not reach nginx, body %q\n%s", body, e.gocker("", "logs", id))
	}
	start := time.Now()
	e.mustRun("stop", id)
	if d := time.Since(start); d > 8*time.Second {
		t.Errorf("stop took %v: nginx should stop gracefully on its StopSignal (SIGQUIT)", d)
	}
}

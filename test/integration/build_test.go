//go:build integration && linux

package integration

// Phase 7: `gocker build` from a Dockerfile subset.

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// bdContext writes a build context (Dockerfile and files) in a temp dir.
func bdContext(t *testing.T, dockerfile string, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	files["Dockerfile"] = dockerfile
	for name, body := range files {
		p := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func TestBuildImage(t *testing.T) {
	e := newEnv(t)
	reg := startRegistry(t)
	base := reg.push("build/base", "1", itImage{Layers: [][]itFile{
		probeLayer(), {{Name: "to-delete", Body: "x"}},
	}})
	ctx := bdContext(t, `
FROM `+base+`
ARG GREETING=hi
ENV GREETING=$GREETING APP=/app
WORKDIR $APP
COPY data.txt ./
COPY dir /app/dir
RUN ["/probe", "write", "/app/ran", "yes"]
RUN ["/probe", "rm", "/to-delete"]
LABEL ignored=yes
CMD ["/probe", "cat", "/app/data.txt"]
`, map[string]string{"data.txt": "data", "dir/sub.txt": "sub"})

	r := e.gocker("", "build", "-t", "built:1", "--build-arg", "GREETING=hello", "--network", "none", ctx)
	if r.code != 0 || !strings.Contains(r.stdout, "Successfully tagged built:1") {
		t.Fatalf("build: want exit 0 and the tag\n%s", r)
	}
	if out := e.mustRun("images").stdout; !strings.Contains(out, "built") {
		t.Errorf("images does not list built:1\n%s", out)
	}
	if r := e.mustRun("run", "--rm", "built:1"); r.stdout != "data" {
		t.Errorf("CMD: want the copied file's content %q\n%s", "data", r)
	}
	if r := e.mustRun("run", "--rm", "built:1", "/probe", "ls", "/app"); !strings.Contains(r.stdout, "data.txt\ndir\nran\n") {
		t.Errorf("ls /app: want data.txt, dir and ran\n%s", r)
	}
	if r := e.mustRun("run", "--rm", "built:1", "/probe", "cat", "/app/dir/sub.txt"); r.stdout != "sub" {
		t.Errorf("COPY of a directory copies its contents\n%s", r)
	}
	if r := e.gocker("", "run", "--rm", "built:1", "/probe", "cat", "/to-delete"); r.code == 0 {
		t.Errorf("a file removed by RUN must be gone (whiteout)\n%s", r)
	}
	r = e.mustRun("run", "--rm", "built:1", "/probe", "env")
	if !strings.Contains(r.stdout, "GREETING=hello\n") || !strings.Contains(r.stdout, "APP=/app\n") {
		t.Errorf("ENV with ARG and --build-arg\n%s", r)
	}
	if r := e.mustRun("run", "--rm", "built:1", "/probe", "pwd"); r.stdout != "/app\n" {
		t.Errorf("WORKDIR\n%s", r)
	}
	// The build left no container behind.
	e.checkContainersDirEmpty()

	// Building on top of a built image works too.
	ctx2 := bdContext(t, "FROM built:1\nRUN [\"/probe\", \"write\", \"/app/second\", \"2\"]\n", map[string]string{})
	e.mustRun("build", "-t", "built:2", "--network", "none", ctx2)
	if r := e.mustRun("run", "--rm", "built:2", "/probe", "cat", "/app/second"); r.stdout != "2" {
		t.Errorf("image built FROM a built image\n%s", r)
	}
}

func TestBuildErrors(t *testing.T) {
	e := newEnv(t)
	reg := startRegistry(t)
	base := reg.push("build/base", "1", itImage{Layers: [][]itFile{probeLayer()}})

	failing := bdContext(t, "FROM "+base+"\nRUN [\"/probe\", \"exit\", \"3\"]\n", map[string]string{})
	r := e.gocker("", "build", "-t", "bad:1", "--network", "none", failing)
	if r.code == 0 || !strings.Contains(r.stderr, "non-zero code: 3") {
		t.Errorf("a failing RUN must fail the build with its code\n%s", r)
	}
	if out := e.mustRun("images").stdout; strings.Contains(out, "bad ") {
		t.Errorf("a failed build must not tag an image\n%s", out)
	}
	e.checkContainersDirEmpty()

	escape := bdContext(t, "FROM "+base+"\nCOPY ../../etc/passwd /x\n", map[string]string{})
	// securejoin keeps the path inside the context: the file does not exist there.
	if r := e.gocker("", "build", "-t", "esc:1", escape); r.code == 0 {
		t.Errorf("COPY of a path outside the context must fail\n%s", r)
	}
	if r := e.gocker("", "build", "-t", "x:1", t.TempDir()); r.code == 0 {
		t.Errorf("a context without a Dockerfile must fail\n%s", r)
	}
}

// TestBuildDockerHub builds on a real image with a RUN that needs the
// network. Needs Internet access: set GOCKER_IT_HUB=1.
func TestBuildDockerHub(t *testing.T) {
	if os.Getenv("GOCKER_IT_HUB") != "1" {
		t.Skip("Docker Hub demo: set GOCKER_IT_HUB=1 (needs Internet access)")
	}
	e := newEnv(t)
	ctx := bdContext(t, "FROM alpine:3.20\nRUN apk add --no-cache curl\nCMD [\"curl\", \"--version\"]\n", map[string]string{})
	if r := riGockerLong(e, 10*time.Minute, "build", "-t", "with-curl:1", ctx); r.code != 0 {
		t.Fatalf("build: want exit 0\n%s", r)
	}
	if r := e.mustRun("run", "--rm", "with-curl:1"); !strings.Contains(r.stdout, "curl ") {
		t.Errorf("run of the built image\n%s", r)
	}
}

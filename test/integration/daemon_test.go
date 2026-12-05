//go:build integration && linux

package integration

// Phase 7: `gocker daemon` serves the REST API on a Unix socket.

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// dmClient talks to a daemon started for one test.
type dmClient struct {
	t    *testing.T
	http *http.Client
}

func (c *dmClient) do(method, path string, body any) (int, []byte) {
	c.t.Helper()
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			c.t.Fatal(err)
		}
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, "http://gocker"+path, rd)
	if err != nil {
		c.t.Fatal(err)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		c.t.Fatalf("%s %s: %v", method, path, err)
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(resp.Body)
	c.t.Logf("%s %s → %d %s", method, path, resp.StatusCode, strings.TrimSpace(string(data)))
	return resp.StatusCode, data
}

// dmStart starts `gocker daemon` on a socket in a temp dir and stops it
// (SIGTERM) when the test ends, checking that it exits cleanly.
func dmStart(t *testing.T, e *env) *dmClient {
	t.Helper()
	sock := filepath.Join(t.TempDir(), "gocker.sock")
	cmd := exec.Command(gockerBin, "daemon", "--socket", sock)
	cmd.Env = append(hostEnv(), "GOCKER_ROOT="+e.root)
	var logs bytes.Buffer
	cmd.Stdout, cmd.Stderr = &logs, &logs
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cmd.Process.Signal(syscall.SIGTERM)
		done := make(chan error, 1)
		go func() { done <- cmd.Wait() }()
		select {
		case err := <-done:
			if err != nil {
				t.Errorf("daemon exited with %v\n%s", err, logs.String())
			}
		case <-time.After(15 * time.Second):
			cmd.Process.Kill()
			t.Errorf("daemon did not stop on SIGTERM\n%s", logs.String())
		}
		if _, err := os.Stat(sock); !os.IsNotExist(err) {
			t.Errorf("socket %s left behind", sock)
		}
	})
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(50 * time.Millisecond) {
		if c, err := net.Dial("unix", sock); err == nil {
			c.Close()
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("daemon never listened on %s\n%s", sock, logs.String())
		}
	}
	if fi, err := os.Stat(sock); err != nil || fi.Mode().Perm() != 0o660 {
		t.Errorf("socket mode: %v %v, want 0660", fi.Mode(), err)
	}
	return &dmClient{t: t, http: &http.Client{
		Timeout: 60 * time.Second,
		Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", sock)
		}},
	}}
}

type dmContainer struct {
	Config struct {
		ID   string `json:"id"`
		Name string `json:"name"`
	} `json:"Config"`
	State struct {
		Status   string `json:"status"`
		ExitCode *int   `json:"exitCode"`
	} `json:"State"`
}

func TestDaemonContainerLifecycle(t *testing.T) {
	e := newEnv(t)
	c := dmStart(t, e)

	if code, body := c.do("GET", "/v1/version", nil); code != 200 || !strings.Contains(string(body), `"ApiVersion":"v1"`) {
		t.Fatalf("version: %d", code)
	}

	// A short-lived container: created, runs, its logs are served.
	code, body := c.do("POST", "/v1/containers", map[string]any{
		"Rootfs": e.rootfs, "Name": "api", "Cmd": []string{"/probe", "ticker", "3", "50"},
	})
	if code != http.StatusCreated {
		t.Fatalf("create: %d %s", code, body)
	}
	var created struct{ Id string }
	json.Unmarshal(body, &created)
	if len(created.Id) != 64 {
		t.Fatalf("create: want a 64-hex Id, got %s", body)
	}
	var got dmContainer
	for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(100 * time.Millisecond) {
		code, body = c.do("GET", "/v1/containers/api", nil)
		if code == 200 && json.Unmarshal(body, &got) == nil && got.State.Status == "stopped" {
			break
		}
	}
	if got.Config.ID != created.Id || got.State.Status != "stopped" || got.State.ExitCode == nil || *got.State.ExitCode != 0 {
		t.Errorf("container after its run: %+v", got)
	}
	if code, body = c.do("GET", "/v1/containers/api/logs", nil); code != 200 || !strings.Contains(string(body), "tick 3") {
		t.Errorf("logs: %d %q", code, body)
	}
	if code, body = c.do("GET", "/v1/containers/api/logs?tail=1", nil); code != 200 || strings.Count(string(body), "\n") != 1 {
		t.Errorf("logs?tail=1: %d %q", code, body)
	}

	// A long-running one: listed, stats, stopped, removed.
	if code, body = c.do("POST", "/v1/containers", map[string]any{
		"Rootfs": e.rootfs, "Name": "sleeper", "Memory": "64m", "Cmd": []string{"/probe", "sleep", "60"},
	}); code != http.StatusCreated {
		t.Fatalf("create sleeper: %d %s", code, body)
	}
	var list []dmContainer
	code, body = c.do("GET", "/v1/containers", nil)
	json.Unmarshal(body, &list)
	if code != 200 || len(list) != 1 || list[0].Config.Name != "sleeper" {
		t.Errorf("list (running only): %d %s", code, body)
	}
	if code, body = c.do("GET", "/v1/containers?all=1", nil); code != 200 || !strings.Contains(string(body), `"api"`) {
		t.Errorf("list ?all=1: %d", code)
	}
	var stats struct {
		MemoryMax   int64 `json:"memoryMax"`
		PidsCurrent int64 `json:"pidsCurrent"`
	}
	code, body = c.do("GET", "/v1/containers/sleeper/stats", nil)
	json.Unmarshal(body, &stats)
	if code != 200 || stats.MemoryMax != 64<<20 || stats.PidsCurrent < 1 {
		t.Errorf("stats: %d %s", code, body)
	}
	if code, _ = c.do("DELETE", "/v1/containers/sleeper", nil); code != http.StatusConflict {
		t.Errorf("DELETE of a running container without force: %d, want 409", code)
	}
	if code, _ = c.do("POST", "/v1/containers/sleeper/stop?t=1", nil); code != http.StatusNoContent {
		t.Errorf("stop: %d", code)
	}
	for _, name := range []string{"sleeper", "api"} {
		if code, _ = c.do("DELETE", "/v1/containers/"+name, nil); code != http.StatusNoContent {
			t.Errorf("DELETE %s: %d", name, code)
		}
	}
	if code, _ = c.do("GET", "/v1/containers/api", nil); code != http.StatusNotFound {
		t.Errorf("GET after DELETE: %d, want 404", code)
	}

	// Errors.
	if code, _ = c.do("POST", "/v1/containers", map[string]any{"Rootfs": e.rootfs, "Cmd": []string{"/nope"}}); code != http.StatusUnprocessableEntity {
		t.Errorf("missing command: %d, want 422", code)
	}
	if code, _ = c.do("POST", "/v1/containers", map[string]any{"Rootfs": e.rootfs, "Memory": "lots", "Cmd": []string{"/probe"}}); code != http.StatusBadRequest {
		t.Errorf("bad memory: %d, want 400", code)
	}
	// The missing command's container stays (stopped), like `run -d`.
	chRemoveAll(t, e)
	e.checkContainersDirEmpty()
}

func TestDaemonImages(t *testing.T) {
	e := newEnv(t)
	c := dmStart(t, e)
	reg := startRegistry(t)
	ref := reg.push("daemon/probe", "1", itImage{
		Layers: [][]itFile{probeLayer()},
		Config: itConfig{Entrypoint: []string{"/probe"}, Cmd: []string{"pid"}},
	})
	code, body := c.do("POST", "/v1/images/pull", map[string]string{"Image": ref})
	if code != 200 || !strings.Contains(string(body), "daemon/probe:1") {
		t.Fatalf("pull: %d %s", code, body)
	}
	if code, body = c.do("GET", "/v1/images", nil); code != 200 || !strings.Contains(string(body), "daemon/probe") {
		t.Errorf("images: %d %s", code, body)
	}
	code, body = c.do("POST", "/v1/containers", map[string]any{"Image": ref, "AutoRemove": true})
	if code != http.StatusCreated {
		t.Fatalf("create from image: %d %s", code, body)
	}
	if code, _ = c.do("POST", "/v1/images/pull", map[string]string{"Image": reg.host + "/daemon/nope:1"}); code != http.StatusNotFound {
		t.Errorf("pull of an unknown image: %d, want 404", code)
	}
	for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(100 * time.Millisecond) {
		if entries, _ := os.ReadDir(filepath.Join(e.root, "containers")); len(entries) <= 1 {
			break // only .lock: the --rm container is gone
		}
	}
	e.checkContainersDirEmpty()
}

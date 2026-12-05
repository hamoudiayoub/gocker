package cli

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
)

func TestCreateRequestRunArgs(t *testing.T) {
	ep := "/bin/sh"
	req := createRequest{
		Image: "alpine:3.20", Cmd: []string{"echo", "hi"}, Name: "web", Env: []string{"A=1"},
		Ports: []string{"8080:80"}, Volumes: []string{"data:/data"}, Memory: "64m", CPUs: "0.5",
		PidsLimit: 10, Init: true, AutoRemove: true, CapDrop: []string{"NET_RAW"}, Entrypoint: &ep,
		SecurityOpt: []string{"no-new-privileges=false"}, Network: "bridge",
	}
	got, err := req.runArgs()
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"run", "-d", "--name", "web", "--network", "bridge", "--memory", "64m", "--cpus", "0.5",
		"--pids-limit", "10", "--env", "A=1", "--publish", "8080:80", "--volume", "data:/data",
		"--cap-drop", "NET_RAW", "--security-opt", "no-new-privileges=false", "--entrypoint", "/bin/sh",
		"--init", "--rm", "alpine:3.20", "echo", "hi"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("runArgs =\n%q\nwant\n%q", got, want)
	}

	rootfs := createRequest{Rootfs: "/srv/root", Cmd: []string{"/probe", "pid"}}
	got, err = rootfs.runArgs()
	if err != nil || !reflect.DeepEqual(got, []string{"run", "-d", "--rootfs", "/srv/root", "/probe", "pid"}) {
		t.Errorf("rootfs runArgs = %q, %v", got, err)
	}
	for _, bad := range []createRequest{{}, {Image: "a", Rootfs: "/b"}, {Rootfs: "/b"}} {
		if _, err := bad.runArgs(); err == nil {
			t.Errorf("runArgs(%+v): want an error", bad)
		}
	}
}

func TestStatusForCommand(t *testing.T) {
	for _, tc := range []struct {
		code int
		msg  string
		want int
	}{
		{1, "no such container: abc", http.StatusNotFound},
		{125, "image not found: x", http.StatusNotFound},
		{125, "Bind for 0.0.0.0:80 failed: port is already allocated", http.StatusConflict},
		{125, `container name "web" already in use`, http.StatusConflict},
		{1, "cannot remove running container web: stop it first or use -f", http.StatusConflict},
		{127, `exec: "nope": executable file not found in $PATH`, http.StatusUnprocessableEntity},
		{126, "permission denied", http.StatusUnprocessableEntity},
		{125, "invalid memory limit", http.StatusBadRequest},
		{1, "something else", http.StatusInternalServerError},
	} {
		if got := statusForCommand(tc.code, tc.msg); got != tc.want {
			t.Errorf("statusForCommand(%d, %q) = %d, want %d", tc.code, tc.msg, got, tc.want)
		}
	}
}

// fakeAPI returns an API whose commands are answered by answer.
func fakeAPI(answer func(args []string) (int, string, string)) (*api, *[][]string) {
	var calls [][]string
	a := &api{log: io.Discard, call: func(args ...string) (int, string, string) {
		calls = append(calls, args)
		return answer(args)
	}}
	return a, &calls
}

func TestDaemonCreateStopRemove(t *testing.T) {
	a, calls := fakeAPI(func(args []string) (int, string, string) {
		if args[0] == "run" {
			return 0, strings.Repeat("a", 64) + "\n", ""
		}
		return 0, "", ""
	})
	h := a.routes()

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("POST", "/v1/containers", strings.NewReader(`{"Image":"alpine","Cmd":["true"]}`)))
	if rec.Code != http.StatusCreated {
		t.Fatalf("create: status %d, body %s", rec.Code, rec.Body)
	}
	var created struct{ Id string }
	if err := json.Unmarshal(rec.Body.Bytes(), &created); err != nil || created.Id != strings.Repeat("a", 64) {
		t.Errorf("create: body %s", rec.Body)
	}

	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("POST", "/v1/containers/web/stop?t=3", nil))
	if rec.Code != http.StatusNoContent {
		t.Errorf("stop: status %d", rec.Code)
	}
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("DELETE", "/v1/containers/web?force=1", nil))
	if rec.Code != http.StatusNoContent {
		t.Errorf("rm: status %d", rec.Code)
	}
	want := [][]string{{"run", "-d", "alpine", "true"}, {"stop", "--time", "3", "web"}, {"rm", "--force", "web"}}
	if !reflect.DeepEqual(*calls, want) {
		t.Errorf("calls = %q, want %q", *calls, want)
	}
}

func TestDaemonErrors(t *testing.T) {
	a, _ := fakeAPI(func(args []string) (int, string, string) {
		return 125, "", "gocker: Bind for 0.0.0.0:80 failed: port is already allocated\n"
	})
	h := a.routes()
	for _, tc := range []struct {
		method, path, body string
		want               int
	}{
		{"POST", "/v1/containers", `{"Image":"nginx","Ports":["80:80"]}`, http.StatusConflict},
		{"POST", "/v1/containers", `{not json`, http.StatusBadRequest},
		{"POST", "/v1/containers", `{"Image":"x","Bogus":1}`, http.StatusBadRequest},
		{"POST", "/v1/containers/web/stop?t=abc", "", http.StatusBadRequest},
		{"POST", "/v1/images/pull", `{}`, http.StatusBadRequest},
		{"PUT", "/v1/containers", "", http.StatusMethodNotAllowed},
	} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(tc.method, tc.path, strings.NewReader(tc.body)))
		if rec.Code != tc.want {
			t.Errorf("%s %s: status %d, want %d (body %s)", tc.method, tc.path, rec.Code, tc.want, rec.Body)
		}
	}
}

func TestDaemonVersion(t *testing.T) {
	a, _ := fakeAPI(nil)
	rec := httptest.NewRecorder()
	a.routes().ServeHTTP(rec, httptest.NewRequest("GET", "/v1/version", nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"ApiVersion":"v1"`) {
		t.Errorf("version: %d %s", rec.Code, rec.Body)
	}
}

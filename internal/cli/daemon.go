package cli

// Phase 7: `gocker daemon` serves a REST API on a Unix socket. Every action
// goes through the same code as the matching command (run, stop, rm, pull...)
// run in-process, so the API and the CLI behave identically:
//
//	GET    /v1/version
//	GET    /v1/containers[?all=1]            [{"Config":..., "State":...}]
//	POST   /v1/containers                    create and start (detached): createRequest → {"Id": "..."}
//	GET    /v1/containers/{id}               {"Config":..., "State":...}
//	GET    /v1/containers/{id}/logs[?tail=N&timestamps=1&follow=1]   text/plain
//	GET    /v1/containers/{id}/stats         types.Stats
//	POST   /v1/containers/{id}/stop[?t=N]
//	DELETE /v1/containers/{id}[?force=1]
//	GET    /v1/images                        [types.Image]
//	POST   /v1/images/pull                   {"Image": "alpine:3.20"} → {"Image": "<full ref>"}
//
// Errors are {"message": "..."} with 400 (bad request), 404 (no such
// container or image), 409 (conflict: name or port in use, container
// running), 422 (the command cannot be found or executed) or 500.
//
// The socket is created with mode 0660 and owned by root: whoever can open
// it can run containers as root, exactly like Docker's.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/spf13/cobra"

	"github.com/hamoudiayoub/gocker/internal/cgroups"
	"github.com/hamoudiayoub/gocker/internal/container"
	"github.com/hamoudiayoub/gocker/internal/image"
	"github.com/hamoudiayoub/gocker/internal/logs"
	"github.com/hamoudiayoub/gocker/internal/types"
)

// defaultSocket is where `gocker daemon` listens by default.
const defaultSocket = "/run/gocker.sock"

func newDaemonCmd(s streams) *cobra.Command {
	var socket string
	cmd := &cobra.Command{
		Use:   "daemon [--socket PATH]",
		Short: "Serve the REST API on a Unix socket",
		Long: "Serve gocker's REST API on a Unix socket (mode 0660, owned by root).\n\n" +
			"Example:\n  curl --unix-socket /run/gocker.sock http://gocker/v1/containers?all=1",
		Args: wrapArgs(cobra.NoArgs),
		RunE: func(cmd *cobra.Command, args []string) error {
			if euid := geteuid(); euid != 0 {
				return fmt.Errorf("gocker daemon requires root (euid 0, got %d): try sudo", euid)
			}
			ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
			defer stop()
			return serveDaemon(ctx, socket, s.err)
		},
	}
	cmd.Flags().StringVar(&socket, "socket", defaultSocket, "Unix socket to listen on")
	return cmd
}

// serveDaemon listens on socket until ctx is done, then shuts down.
func serveDaemon(ctx context.Context, socket string, logw io.Writer) error {
	ln, err := listenUnix(socket)
	if err != nil {
		return err
	}
	srv := &http.Server{Handler: newAPI(logw).routes(), ReadHeaderTimeout: 10 * time.Second}
	errc := make(chan error, 1)
	go func() { errc <- srv.Serve(ln) }()
	fmt.Fprintf(logw, "gocker daemon: listening on %s\n", socket)
	select {
	case err := <-errc:
		return err
	case <-ctx.Done():
	}
	shutCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	err = srv.Shutdown(shutCtx)
	os.Remove(socket)
	fmt.Fprintln(logw, "gocker daemon: stopped")
	return err
}

// listenUnix listens on socket, replacing a stale socket file (left by a
// daemon that crashed) but refusing to take over a live one.
func listenUnix(socket string) (net.Listener, error) {
	if fi, err := os.Lstat(socket); err == nil {
		if fi.Mode()&os.ModeSocket == 0 {
			return nil, fmt.Errorf("%s exists and is not a socket", socket)
		}
		if c, err := net.DialTimeout("unix", socket, time.Second); err == nil {
			c.Close()
			return nil, fmt.Errorf("another daemon is already listening on %s", socket)
		}
		os.Remove(socket)
	}
	ln, err := net.Listen("unix", socket)
	if err != nil {
		return nil, fmt.Errorf("listen on %s: %w", socket, err)
	}
	if err := os.Chmod(socket, 0o660); err != nil {
		ln.Close()
		return nil, err
	}
	return ln, nil
}

// api serves the REST API.
type api struct {
	log io.Writer
	// call runs a gocker command in-process and returns its exit code,
	// stdout and stderr (replaced in unit tests).
	call func(args ...string) (int, string, string)
}

func newAPI(logw io.Writer) *api {
	return &api{log: logw, call: func(args ...string) (int, string, string) {
		var out, errb bytes.Buffer
		code := execute(args, streams{in: strings.NewReader(""), out: &out, err: &errb})
		return code, out.String(), errb.String()
	}}
}

func (a *api) routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/version", a.version)
	mux.HandleFunc("GET /v1/containers", a.listContainers)
	mux.HandleFunc("POST /v1/containers", a.createContainer)
	mux.HandleFunc("GET /v1/containers/{id}", a.getContainer)
	mux.HandleFunc("GET /v1/containers/{id}/logs", a.containerLogs)
	mux.HandleFunc("GET /v1/containers/{id}/stats", a.containerStats)
	mux.HandleFunc("POST /v1/containers/{id}/stop", a.stopContainer)
	mux.HandleFunc("DELETE /v1/containers/{id}", a.removeContainer)
	mux.HandleFunc("GET /v1/images", a.listImages)
	mux.HandleFunc("POST /v1/images/pull", a.pullImage)
	return a.logged(mux)
}

// logged logs one line per request.
func (a *api) logged(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
		start := time.Now()
		h.ServeHTTP(rec, r)
		fmt.Fprintf(a.log, "%s %s %s %d %s\n", time.Now().UTC().Format(time.RFC3339), r.Method, r.URL.RequestURI(),
			rec.status, time.Since(start).Round(time.Millisecond))
	})
}

type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (r *statusRecorder) WriteHeader(code int) {
	r.status = code
	r.ResponseWriter.WriteHeader(code)
}

func (r *statusRecorder) Flush() {
	if f, ok := r.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	enc.Encode(v)
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"message": msg})
}

// commandError turns a failed command's exit code and stderr into an HTTP
// error response.
func commandError(w http.ResponseWriter, code int, stderr string) {
	msg := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(stderr), "gocker: "))
	msg, _, _ = strings.Cut(msg, "\nSee '") // drop the CLI's --help hint
	writeError(w, statusForCommand(code, msg), msg)
}

// statusForCommand maps a command failure to an HTTP status.
func statusForCommand(code int, msg string) int {
	lower := strings.ToLower(msg)
	switch {
	case code == 126 || code == 127: // before "not found": "executable file not found"
		return http.StatusUnprocessableEntity
	case strings.Contains(lower, "no such container"), strings.Contains(lower, "not found"),
		strings.Contains(lower, "no such volume"):
		return http.StatusNotFound
	case strings.Contains(lower, "already allocated"), strings.Contains(lower, "already in use"),
		strings.Contains(lower, "running container"), strings.Contains(lower, "is in use"):
		return http.StatusConflict
	case code == exitCodeError:
		return http.StatusBadRequest
	}
	return http.StatusInternalServerError
}

func (a *api) version(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{"Version": Version, "ApiVersion": "v1"})
}

func (a *api) listContainers(w http.ResponseWriter, r *http.Request) {
	all := r.URL.Query().Get("all") == "1" || r.URL.Query().Get("all") == "true"
	store := newStore()
	list, err := store.List()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	out := []inspected{}
	for _, c := range list {
		st, err := currentState(c.Config.ID, c.State)
		if err != nil {
			continue // removed meanwhile
		}
		if !all && st.Status != types.StatusRunning && st.Status != types.StatusPaused {
			continue
		}
		out = append(out, inspected{Config: c.Config, State: st})
	}
	writeJSON(w, http.StatusOK, out)
}

func (a *api) getContainer(w http.ResponseWriter, r *http.Request) {
	c, err := inspectOne(newStore(), r.PathValue("id"))
	if err != nil {
		writeError(w, statusForError(err), err.Error())
		return
	}
	writeJSON(w, http.StatusOK, c)
}

// statusForError maps a Go error of the container store.
func statusForError(err error) int {
	switch {
	case errors.Is(err, container.ErrNotFound), errors.Is(err, image.ErrNotFound):
		return http.StatusNotFound
	case errors.Is(err, container.ErrAmbiguous):
		return http.StatusBadRequest
	}
	return http.StatusInternalServerError
}

// createRequest is the body of POST /v1/containers. Image or Rootfs (a
// host directory, like `run --rootfs`) is required.
type createRequest struct {
	Image       string   `json:"Image"`
	Rootfs      string   `json:"Rootfs"`
	Cmd         []string `json:"Cmd"`
	Entrypoint  *string  `json:"Entrypoint"`
	Name        string   `json:"Name"`
	Hostname    string   `json:"Hostname"`
	Env         []string `json:"Env"`
	WorkingDir  string   `json:"WorkingDir"`
	User        string   `json:"User"`
	Network     string   `json:"Network"`
	Ports       []string `json:"Ports"`
	Volumes     []string `json:"Volumes"`
	Memory      string   `json:"Memory"`
	CPUs        string   `json:"Cpus"`
	PidsLimit   int64    `json:"PidsLimit"`
	Init        bool     `json:"Init"`
	AutoRemove  bool     `json:"AutoRemove"`
	CapAdd      []string `json:"CapAdd"`
	CapDrop     []string `json:"CapDrop"`
	SecurityOpt []string `json:"SecurityOpt"`
}

// runArgs translates a create request into `gocker run -d` arguments.
func (req *createRequest) runArgs() ([]string, error) {
	if (req.Image == "") == (req.Rootfs == "") {
		return nil, errors.New("exactly one of Image and Rootfs is required")
	}
	args := []string{"run", "-d"}
	flag := func(name, value string) {
		if value != "" {
			args = append(args, name, value)
		}
	}
	flag("--name", req.Name)
	flag("--hostname", req.Hostname)
	flag("--workdir", req.WorkingDir)
	flag("--user", req.User)
	flag("--network", req.Network)
	flag("--memory", req.Memory)
	flag("--cpus", req.CPUs)
	if req.PidsLimit != 0 {
		flag("--pids-limit", strconv.FormatInt(req.PidsLimit, 10))
	}
	for _, list := range []struct {
		name   string
		values []string
	}{{"--env", req.Env}, {"--publish", req.Ports}, {"--volume", req.Volumes},
		{"--cap-add", req.CapAdd}, {"--cap-drop", req.CapDrop}, {"--security-opt", req.SecurityOpt}} {
		for _, v := range list.values {
			args = append(args, list.name, v)
		}
	}
	if req.Entrypoint != nil {
		args = append(args, "--entrypoint", *req.Entrypoint)
	}
	if req.Init {
		args = append(args, "--init")
	}
	if req.AutoRemove {
		args = append(args, "--rm")
	}
	if req.Rootfs != "" {
		if len(req.Cmd) == 0 {
			return nil, errors.New("Cmd is required with Rootfs")
		}
		args = append(args, "--rootfs", req.Rootfs)
	} else {
		args = append(args, req.Image)
	}
	return append(args, req.Cmd...), nil
}

func (a *api) createContainer(w http.ResponseWriter, r *http.Request) {
	var req createRequest
	dec := json.NewDecoder(io.LimitReader(r.Body, 1<<20))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body: "+err.Error())
		return
	}
	args, err := req.runArgs()
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	code, stdout, stderr := a.call(args...)
	if code != 0 {
		commandError(w, code, stderr)
		return
	}
	writeJSON(w, http.StatusCreated, map[string]string{"Id": strings.TrimSpace(stdout)})
}

func (a *api) stopContainer(w http.ResponseWriter, r *http.Request) {
	args := []string{"stop"}
	if t := r.URL.Query().Get("t"); t != "" {
		if _, err := strconv.Atoi(t); err != nil {
			writeError(w, http.StatusBadRequest, "invalid t: "+t)
			return
		}
		args = append(args, "--time", t)
	}
	if code, _, stderr := a.call(append(args, r.PathValue("id"))...); code != 0 {
		commandError(w, code, stderr)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (a *api) removeContainer(w http.ResponseWriter, r *http.Request) {
	args := []string{"rm"}
	if f := r.URL.Query().Get("force"); f == "1" || f == "true" {
		args = append(args, "--force")
	}
	if code, _, stderr := a.call(append(args, r.PathValue("id"))...); code != 0 {
		commandError(w, code, stderr)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (a *api) containerLogs(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	opts := logs.ReadOptions{Tail: -1, Follow: q.Get("follow") == "1", Timestamps: q.Get("timestamps") == "1"}
	if t := q.Get("tail"); t != "" {
		n, err := parseTail(t)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		opts.Tail = n
	}
	store := newStore()
	if _, err := store.Resolve(r.PathValue("id")); err != nil {
		writeError(w, statusForError(err), err.Error())
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	fw := &flushWriter{w: w}
	// Headers are sent with the first line: a later error can only be logged.
	if err := showLogs(r.Context(), store, r.PathValue("id"), opts, fw, fw); err != nil && r.Context().Err() == nil {
		fmt.Fprintf(a.log, "logs %s: %v\n", r.PathValue("id"), err)
	}
}

// flushWriter flushes after every write so that followed logs stream.
type flushWriter struct{ w http.ResponseWriter }

func (f *flushWriter) Write(p []byte) (int, error) {
	n, err := f.w.Write(p)
	if fl, ok := f.w.(http.Flusher); ok {
		fl.Flush()
	}
	return n, err
}

func (a *api) containerStats(w http.ResponseWriter, r *http.Request) {
	c, err := inspectOne(newStore(), r.PathValue("id"))
	if err != nil {
		writeError(w, statusForError(err), err.Error())
		return
	}
	if c.State.Status != types.StatusRunning {
		writeError(w, http.StatusConflict, "container "+c.Config.ShortID()+" is not running")
		return
	}
	st, err := cgroups.Default().Stats(c.Config.ID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, st)
}

func (a *api) listImages(w http.ResponseWriter, r *http.Request) {
	list, err := image.Default().List()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if list == nil {
		list = []types.Image{}
	}
	writeJSON(w, http.StatusOK, list)
}

func (a *api) pullImage(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Image string `json:"Image"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<16)).Decode(&req); err != nil || req.Image == "" {
		writeError(w, http.StatusBadRequest, `want {"Image": "<reference>"}`)
		return
	}
	code, stdout, stderr := a.call("pull", req.Image)
	if code != 0 {
		commandError(w, code, stderr)
		return
	}
	lines := strings.Split(strings.TrimSpace(stdout), "\n")
	writeJSON(w, http.StatusOK, map[string]string{"Image": lines[len(lines)-1]})
}

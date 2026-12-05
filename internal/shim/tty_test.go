package shim

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/hamoudiayoub/gocker/internal/logs"
	"github.com/hamoudiayoub/gocker/internal/runtime"
	"github.com/hamoudiayoub/gocker/internal/tty"
	"github.com/hamoudiayoub/gocker/internal/types"
)

// proxyCall records one call of the proxyTTY hook.
type proxyCall struct {
	master *os.File
	in     io.Reader
	term   *os.File
}

// fakePTY replaces openTTY and proxyTTY: the "pty" is a pipe and the proxy
// writes output once.
type fakePTY struct {
	openErr  error
	output   string
	proxyErr error

	mu      sync.Mutex
	pairs   []*tty.Pair
	proxies []proxyCall
}

func installFakePTY(t *testing.T) *fakePTY {
	t.Helper()
	f := &fakePTY{output: "from the pty\r\n"}
	openTTY = func() (*tty.Pair, error) {
		if f.openErr != nil {
			return nil, f.openErr
		}
		r, w, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		p := &tty.Pair{Master: r, Slave: w}
		f.mu.Lock()
		f.pairs = append(f.pairs, p)
		f.mu.Unlock()
		return p, nil
	}
	proxyTTY = func(master *os.File, in io.Reader, out io.Writer, term *os.File) error {
		f.mu.Lock()
		f.proxies = append(f.proxies, proxyCall{master, in, term})
		f.mu.Unlock()
		io.WriteString(out, f.output)
		return f.proxyErr
	}
	return f
}

// closed reports whether f has already been closed.
func closed(f *os.File) bool { return errors.Is(f.Close(), os.ErrClosed) }

func TestRunTTYWiring(t *testing.T) {
	h := newHarness(t)
	fp := installFakePTY(t)
	id := h.create(func(c *types.ContainerConfig) { c.TTY = true; c.Interactive = true })
	var slaveOpenAtStart bool
	h.onStart = func(opts runtime.StartOptions) {
		fp.mu.Lock()
		p := fp.pairs[0]
		fp.mu.Unlock()
		if opts.Stdin != p.Slave || opts.Stdout != p.Slave || opts.Stderr != p.Slave {
			t.Errorf("stdio = %v, %v, %v; want the pty slave %v for all three", opts.Stdin, opts.Stdout, opts.Stderr, p.Slave)
		}
		_, err := p.Slave.Stat()
		slaveOpenAtStart = err == nil
	}
	h.proc.onResume = func(p *fakeProcess) { p.finish(5) }
	terminal, err := os.Create(filepath.Join(t.TempDir(), "terminal"))
	if err != nil {
		t.Fatal(err)
	}
	defer terminal.Close()
	stdin := strings.NewReader("typed")
	var out, errOut bytes.Buffer
	code, err := Run(Options{ID: id, Stdin: stdin, Stdout: &out, Stderr: &errOut, Terminal: terminal})
	if code != 5 || err != nil {
		t.Fatalf("Run = %d, %v; want 5, nil", code, err)
	}
	if len(fp.pairs) != 1 || len(fp.proxies) != 1 {
		t.Fatalf("%d ptys opened, %d proxies; want 1 and 1", len(fp.pairs), len(fp.proxies))
	}
	p, call := fp.pairs[0], fp.proxies[0]
	if !slaveOpenAtStart {
		t.Error("the slave was closed before the container started")
	}
	if call.master != p.Master || call.in != stdin || call.term != terminal {
		t.Errorf("proxy(master %v, in %v, term %v); want the master, Options.Stdin and Options.Terminal", call.master, call.in, call.term)
	}
	if !closed(p.Slave) || !closed(p.Master) {
		t.Error("the pty is still open after Run")
	}
	if got := h.log.text(logs.Stdout); got != "from the pty\r\n" {
		t.Errorf("log stdout = %q", got)
	}
	if got := h.log.text(logs.Stderr); got != "" {
		t.Errorf("log stderr = %q, want nothing: the pty is one stream", got)
	}
	if out.String() != "from the pty\r\n" || errOut.Len() != 0 {
		t.Errorf("terminal got stdout %q, stderr %q", out.String(), errOut.String())
	}
	st := h.state(id)
	if st.Status != types.StatusStopped || codeString(st.ExitCode) != "5" || st.Error != "" {
		t.Errorf("state = %+v", st)
	}
}

func TestRunTTYDetachedWiring(t *testing.T) {
	h := newHarness(t)
	fp := installFakePTY(t)
	id := h.create(func(c *types.ContainerConfig) { c.TTY = true; c.Detach = true })
	h.proc.onResume = func(p *fakeProcess) { p.finish(0) }
	if code, err := Run(Options{ID: id}); code != 0 || err != nil {
		t.Fatalf("Run = %d, %v", code, err)
	}
	if len(fp.proxies) != 1 || fp.proxies[0].in != nil || fp.proxies[0].term != nil {
		t.Fatalf("proxies = %+v, want one without input or terminal", fp.proxies)
	}
	if got := h.log.text(logs.Stdout); got != "from the pty\r\n" {
		t.Errorf("log stdout = %q", got)
	}
}

func TestRunWithoutTTYOpensNoPTY(t *testing.T) {
	h := newHarness(t)
	fp := installFakePTY(t)
	id := h.create(nil)
	stdin := strings.NewReader("x")
	h.onStart = func(opts runtime.StartOptions) {
		if opts.Stdin != stdin {
			t.Error("Stdin is not Options.Stdin without a TTY")
		}
		if _, ok := opts.Stdout.(*teeWriter); !ok {
			t.Errorf("Stdout = %T, want the log writer", opts.Stdout)
		}
	}
	h.proc.onResume = func(p *fakeProcess) { p.finish(0) }
	if code, err := Run(Options{ID: id, Stdin: stdin, Terminal: os.Stdin}); code != 0 || err != nil {
		t.Fatalf("Run = %d, %v", code, err)
	}
	if len(fp.pairs) != 0 || len(fp.proxies) != 0 {
		t.Errorf("%d ptys, %d proxies without -t", len(fp.pairs), len(fp.proxies))
	}
}

func TestRunTTYOpenError(t *testing.T) {
	h := newHarness(t)
	fp := installFakePTY(t)
	fp.openErr = errors.New("no more ptys")
	id := h.create(func(c *types.ContainerConfig) { c.TTY = true })
	var startedErrs []error
	code, err := Run(Options{ID: id, Started: func(err error) { startedErrs = append(startedErrs, err) }})
	if code != 125 || err == nil || !strings.Contains(err.Error(), "allocate a pseudo-terminal") || !strings.Contains(err.Error(), "no more ptys") {
		t.Fatalf("Run = %d, %v; want 125 and the pty error", code, err)
	}
	if h.startCalls != 0 {
		t.Error("container started without its pty")
	}
	if len(startedErrs) != 1 || startedErrs[0] == nil {
		t.Errorf("Started calls = %v", startedErrs)
	}
	if n := h.log.closeCount(); n != 1 {
		t.Errorf("log closed %d times, want 1", n)
	}
	if len(h.cg.opened) != 1 || !closed(h.cg.opened[0]) {
		t.Error("the cgroup handle was not closed")
	}
	if st := h.state(id); st.Status != types.StatusStopped || codeString(st.ExitCode) != "125" || !strings.Contains(st.Error, "no more ptys") {
		t.Errorf("state = %+v", st)
	}
}

func TestRunTTYStartFailuresClosePTY(t *testing.T) {
	for _, tc := range []struct {
		name  string
		setup func(h *harness)
		code  int
	}{
		{"start", func(h *harness) { h.startErr = errors.New("clone3: EPERM") }, 125},
		{"network", func(h *harness) { h.etc.err = errors.New("disk full") }, 125},
		{"resume", func(h *harness) { h.proc.resumeErr = &runtime.InitError{ExitCode: 127, Message: "not found"} }, 127},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t)
			fp := installFakePTY(t)
			tc.setup(h)
			id := h.create(func(c *types.ContainerConfig) { c.TTY = true })
			code, err := Run(Options{ID: id})
			if code != tc.code || err == nil {
				t.Fatalf("Run = %d, %v; want %d and an error", code, err, tc.code)
			}
			if len(fp.pairs) != 1 {
				t.Fatalf("%d ptys opened", len(fp.pairs))
			}
			if p := fp.pairs[0]; !closed(p.Master) || !closed(p.Slave) {
				t.Error("pty left open after a failed start")
			}
			if len(fp.proxies) != 0 {
				t.Error("proxy started for a container that never ran")
			}
			if n := h.log.closeCount(); n != 1 {
				t.Errorf("log closed %d times, want 1", n)
			}
		})
	}
}

func TestRunTTYProxyError(t *testing.T) {
	h := newHarness(t)
	fp := installFakePTY(t)
	fp.proxyErr = errors.New("read /dev/ptmx: bad things")
	id := h.create(func(c *types.ContainerConfig) { c.TTY = true })
	h.proc.onResume = func(p *fakeProcess) { p.finish(0) }
	if code, err := Run(Options{ID: id}); code != 0 || err != nil {
		t.Fatalf("Run = %d, %v; want 0, nil (problems after the start go to the state)", code, err)
	}
	if st := h.state(id); !strings.Contains(st.Error, "copy the pseudo-terminal output: read /dev/ptmx: bad things") {
		t.Errorf("state error = %q", st.Error)
	}
}

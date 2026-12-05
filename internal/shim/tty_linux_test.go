package shim

import (
	"bytes"
	"io"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/hamoudiayoub/gocker/internal/logs"
	"github.com/hamoudiayoub/gocker/internal/runtime"
	"github.com/hamoudiayoub/gocker/internal/tty"
	"github.com/hamoudiayoub/gocker/internal/types"
)

// Tests with real pseudo-terminals (no namespaces, mounts or cgroups): the
// fake container process holds its own descriptor of the pty slave, like
// the real one, and closes it when it "exits".

// recordPTYs makes openTTY allocate real ptys and remember them.
func recordPTYs(t *testing.T) *[]*tty.Pair {
	t.Helper()
	var pairs []*tty.Pair
	openTTY = func() (*tty.Pair, error) {
		p, err := tty.Open()
		if err == nil {
			pairs = append(pairs, p)
		}
		return p, err
	}
	return &pairs
}

// openSlave opens another descriptor of the pty slave given to the container.
func openSlave(t *testing.T, opts runtime.StartOptions) *os.File {
	t.Helper()
	f, ok := opts.Stdout.(*os.File)
	if !ok {
		t.Fatalf("Stdout = %T, want the pty slave", opts.Stdout)
	}
	s, err := os.OpenFile(f.Name(), os.O_RDWR|unix.O_NOCTTY, 0)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func winsize(t *testing.T, f *os.File) (rows, cols uint16) {
	t.Helper()
	var ws *unix.Winsize
	rc, err := f.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	rc.Control(func(fd uintptr) { ws, err = unix.IoctlGetWinsize(int(fd), unix.TIOCGWINSZ) })
	if err != nil {
		t.Fatal(err)
	}
	return ws.Row, ws.Col
}

func setWinsize(t *testing.T, f *os.File, rows, cols uint16) {
	t.Helper()
	rc, err := f.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	rc.Control(func(fd uintptr) {
		err = unix.IoctlSetWinsize(int(fd), unix.TIOCSWINSZ, &unix.Winsize{Row: rows, Col: cols})
	})
	if err != nil {
		t.Fatal(err)
	}
}

// syncBuffer is a bytes.Buffer safe for concurrent use.
type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.String()
}

func TestRunTTYRealPTY(t *testing.T) {
	h := newHarness(t)
	pairs := recordPTYs(t)
	// The user's terminal: another pty, 30 rows by 100 columns.
	user, err := tty.Open()
	if err != nil {
		t.Fatal(err)
	}
	defer user.Close()
	setWinsize(t, user.Master, 30, 100)

	id := h.create(func(c *types.ContainerConfig) { c.TTY = true; c.Interactive = true })
	var container *os.File
	h.onStart = func(opts runtime.StartOptions) {
		if rows, cols := winsize(t, opts.Stdin.(*os.File)); rows != 30 || cols != 100 {
			t.Errorf("pty size at start = %dx%d, want the terminal's 30x100", rows, cols)
		}
		container = openSlave(t, opts)
	}
	containerDone := make(chan string, 1)
	h.proc.onResume = func(p *fakeProcess) {
		go func() {
			// A cooked terminal: one line per read, then EOF from the VEOF
			// the proxy sends when stdin ends.
			buf := make([]byte, 256)
			n, _ := container.Read(buf)
			line := string(buf[:n])
			n, err := container.Read(buf)
			io.WriteString(container, "got "+strings.TrimSpace(line)+"\n")
			if n != 0 || err != io.EOF {
				io.WriteString(container, "no EOF\n")
			}
			io.WriteString(container, "bye\n")
			container.Close()
			containerDone <- line
			p.finish(7)
		}()
	}
	var out syncBuffer
	code, err := Run(Options{ID: id, Stdin: strings.NewReader("hello\n"), Stdout: &out, Terminal: user.Slave})
	if code != 7 || err != nil {
		t.Fatalf("Run = %d, %v; want 7, nil", code, err)
	}
	select {
	case line := <-containerDone:
		if line != "hello\n" {
			t.Errorf("container read %q, want %q", line, "hello\n")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("container never finished")
	}
	// Echo of the input, then the program's output, with ONLCR.
	want := "hello\r\ngot hello\r\nbye\r\n"
	if got := h.log.text(logs.Stdout); got != want {
		t.Errorf("log stdout = %q, want %q", got, want)
	}
	if got := out.String(); got != want {
		t.Errorf("terminal got %q, want %q", got, want)
	}
	if st := h.state(id); st.Error != "" || codeString(st.ExitCode) != "7" {
		t.Errorf("state = %+v", st)
	}
	if len(*pairs) != 1 || !closed((*pairs)[0].Master) || !closed((*pairs)[0].Slave) {
		t.Error("the pty is still open after Run")
	}
}

func TestRunTTYRealPTYDetached(t *testing.T) {
	h := newHarness(t)
	recordPTYs(t)
	id := h.create(func(c *types.ContainerConfig) { c.TTY = true; c.Detach = true })
	var container *os.File
	h.onStart = func(opts runtime.StartOptions) { container = openSlave(t, opts) }
	h.proc.onResume = func(p *fakeProcess) {
		go func() {
			io.WriteString(container, "tick 1\ntick 2\n")
			container.Close()
			p.finish(0)
		}()
	}
	if code, err := Run(Options{ID: id}); code != 0 || err != nil {
		t.Fatalf("Run = %d, %v", code, err)
	}
	if got := h.log.text(logs.Stdout); got != "tick 1\r\ntick 2\r\n" {
		t.Errorf("log stdout = %q", got)
	}
}

func TestRunTTYDrainTimeout(t *testing.T) {
	h := newHarness(t)
	recordPTYs(t)
	ttyDrainTimeout = 200 * time.Millisecond
	id := h.create(func(c *types.ContainerConfig) { c.TTY = true })
	var outsider *os.File
	h.onStart = func(opts runtime.StartOptions) { outsider = openSlave(t, opts) }
	defer func() {
		if outsider != nil {
			outsider.Close()
		}
	}()
	h.proc.onResume = func(p *fakeProcess) {
		go func() {
			io.WriteString(outsider, "last words\n")
			p.finish(0) // exits, but the slave stays open elsewhere
		}()
	}
	start := time.Now()
	code, err := Run(Options{ID: id})
	if code != 0 || err != nil {
		t.Fatalf("Run = %d, %v", code, err)
	}
	if d := time.Since(start); d > 3*time.Second {
		t.Errorf("Run took %v despite the drain timeout", d)
	}
	st := h.state(id)
	if !strings.Contains(st.Error, "not drained") || st.Status != types.StatusStopped {
		t.Errorf("state = %+v", st)
	}
	if got := h.log.text(logs.Stdout); got != "last words\r\n" {
		t.Errorf("log stdout = %q", got)
	}
}

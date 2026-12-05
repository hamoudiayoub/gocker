package tty

import (
	"bytes"
	"errors"
	"io"
	"os"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// Real pseudo-terminals, no namespaces: the "container" is a goroutine
// using the slave.

func mustOpen(t *testing.T) *Pair {
	t.Helper()
	p, err := Open()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { p.Close() })
	return p
}

func getSize(t *testing.T, f *os.File) (uint16, uint16) {
	t.Helper()
	var ws *unix.Winsize
	err := control(f, func(fd int) error {
		w, err := unix.IoctlGetWinsize(fd, unix.TIOCGWINSZ)
		ws = w
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return ws.Row, ws.Col
}

func setSize(t *testing.T, f *os.File, rows, cols uint16) {
	t.Helper()
	err := control(f, func(fd int) error {
		return unix.IoctlSetWinsize(fd, unix.TIOCSWINSZ, &unix.Winsize{Row: rows, Col: cols})
	})
	if err != nil {
		t.Fatal(err)
	}
}

func getTermios(t *testing.T, f *os.File) unix.Termios {
	t.Helper()
	var tio *unix.Termios
	err := control(f, func(fd int) error {
		v, err := unix.IoctlGetTermios(fd, unix.TCGETS)
		tio = v
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return *tio
}

// proxyAsync runs Proxy in a goroutine; wait returns its result, failing
// the test if it takes more than 5 s.
func proxyAsync(t *testing.T, master *os.File, in io.Reader, out io.Writer, term *os.File) (wait func() error) {
	t.Helper()
	done := make(chan error, 1)
	go func() { done <- Proxy(master, in, out, term) }()
	return func() error {
		t.Helper()
		select {
		case err := <-done:
			return err
		case <-time.After(5 * time.Second):
			t.Fatal("Proxy did not return")
			return nil
		}
	}
}

// lockedBuffer is a bytes.Buffer safe for concurrent use.
type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.String()
}

func TestOpen(t *testing.T) {
	p := mustOpen(t)
	if !IsTerminal(p.Slave) || !IsTerminal(p.Master) {
		t.Fatal("pty ends are not terminals")
	}
	if !strings.HasPrefix(p.Slave.Name(), "/dev/pts/") {
		t.Errorf("slave name = %q", p.Slave.Name())
	}
	for _, f := range []*os.File{p.Master, p.Slave} {
		flags, err := unix.FcntlInt(f.Fd(), unix.F_GETFD, 0)
		if err != nil || flags&unix.FD_CLOEXEC == 0 {
			t.Errorf("%s is not close-on-exec (flags %#x, %v)", f.Name(), flags, err)
		}
	}
	if err := p.Close(); err != nil {
		t.Errorf("Close: %v", err)
	}
	if err := p.Close(); err != nil {
		t.Errorf("second Close: %v", err)
	}
	if err := (&Pair{}).Close(); err != nil {
		t.Errorf("Close of an empty pair: %v", err)
	}
}

func TestIsTerminal(t *testing.T) {
	p := mustOpen(t)
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	defer w.Close()
	devNull, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	defer devNull.Close()
	for _, tc := range []struct {
		f    *os.File
		want bool
	}{{p.Slave, true}, {p.Master, true}, {r, false}, {devNull, false}, {nil, false}} {
		if got := IsTerminal(tc.f); got != tc.want {
			t.Errorf("IsTerminal(%v) = %v, want %v", tc.f, got, tc.want)
		}
	}
}

func TestProxyBothWays(t *testing.T) {
	p := mustOpen(t)
	containerRead := make(chan string, 1)
	go func() {
		// The container: one line (cooked mode), then EOF from the VEOF
		// sent when stdin ends, then output, then exit.
		buf := make([]byte, 256)
		n, _ := p.Slave.Read(buf)
		line := string(buf[:n])
		n, err := p.Slave.Read(buf)
		if n != 0 || err != io.EOF {
			line += " (no EOF)"
		}
		containerRead <- line
		io.WriteString(p.Slave, "pong\n")
		p.Slave.Close()
	}()
	var out lockedBuffer
	wait := proxyAsync(t, p.Master, strings.NewReader("ping\n"), &out, nil)
	if err := wait(); err != nil {
		t.Fatalf("Proxy = %v, want nil (EIO is the normal end)", err)
	}
	if got := <-containerRead; got != "ping\n" {
		t.Errorf("container read %q, want %q", got, "ping\n")
	}
	// Echo of the input, then the output; ONLCR turns \n into \r\n.
	if got, want := out.String(), "ping\r\npong\r\n"; got != want {
		t.Errorf("output = %q, want %q", got, want)
	}
}

func TestProxyEIOIsEOF(t *testing.T) {
	p := mustOpen(t)
	big := strings.Repeat("x", 100000) + "\n"
	go func() {
		io.WriteString(p.Slave, big)
		p.Slave.Close()
	}()
	var out lockedBuffer
	if err := proxyAsync(t, p.Master, nil, &out, nil)(); err != nil {
		t.Fatalf("Proxy = %v", err)
	}
	// Everything written before the close arrives, then EIO ends the copy.
	if got := out.String(); got != strings.TrimSuffix(big, "\n")+"\r\n" {
		t.Errorf("got %d bytes, want %d", len(got), len(big)+1)
	}
	// Reading the master now gives EIO, which Proxy treats as the end.
	_, err := p.Master.Read(make([]byte, 1))
	if !errors.Is(err, syscall.EIO) {
		t.Errorf("read after the slave closed: %v, want EIO", err)
	}
}

func TestProxyStopsOnClose(t *testing.T) {
	// The master is pollable: closing it interrupts the proxy even while
	// the slave is still open.
	p := mustOpen(t)
	wait := proxyAsync(t, p.Master, nil, io.Discard, nil)
	time.Sleep(50 * time.Millisecond)
	p.Master.Close()
	if err := wait(); err == nil {
		t.Error("Proxy = nil after the master was closed, want an error")
	}
}

func TestProxyOutputError(t *testing.T) {
	p := mustOpen(t)
	go func() {
		for i := 0; i < 50; i++ {
			io.WriteString(p.Slave, strings.Repeat("y", 1000)+"\n")
		}
		p.Slave.Close()
	}()
	boom := errors.New("terminal gone")
	// The master is drained anyway: the container is never blocked.
	if err := proxyAsync(t, p.Master, nil, failWriter{boom}, nil)(); !errors.Is(err, boom) {
		t.Errorf("Proxy = %v, want %v", err, boom)
	}
}

type failWriter struct{ err error }

func (w failWriter) Write([]byte) (int, error) { return 0, w.err }

func TestProxyInputStopsAfterReturn(t *testing.T) {
	p := mustOpen(t)
	inR, inW := io.Pipe()
	defer inW.Close()
	p.Slave.Close() // nothing to proxy: Proxy returns at once
	if err := proxyAsync(t, p.Master, inR, io.Discard, nil)(); err != nil {
		t.Fatalf("Proxy = %v", err)
	}
	// The input goroutine is blocked in Read; data that arrives now is
	// dropped and the goroutine ends.
	done := make(chan struct{})
	go func() {
		inW.Write([]byte("late"))
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the input goroutine no longer reads")
	}
}

func TestCopySize(t *testing.T) {
	user := mustOpen(t)
	p := mustOpen(t)
	setSize(t, user.Master, 30, 100)
	if err := CopySize(user.Slave, p.Master); err != nil {
		t.Fatal(err)
	}
	if rows, cols := getSize(t, p.Slave); rows != 30 || cols != 100 {
		t.Errorf("size = %dx%d, want 30x100", rows, cols)
	}

	// Not a terminal: nothing happens.
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	defer w.Close()
	if err := CopySize(r, p.Master); err != nil {
		t.Errorf("CopySize from a pipe = %v, want nil", err)
	}
	if err := CopySize(nil, p.Master); err != nil {
		t.Errorf("CopySize from nil = %v, want nil", err)
	}
	if rows, cols := getSize(t, p.Slave); rows != 30 || cols != 100 {
		t.Errorf("size changed to %dx%d", rows, cols)
	}
}

func TestProxyFollowsWindowSize(t *testing.T) {
	user := mustOpen(t)
	p := mustOpen(t)
	setSize(t, user.Master, 24, 80)
	wait := proxyAsync(t, p.Master, nil, io.Discard, user.Slave)
	waitSize := func(rows, cols uint16) {
		t.Helper()
		deadline := time.Now().Add(5 * time.Second)
		for {
			r, c := getSize(t, p.Slave)
			if r == rows && c == cols {
				return
			}
			if time.Now().After(deadline) {
				t.Fatalf("pty size %dx%d, want %dx%d", r, c, rows, cols)
			}
			time.Sleep(10 * time.Millisecond)
		}
	}
	waitSize(24, 80) // copied at start
	setSize(t, user.Master, 40, 120)
	if err := syscall.Kill(os.Getpid(), syscall.SIGWINCH); err != nil {
		t.Fatal(err)
	}
	waitSize(40, 120) // copied on SIGWINCH
	p.Slave.Close()
	if err := wait(); err != nil {
		t.Fatal(err)
	}
}

func TestMakeRaw(t *testing.T) {
	p := mustOpen(t)
	before := getTermios(t, p.Slave)
	if before.Lflag&unix.ICANON == 0 || before.Lflag&unix.ECHO == 0 || before.Lflag&unix.ISIG == 0 {
		t.Fatalf("a new pty is not cooked: lflag %#x", before.Lflag)
	}
	restore, err := MakeRaw(p.Slave)
	if err != nil {
		t.Fatal(err)
	}
	raw := getTermios(t, p.Slave)
	if raw.Lflag&(unix.ICANON|unix.ECHO|unix.ISIG) != 0 {
		t.Errorf("raw mode lflag %#x still has ICANON, ECHO or ISIG", raw.Lflag)
	}
	restore()
	restore() // harmless
	if after := getTermios(t, p.Slave); after != before {
		t.Errorf("termios after restore = %+v, want %+v", after, before)
	}

	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	defer w.Close()
	restore, err = MakeRaw(r)
	if err != nil || restore == nil {
		t.Fatalf("MakeRaw(pipe) = %v, want a no-op", err)
	}
	restore()
}

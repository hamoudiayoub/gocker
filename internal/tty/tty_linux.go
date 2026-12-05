package tty

import (
	"errors"
	"fmt"
	"os"
	"os/signal"
	"sync"
	"syscall"

	"github.com/creack/pty"
	"golang.org/x/sys/unix"
	"golang.org/x/term"
)

// defaultEOF is ^D, the usual VEOF character.
const defaultEOF = 4

func open() (*Pair, error) {
	m, s, err := pty.Open()
	if err != nil {
		return nil, fmt.Errorf("open a pseudo-terminal: %w", err)
	}
	pm, err := pollable(m)
	if err != nil {
		m.Close()
		s.Close()
		return nil, fmt.Errorf("open a pseudo-terminal: %w", err)
	}
	return &Pair{Master: pm, Slave: s}, nil
}

// pollable returns a non-blocking duplicate of f registered with Go's
// poller, and closes f. creack/pty leaves the master in blocking mode (its
// ioctls go through Fd), where Close cannot interrupt a pending Read.
func pollable(f *os.File) (*os.File, error) {
	var nfd int
	err := control(f, func(fd int) error {
		d, err := unix.FcntlInt(uintptr(fd), unix.F_DUPFD_CLOEXEC, 0)
		nfd = d
		return err
	})
	if err != nil {
		return nil, fmt.Errorf("dup %s: %w", f.Name(), err)
	}
	if err := unix.SetNonblock(nfd, true); err != nil {
		unix.Close(nfd)
		return nil, fmt.Errorf("set %s non-blocking: %w", f.Name(), err)
	}
	// os.NewFile makes a non-blocking descriptor pollable.
	nf := os.NewFile(uintptr(nfd), f.Name())
	f.Close()
	return nf, nil
}

// control runs fn on the descriptor of f without changing its blocking mode.
func control(f *os.File, fn func(fd int) error) error {
	rc, err := f.SyscallConn()
	if err != nil {
		return err
	}
	var ferr error
	if err := rc.Control(func(fd uintptr) { ferr = fn(int(fd)) }); err != nil {
		return err
	}
	return ferr
}

func isTerminal(f *os.File) bool {
	return control(f, func(fd int) error {
		_, err := unix.IoctlGetTermios(fd, unix.TCGETS)
		return err
	}) == nil
}

func makeRaw(f *os.File) (func(), error) {
	var st *term.State
	err := control(f, func(fd int) error {
		s, err := term.MakeRaw(fd)
		st = s
		return err
	})
	if err != nil {
		return func() {}, fmt.Errorf("set %s to raw mode: %w", f.Name(), err)
	}
	var once sync.Once
	return func() {
		once.Do(func() {
			control(f, func(fd int) error { return term.Restore(fd, st) })
		})
	}, nil
}

func copySize(from, to *os.File) error {
	var ws *unix.Winsize
	err := control(from, func(fd int) error {
		w, err := unix.IoctlGetWinsize(fd, unix.TIOCGWINSZ)
		ws = w
		return err
	})
	if err != nil {
		return fmt.Errorf("get the window size of %s: %w", from.Name(), err)
	}
	err = control(to, func(fd int) error { return unix.IoctlSetWinsize(fd, unix.TIOCSWINSZ, ws) })
	if err != nil {
		return fmt.Errorf("set the window size of %s: %w", to.Name(), err)
	}
	return nil
}

// watchResize copies the size of term to master on every SIGWINCH until
// the returned function is called; that function returns once the watcher
// has stopped, so master may be closed right after it.
func watchResize(term, master *os.File) (stop func()) {
	sigs := make(chan os.Signal, 1)
	signal.Notify(sigs, syscall.SIGWINCH)
	quit := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			select {
			case <-quit:
				return
			case <-sigs:
				_ = copySize(term, master) // best effort
			}
		}
	}()
	var once sync.Once
	return func() {
		once.Do(func() {
			signal.Stop(sigs)
			close(quit)
			<-done
		})
	}
}

// isEIO reports whether err is EIO, which a pty master returns once every
// slave descriptor is closed.
func isEIO(err error) bool { return errors.Is(err, syscall.EIO) }

// eofChar returns the VEOF character of the terminal behind master (^D by
// default).
func eofChar(master *os.File) byte {
	var c byte = defaultEOF
	control(master, func(fd int) error {
		t, err := unix.IoctlGetTermios(fd, unix.TCGETS)
		if err == nil && t.Cc[unix.VEOF] != 0 {
			c = t.Cc[unix.VEOF]
		}
		return err
	})
	return c
}

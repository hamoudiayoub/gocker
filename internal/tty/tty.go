// Package tty provides the pseudo-terminal plumbing of `run -t` and
// `exec -t`: allocating a pty pair (github.com/creack/pty), putting the
// user's terminal in raw mode (golang.org/x/term) and proxying bytes and
// window-size changes between the user's terminal and the pty master.
//
// The pty slave becomes the container process's stdin, stdout and stderr and
// its controlling terminal (runtime.StartOptions with Config.TTY set does
// Setsid + Setctty); the master stays with the CLI or the shim.
//
// The master returned by Open is non-blocking and registered with Go's
// poller (creack/pty hands it over in blocking mode): closing it interrupts
// a Read in progress, which a blocking descriptor would not.
//
// Every terminal ioctl goes through (*os.File).SyscallConn rather than Fd,
// which would switch a pollable file (and the open file description it
// shares with other processes, the user's shell included) to blocking mode.
//
// Only Linux is supported: elsewhere Open fails, IsTerminal reports false
// and MakeRaw and CopySize do nothing.
//
// PHASE 5 CONTRACT — owned by the "tty" track. internal/cli, internal/shim
// and internal/nsenter rely on the exported API below; keep these signatures.
package tty

import (
	"errors"
	"io"
	"os"
	"sync/atomic"
)

// Pair is an open pseudo-terminal.
type Pair struct {
	// Master is kept by gocker; reading it gives the container's output.
	Master *os.File
	// Slave is handed to the container process as its stdio and
	// controlling terminal; close it in gocker once the process has started.
	Slave *os.File
}

// Open allocates a new pseudo-terminal pair. Both ends are close-on-exec;
// the slave is opened without becoming the caller's controlling terminal.
func Open() (*Pair, error) { return open() }

// Close closes both ends (either may already be closed).
func (p *Pair) Close() error {
	var errs []error
	for _, f := range []*os.File{p.Master, p.Slave} {
		if f == nil {
			continue
		}
		if err := f.Close(); err != nil && !errors.Is(err, os.ErrClosed) {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// IsTerminal reports whether f is a terminal.
func IsTerminal(f *os.File) bool { return f != nil && isTerminal(f) }

// MakeRaw puts the terminal f in raw mode and returns a function restoring
// its previous state. It is a no-op (restore does nothing) when f is not a
// terminal. The restore function may be called several times; only the
// first call does anything.
func MakeRaw(f *os.File) (restore func(), err error) {
	if !IsTerminal(f) {
		return func() {}, nil
	}
	return makeRaw(f)
}

// CopySize copies the window size of terminal from to the pty master to.
// Nothing happens when from is not a terminal.
func CopySize(from, to *os.File) error {
	if !IsTerminal(from) || to == nil {
		return nil
	}
	return copySize(from, to)
}

// Proxy connects the user's side to the pty master until the container
// side is closed: it copies in → master (when in is non-nil) and
// master → out, and, when term is a terminal, sets the master's size from
// term at start and on every SIGWINCH. It returns once master reports EOF
// or EIO (every slave descriptor closed), after out has received
// everything; copying from in stops then too.
//
// Details:
//   - in is copied by a goroutine that Proxy does not wait for: a Read of
//     in that is blocked when Proxy returns is abandoned, and what it reads
//     afterwards is dropped.
//   - When in reaches EOF, the terminal's end-of-file character (VEOF,
//     normally ^D) is written to the master, so that a program reading the
//     terminal in canonical mode sees EOF, like `cat` after ^D.
//   - EOF and EIO from the master end the copy normally (nil error). If
//     writing to out fails, the master is still drained, so that the
//     container never blocks on a full terminal, and the first write error
//     is returned.
//   - Proxy does not close master: the caller does, after Proxy returns.
func Proxy(master *os.File, in io.Reader, out io.Writer, term *os.File) error {
	if master == nil {
		return errors.New("tty: proxy: no pty master")
	}
	if IsTerminal(term) {
		// Watch first, so that no resize falls between the copy and the watch.
		stop := watchResize(term, master)
		defer stop()
		_ = CopySize(term, master) // best effort: a 0x0 size is not fatal
	}
	var done atomic.Bool
	defer done.Store(true)
	if in != nil {
		go copyInput(master, in, &done)
	}
	return copyOutput(out, master)
}

// copyOutput copies master to out until EOF or EIO.
func copyOutput(out io.Writer, master *os.File) error {
	buf := make([]byte, 32*1024)
	var werr error
	for {
		n, err := master.Read(buf)
		if n > 0 && werr == nil && out != nil {
			if _, err := out.Write(buf[:n]); err != nil {
				werr = err
			}
		}
		if err != nil {
			if errors.Is(err, io.EOF) || isEIO(err) {
				return werr
			}
			if werr != nil {
				return werr
			}
			return err
		}
	}
}

// copyInput copies in to master until EOF or an error, or until done is
// set, then sends VEOF on EOF.
func copyInput(master *os.File, in io.Reader, done *atomic.Bool) {
	buf := make([]byte, 32*1024)
	for {
		n, err := in.Read(buf)
		if done.Load() {
			return
		}
		if n > 0 {
			if _, werr := master.Write(buf[:n]); werr != nil {
				return
			}
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				master.Write([]byte{eofChar(master)})
			}
			return
		}
	}
}

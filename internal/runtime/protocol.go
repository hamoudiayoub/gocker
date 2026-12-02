package runtime

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"strconv"
	"unicode/utf8"
)

// The init child receives two pipes, in this order, through ExtraFiles.
const (
	// SyncFD is the read end of the sync pipe in the child. The parent
	// writes one byte (the go signal) then closes it; EOF without that
	// byte means the parent gave up and the child must exit quietly.
	SyncFD = 3
	// ErrorFD is the write end of the error pipe in the child. The child
	// marks it close-on-exec: a successful execve closes it, which the
	// parent reads as EOF without data. On failure the child writes one
	// report (see WriteInitError) and exits with the same code.
	ErrorFD = 4
)

// Exit codes of an init child that failed before execve.
const (
	// ExitSetupFailed covers every failure other than the two below.
	ExitSetupFailed = 125
	// ExitNotExecutable: the program exists but cannot be executed
	// (permission denied, exec format error...).
	ExitNotExecutable = 126
	// ExitNotFound: the program was not found in the container PATH.
	ExitNotFound = 127
)

// goSignal is the byte Resume writes on the sync pipe.
const goSignal byte = 'G'

// maxReport bounds an error report to PIPE_BUF bytes so that the child
// writes it atomically with a single write(2).
const maxReport = 4096

// ErrAborted is returned by ReceiveGo when the parent closed the sync pipe
// without sending the go signal.
var ErrAborted = errors.New("runtime: sync pipe closed without the go signal")

// SendGo writes the go signal (parent side).
func SendGo(w io.Writer) error {
	if _, err := w.Write([]byte{goSignal}); err != nil {
		return fmt.Errorf("runtime: send go signal: %w", err)
	}
	return nil
}

// ReceiveGo blocks until the go signal arrives on r (child side). It returns
// ErrAborted on EOF, and another error for an unexpected byte or a read error.
func ReceiveGo(r io.Reader) error {
	var b [1]byte
	n, err := io.ReadFull(r, b[:])
	switch {
	case n == 1 && b[0] == goSignal:
		return nil
	case n == 1:
		return fmt.Errorf("runtime: unexpected byte %q on the sync pipe", b[0])
	case errors.Is(err, io.EOF):
		return ErrAborted
	default:
		return fmt.Errorf("runtime: read sync pipe: %w", err)
	}
}

// WriteInitError writes a setup failure report on the error pipe (child
// side). The wire format is the decimal exit code, a newline, then the
// message (UTF-8, may span several lines):
//
//	127\nexec: "foo": executable file not found in $PATH
//
// A code outside 1..255 is sent as 125. The report is truncated to 4096
// bytes (PIPE_BUF) so that it is written atomically.
func WriteInitError(w io.Writer, code int, msg string) error {
	if _, err := w.Write(encodeInitError(code, msg)); err != nil {
		return fmt.Errorf("runtime: write error report: %w", err)
	}
	return nil
}

// ReadInitError reads the error pipe until EOF (parent side). It returns
// (nil, nil) when the pipe was closed without data, i.e. execve succeeded,
// and the decoded report otherwise. A malformed report is returned as an
// InitError with code 125 that quotes it.
func ReadInitError(r io.Reader) (*InitError, error) {
	data, err := io.ReadAll(io.LimitReader(r, maxReport))
	if err != nil {
		return nil, fmt.Errorf("runtime: read init error pipe: %w", err)
	}
	return decodeInitError(data), nil
}

func encodeInitError(code int, msg string) []byte {
	if code < 1 || code > 255 {
		code = ExitSetupFailed
	}
	head := strconv.Itoa(code) + "\n"
	if budget := maxReport - len(head); len(msg) > budget {
		const ellipsis = "..."
		cut := budget - len(ellipsis)
		for cut > 0 && !utf8.RuneStart(msg[cut]) {
			cut--
		}
		msg = msg[:cut] + ellipsis
	}
	return []byte(head + msg)
}

func decodeInitError(data []byte) *InitError {
	if len(data) == 0 {
		return nil
	}
	head, msg, found := bytes.Cut(data, []byte("\n"))
	code, err := strconv.Atoi(string(head))
	if !found || err != nil || code < 1 || code > 255 {
		return &InitError{
			ExitCode: ExitSetupFailed,
			Message:  fmt.Sprintf("container init: malformed error report %q", data),
		}
	}
	if len(msg) == 0 {
		return &InitError{ExitCode: code, Message: fmt.Sprintf("container init failed (exit code %d)", code)}
	}
	return &InitError{ExitCode: code, Message: string(msg)}
}

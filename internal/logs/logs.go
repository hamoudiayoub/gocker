// Package logs writes and reads container.log in Docker's json-file format:
// one JSON object per line, {"log":"hello\n","stream":"stdout","time":"..."}.
//
// The shim writes: Open the file, hand Stream(Stdout) and Stream(Stderr) to
// the copiers of the container's output, Close once both are done. Output
// is cut into one entry per line (the newline is kept in "log"); a line
// longer than 16 KiB is split into several entries, and a last line without
// newline is written by Close. "time" is the UTC time the data was received,
// RFC 3339 with nanoseconds.
//
// The CLI reads: Read prints the entries of a file, optionally only the last
// ones (Tail), with timestamps, and follows the file while the container runs
// (Follow + Done). Read only prints complete lines: a JSON line that is still
// being appended is picked up once complete, and a damaged line is skipped.
//
// PHASE 2 CONTRACT — owned by the "cli + logs" track. internal/shim writes
// with Open/Stream/Close; internal/cli reads with Read. Keep these signatures.
package logs

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"sync"
	"time"
	"unicode/utf8"
)

// Stream names.
const (
	Stdout = "stdout"
	Stderr = "stderr"
)

// maxLine is the longest "log" value without its newline: a longer line is
// split into entries of at most maxLine bytes, like Docker's json-file driver.
const maxLine = 16 * 1024

// filePerm is the mode of a new log file.
const filePerm = 0o640

// TimestampFormat is the format of the timestamps printed by Read: RFC 3339
// with nanoseconds, fixed width so that lines align (Docker's
// RFC3339NanoFixed).
const TimestampFormat = "2006-01-02T15:04:05.000000000Z07:00"

// Hooks replaced by tests.
var (
	// now is the clock of Writer.
	now = time.Now
	// pollInterval is how often Read looks for new data with Follow.
	pollInterval = 100 * time.Millisecond
	// tailChunk is the block size of the backward scan of Tail.
	tailChunk = 32 * 1024
)

// Entry is one line of container.log.
type Entry struct {
	Log    string    `json:"log"`
	Stream string    `json:"stream"`
	Time   time.Time `json:"time"`
}

// Writer appends entries to one log file. It is safe for concurrent use by
// the stdout and stderr copiers.
//
// A failed write to the file does not fail the stream writers: the
// container must never block because its log cannot be written. The first
// such error is returned by Close.
type Writer struct {
	mu      sync.Mutex
	f       *os.File
	path    string
	partial map[string][]byte // incomplete last line of each stream
	order   []string          // streams in order of first use, flushed in that order by Close
	err     error             // first write error
	closed  bool
}

// Open opens (creating or appending to) the log file at path.
//
// The file is opened with O_APPEND and created with mode 0640. If an
// earlier writer died in the middle of a line, that line is terminated so
// that the new entries start on a line of their own.
func Open(path string) (*Writer, error) {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_APPEND, filePerm)
	if err != nil {
		return nil, fmt.Errorf("open log %s: %w", path, err)
	}
	if err := terminateLastLine(f, path); err != nil {
		f.Close()
		return nil, err
	}
	return &Writer{f: f, path: path, partial: map[string][]byte{}}, nil
}

// terminateLastLine appends a newline to f when it does not end with one.
func terminateLastLine(f *os.File, path string) error {
	fi, err := f.Stat()
	if err != nil {
		return fmt.Errorf("stat log %s: %w", path, err)
	}
	if fi.Size() == 0 {
		return nil
	}
	r, err := os.Open(path)
	if err != nil {
		return fmt.Errorf("open log %s: %w", path, err)
	}
	defer r.Close()
	last := make([]byte, 1)
	if _, err := r.ReadAt(last, fi.Size()-1); err != nil {
		return fmt.Errorf("read log %s: %w", path, err)
	}
	if last[0] == '\n' {
		return nil
	}
	if _, err := f.Write([]byte{'\n'}); err != nil {
		return fmt.Errorf("write log %s: %w", path, err)
	}
	return nil
}

// Stream returns an io.Writer for stream (Stdout or Stderr). Output is split
// into one entry per line; a partial line is kept until its newline arrives,
// it grows beyond 16 KiB, or Close is called.
//
// Writing after Close fails with os.ErrClosed.
func (w *Writer) Stream(stream string) io.Writer { return &streamWriter{w: w, stream: stream} }

type streamWriter struct {
	w      *Writer
	stream string
}

func (s *streamWriter) Write(p []byte) (int, error) {
	if err := s.w.write(s.stream, p); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (w *Writer) write(stream string, p []byte) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.closed {
		return fmt.Errorf("write log %s: %w", w.path, os.ErrClosed)
	}
	buf, seen := w.partial[stream]
	if !seen {
		w.order = append(w.order, stream)
	}
	buf = append(buf, p...)
	t := now().UTC()
	var out []byte
	for {
		n := entryLength(buf)
		if n == 0 {
			break
		}
		out = appendEntry(out, buf[:n], stream, t)
		buf = buf[n:]
	}
	// Move the incomplete line to the front of its own buffer.
	w.partial[stream] = append(w.partial[stream][:0], buf...)
	w.flush(out)
	return nil
}

// entryLength returns the length of the first complete entry of buf: a line
// with its newline when it fits in maxLine, maxLine bytes (or a little less,
// so as not to cut a UTF-8 sequence) of a longer line, or 0 when buf holds
// only the beginning of a line.
func entryLength(buf []byte) int {
	i := bytes.IndexByte(buf, '\n')
	if i >= 0 && i <= maxLine {
		return i + 1
	}
	if len(buf) <= maxLine {
		return 0
	}
	n := maxLine
	for k := 0; k < utf8.UTFMax-1 && !utf8.RuneStart(buf[n]); k++ {
		n--
	}
	return n
}

// appendEntry appends the JSON line of one entry to out.
func appendEntry(out, line []byte, stream string, t time.Time) []byte {
	data, err := json.Marshal(Entry{Log: string(line), Stream: stream, Time: t})
	if err != nil { // cannot happen: strings and times always encode
		return out
	}
	out = append(out, data...)
	return append(out, '\n')
}

// flush writes out to the file in one write, recording the first error.
func (w *Writer) flush(out []byte) {
	if len(out) == 0 {
		return
	}
	if _, err := w.f.Write(out); err != nil && w.err == nil {
		w.err = fmt.Errorf("write log %s: %w", w.path, err)
	}
}

// Close flushes partial lines and closes the file.
//
// It returns the first error met while writing, if any. Closing twice is
// not an error.
func (w *Writer) Close() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.closed {
		return nil
	}
	w.closed = true
	t := now().UTC()
	var out []byte
	for _, s := range w.order {
		if b := w.partial[s]; len(b) > 0 {
			out = appendEntry(out, b, s, t)
		}
	}
	w.partial = nil
	w.flush(out)
	err := w.f.Close()
	if w.err != nil {
		return w.err
	}
	if err != nil {
		return fmt.Errorf("close log %s: %w", w.path, err)
	}
	return nil
}

// ReadOptions control Read.
type ReadOptions struct {
	// Follow keeps reading new entries as they are appended.
	Follow bool
	// Tail prints only the last Tail entries; negative means all.
	Tail int
	// Timestamps prefixes each line with its RFC 3339 nano timestamp.
	Timestamps bool
	// Done, when Follow is set, is polled; once it returns true and the end
	// of the file has been reached, Read returns (the container stopped).
	Done func() bool
}

// Read copies the entries of the log file at path to stdout or stderr
// according to their stream. A missing file is an empty log. It returns
// when the end is reached (or, with Follow, when Done reports true or ctx
// is cancelled).
//
// Entries of a stream other than Stderr go to stdout. Timestamps use
// TimestampFormat, in UTC, followed by a space. With Follow, the file is
// polled every 100 ms; a nil Done means follow until ctx is cancelled, in
// which case Read returns ctx.Err(). Lines that are not valid entries are
// skipped (they still count for Tail).
func Read(ctx context.Context, path string, opts ReadOptions, stdout, stderr io.Writer) error {
	out := newOutput(stdout, stderr, opts.Timestamps)
	err := read(ctx, path, opts, out)
	if ferr := out.flush(); err == nil {
		err = ferr
	}
	return err
}

func read(ctx context.Context, path string, opts ReadOptions, out *output) error {
	f, err := openLog(path)
	if err != nil {
		return err
	}
	tail := opts.Tail
	if f == nil {
		if !opts.Follow {
			return nil
		}
		if f, err = waitForFile(ctx, path, opts.Done); f == nil || err != nil {
			return err
		}
		tail = -1 // everything in a file that did not exist yet is new
	}
	defer f.Close()

	fi, err := f.Stat()
	if err != nil {
		return fmt.Errorf("stat log %s: %w", path, err)
	}
	size := fi.Size()
	start, err := tailStart(f, size, tail)
	if err != nil {
		return fmt.Errorf("read log %s: %w", path, err)
	}

	if !opts.Follow {
		lr := newLineReader(io.NewSectionReader(f, start, size-start))
		return lr.drain(out.line)
	}

	if _, err := f.Seek(start, io.SeekStart); err != nil {
		return fmt.Errorf("seek log %s: %w", path, err)
	}
	lr := newLineReader(f)
	timer := time.NewTimer(pollInterval)
	defer timer.Stop()
	for {
		if err := lr.drain(out.line); err != nil {
			return err
		}
		if err := out.flush(); err != nil {
			return err
		}
		if opts.Done != nil && opts.Done() {
			// The writer may have appended its last entries between our
			// end of file and Done: read once more.
			return lr.drain(out.line)
		}
		timer.Reset(pollInterval)
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-timer.C:
		}
	}
}

// openLog opens path for reading; a missing file yields nil, nil.
func openLog(path string) (*os.File, error) {
	f, err := os.Open(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("open log %s: %w", path, err)
	}
	return f, nil
}

// waitForFile polls until path exists. It returns nil, nil when done
// reports true first, and ctx.Err() when ctx is cancelled.
func waitForFile(ctx context.Context, path string, done func() bool) (*os.File, error) {
	timer := time.NewTimer(pollInterval)
	defer timer.Stop()
	for {
		if done != nil && done() {
			return openLog(path) // it may have appeared meanwhile
		}
		timer.Reset(pollInterval)
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-timer.C:
		}
		f, err := openLog(path)
		if f != nil || err != nil {
			return f, err
		}
	}
}

// tailStart returns the offset of the first of the last n complete lines
// among the first size bytes of f (0 when there are fewer, or when n is
// negative). The bytes after the last newline are a line being written:
// they do not count.
func tailStart(f io.ReaderAt, size int64, n int) (int64, error) {
	if n < 0 {
		return 0, nil
	}
	buf := make([]byte, tailChunk)
	newlines := 0
	for pos := size; pos > 0; {
		k := int64(len(buf))
		if pos < k {
			k = pos
		}
		pos -= k
		if _, err := f.ReadAt(buf[:k], pos); err != nil && !errors.Is(err, io.EOF) {
			return 0, err
		}
		for i := k - 1; i >= 0; i-- {
			if buf[i] != '\n' {
				continue
			}
			// The first newline found ends the last complete line; the
			// (n+1)-th one ends the line before the n wanted.
			if newlines++; newlines == n+1 {
				return pos + i + 1, nil
			}
		}
	}
	return 0, nil
}

// lineReader reads complete lines from src, keeping an incomplete last
// line until the rest of it arrives.
type lineReader struct {
	src     io.Reader
	pending []byte
	chunk   []byte
}

func newLineReader(src io.Reader) *lineReader {
	return &lineReader{src: src, chunk: make([]byte, 32*1024)}
}

// drain reads src until EOF and calls fn with each complete line, without
// its newline. fn must not keep the slice.
func (lr *lineReader) drain(fn func([]byte) error) error {
	for {
		n, err := lr.src.Read(lr.chunk)
		if n > 0 {
			lr.pending = append(lr.pending, lr.chunk[:n]...)
			rest := lr.pending
			for {
				i := bytes.IndexByte(rest, '\n')
				if i < 0 {
					break
				}
				if ferr := fn(rest[:i]); ferr != nil {
					return ferr
				}
				rest = rest[i+1:]
			}
			lr.pending = append(lr.pending[:0], rest...)
		}
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("read log: %w", err)
		}
	}
}

// output routes entries to stdout and stderr. Both are buffered; switching
// from one to the other flushes the first, so that the order of the entries
// is kept when both end up on the same terminal.
type output struct {
	stdout, stderr *bufio.Writer
	last           *bufio.Writer
	timestamps     bool
}

func newOutput(stdout, stderr io.Writer, timestamps bool) *output {
	return &output{stdout: bufio.NewWriter(stdout), stderr: bufio.NewWriter(stderr), timestamps: timestamps}
}

// line prints one line of the log file; a line that is not an entry is skipped.
func (o *output) line(b []byte) error {
	if len(bytes.TrimSpace(b)) == 0 {
		return nil
	}
	var e Entry
	if err := json.Unmarshal(b, &e); err != nil {
		return nil
	}
	w := o.stdout
	if e.Stream == Stderr {
		w = o.stderr
	}
	if o.last != nil && o.last != w {
		if err := o.last.Flush(); err != nil {
			return err
		}
	}
	o.last = w
	if o.timestamps {
		w.WriteString(e.Time.UTC().Format(TimestampFormat))
		w.WriteByte(' ')
	}
	_, err := w.WriteString(e.Log)
	return err
}

func (o *output) flush() error {
	if err := o.stdout.Flush(); err != nil {
		return err
	}
	return o.stderr.Flush()
}

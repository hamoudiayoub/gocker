package logs

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"
)

var testTime = time.Date(2026, 12, 2, 12, 0, 0, 123456789, time.UTC)

// fixClock makes Writer stamp every entry with testTime.
func fixClock(t *testing.T) {
	t.Helper()
	old := now
	now = func() time.Time { return testTime.In(time.FixedZone("X", 3600)) }
	t.Cleanup(func() { now = old })
}

func fastPoll(t *testing.T) {
	t.Helper()
	old := pollInterval
	pollInterval = 5 * time.Millisecond
	t.Cleanup(func() { pollInterval = old })
}

func logPath(t *testing.T) string {
	t.Helper()
	return filepath.Join(t.TempDir(), "container.log")
}

// readEntries parses every line of the file at path.
func readEntries(t *testing.T, path string) []Entry {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(data) > 0 && data[len(data)-1] != '\n' {
		t.Fatalf("log does not end with a newline: %q", data)
	}
	var out []Entry
	for _, line := range strings.SplitAfter(string(data), "\n") {
		if line == "" {
			continue
		}
		var e Entry
		if err := json.Unmarshal([]byte(line), &e); err != nil {
			t.Fatalf("invalid line %q: %v", line, err)
		}
		out = append(out, e)
	}
	return out
}

func mustOpen(t *testing.T, path string) *Writer {
	t.Helper()
	w, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	return w
}

func write(t *testing.T, w *Writer, stream, s string) {
	t.Helper()
	n, err := w.Stream(stream).Write([]byte(s))
	if err != nil || n != len(s) {
		t.Fatalf("Write(%q) = %d, %v", s, n, err)
	}
}

func TestWriterFormat(t *testing.T) {
	fixClock(t)
	path := logPath(t)
	w := mustOpen(t, path)
	write(t, w, Stdout, "tick 1\n")
	write(t, w, Stderr, "a <b> & \"c\"\n")
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	want := `{"log":"tick 1\n","stream":"stdout","time":"2026-12-02T12:00:00.123456789Z"}` + "\n" +
		`{"log":"a ` + `\` + `u003cb` + `\` + `u003e ` + `\` + `u0026 \"c\"\n","stream":"stderr","time":"2026-12-02T12:00:00.123456789Z"}` + "\n"
	if string(data) != want {
		t.Errorf("log file =\n%s\nwant\n%s", data, want)
	}
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if perm := fi.Mode().Perm(); perm&^filePerm != 0 {
		t.Errorf("mode %v, want at most %v", perm, os.FileMode(filePerm))
	}
}

func TestWriterSplitsLines(t *testing.T) {
	fixClock(t)
	path := logPath(t)
	w := mustOpen(t, path)
	write(t, w, Stdout, "a\nb")
	write(t, w, Stderr, "x\n")
	write(t, w, Stdout, "c\nd\n\ne")
	write(t, w, Stderr, "no newline")
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, e := range readEntries(t, path) {
		got = append(got, e.Stream+":"+e.Log)
		if !e.Time.Equal(testTime) {
			t.Errorf("time %v, want %v", e.Time, testTime)
		}
	}
	// Close flushes partial lines in the order streams were first used.
	want := []string{"stdout:a\n", "stderr:x\n", "stdout:bc\n", "stdout:d\n", "stdout:\n", "stdout:e", "stderr:no newline"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("entries %q, want %q", got, want)
	}
}

func TestWriterLongLines(t *testing.T) {
	path := logPath(t)
	w := mustOpen(t, path)
	long := strings.Repeat("x", 40*1024)
	write(t, w, Stdout, long)
	// Two full chunks are written at once, the rest waits for more.
	if got := len(readEntries(t, path)); got != 2 {
		t.Errorf("%d entries before Close, want 2", got)
	}
	// A line of exactly maxLine bytes plus newline is one entry.
	exact := strings.Repeat("y", maxLine)
	write(t, w, Stdout, "\n"+exact+"\n")
	write(t, w, Stdout, strings.Repeat("z", maxLine)) // kept: not beyond the limit
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	entries := readEntries(t, path)
	var lens []int
	var all strings.Builder
	for _, e := range entries {
		lens = append(lens, len(e.Log))
		all.WriteString(e.Log)
	}
	want := []int{maxLine, maxLine, 40*1024 - 2*maxLine + 1, maxLine + 1, maxLine}
	if !reflect.DeepEqual(lens, want) {
		t.Errorf("entry lengths %v, want %v", lens, want)
	}
	if all.String() != long+"\n"+exact+"\n"+strings.Repeat("z", maxLine) {
		t.Error("concatenated entries differ from the output")
	}
}

func TestWriterDoesNotCutRunes(t *testing.T) {
	path := logPath(t)
	w := mustOpen(t, path)
	// "x" then 2-byte runes: byte maxLine falls in the middle of a rune.
	s := "x" + strings.Repeat("é", maxLine) + "\n"
	write(t, w, Stdout, s)
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	var all strings.Builder
	entries := readEntries(t, path)
	if len(entries) < 2 {
		t.Fatalf("%d entries, want the line split", len(entries))
	}
	for i, e := range entries {
		if !utf8.ValidString(e.Log) || strings.ContainsRune(e.Log, utf8.RuneError) {
			t.Errorf("entry %d is not clean UTF-8", i)
		}
		if len(e.Log) > maxLine {
			t.Errorf("entry %d has %d bytes", i, len(e.Log))
		}
		all.WriteString(e.Log)
	}
	if all.String() != s {
		t.Error("concatenated entries differ from the output")
	}
}

func TestWriterConcurrent(t *testing.T) {
	path := logPath(t)
	w := mustOpen(t, path)
	const n = 500
	var wg sync.WaitGroup
	for _, stream := range []string{Stdout, Stderr} {
		wg.Add(1)
		go func(stream string) {
			defer wg.Done()
			sw := w.Stream(stream)
			for i := 0; i < n; i++ {
				// Lines arrive in pieces, as from a pipe.
				fmt.Fprintf(sw, "%s line", stream)
				fmt.Fprintf(sw, " %d\n", i)
			}
		}(stream)
	}
	wg.Wait()
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	next := map[string]int{}
	for _, e := range readEntries(t, path) {
		want := fmt.Sprintf("%s line %d\n", e.Stream, next[e.Stream])
		if e.Log != want {
			t.Fatalf("entry %q, want %q", e.Log, want)
		}
		next[e.Stream]++
	}
	if next[Stdout] != n || next[Stderr] != n {
		t.Errorf("counts %v, want %d each", next, n)
	}
}

func TestWriterAppendsAndRepairs(t *testing.T) {
	path := logPath(t)
	w := mustOpen(t, path)
	write(t, w, Stdout, "first\n")
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	// A writer that died in the middle of a line.
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0)
	if err != nil {
		t.Fatal(err)
	}
	f.WriteString(`{"log":"cut`)
	f.Close()

	w = mustOpen(t, path)
	write(t, w, Stdout, "second\n")
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	var out, errb bytes.Buffer
	if err := Read(context.Background(), path, ReadOptions{Tail: -1}, &out, &errb); err != nil {
		t.Fatal(err)
	}
	if out.String() != "first\nsecond\n" || errb.Len() != 0 {
		t.Errorf("stdout %q, stderr %q", out.String(), errb.String())
	}
}

func TestWriterClose(t *testing.T) {
	w := mustOpen(t, logPath(t))
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Errorf("second Close: %v", err)
	}
	if _, err := w.Stream(Stdout).Write([]byte("late\n")); !errors.Is(err, os.ErrClosed) {
		t.Errorf("Write after Close: %v, want os.ErrClosed", err)
	}
	if _, err := Open(filepath.Join(t.TempDir(), "missing", "container.log")); err == nil {
		t.Error("Open in a missing directory succeeded")
	}
}

// writeLog creates a log with the given (stream, text) pairs written in order.
func writeLog(t *testing.T, pairs ...string) string {
	t.Helper()
	path := logPath(t)
	w := mustOpen(t, path)
	for i := 0; i+1 < len(pairs); i += 2 {
		write(t, w, pairs[i], pairs[i+1])
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return path
}

func readAll(t *testing.T, path string, opts ReadOptions) (string, string) {
	t.Helper()
	var out, errb bytes.Buffer
	if err := Read(context.Background(), path, opts, &out, &errb); err != nil {
		t.Fatal(err)
	}
	return out.String(), errb.String()
}

func tickerLog(t *testing.T) string {
	t.Helper()
	return writeLog(t,
		Stdout, "tick 1\n", Stdout, "tick 2\n", Stdout, "tick 3\n", Stderr, "tock 3\n",
		Stdout, "tick 4\n", Stdout, "tick 5\n")
}

func TestReadAll(t *testing.T) {
	path := tickerLog(t)
	out, errOut := readAll(t, path, ReadOptions{Tail: -1})
	if out != "tick 1\ntick 2\ntick 3\ntick 4\ntick 5\n" || errOut != "tock 3\n" {
		t.Errorf("stdout %q, stderr %q", out, errOut)
	}
}

func TestReadTail(t *testing.T) {
	path := tickerLog(t)
	for _, chunk := range []int{3, 32 * 1024} {
		tailChunk = chunk
		for _, tc := range []struct {
			n           int
			out, errOut string
		}{
			{0, "", ""},
			{1, "tick 5\n", ""},
			{2, "tick 4\ntick 5\n", ""},
			{3, "tick 4\ntick 5\n", "tock 3\n"},
			{6, "tick 1\ntick 2\ntick 3\ntick 4\ntick 5\n", "tock 3\n"},
			{100, "tick 1\ntick 2\ntick 3\ntick 4\ntick 5\n", "tock 3\n"},
			{-1, "tick 1\ntick 2\ntick 3\ntick 4\ntick 5\n", "tock 3\n"},
		} {
			out, errOut := readAll(t, path, ReadOptions{Tail: tc.n})
			if out != tc.out || errOut != tc.errOut {
				t.Errorf("chunk %d, tail %d: stdout %q, stderr %q; want %q, %q", chunk, tc.n, out, errOut, tc.out, tc.errOut)
			}
		}
	}
	tailChunk = 32 * 1024
}

func TestTailStart(t *testing.T) {
	defer func() { tailChunk = 32 * 1024 }()
	for _, chunk := range []int{1, 2, 7, 1024} {
		tailChunk = chunk
		for _, tc := range []struct {
			data string
			n    int
			want int64
		}{
			{"", 0, 0},
			{"", 3, 0},
			{"a\nb\nc\n", 0, 6},
			{"a\nb\nc\n", 1, 4},
			{"a\nb\nc\n", 2, 2},
			{"a\nb\nc\n", 3, 0},
			{"a\nb\nc\n", 9, 0},
			{"a\nb\nc\n", -1, 0},
			{"a\nb\npart", 0, 4}, // the partial line does not count
			{"a\nb\npart", 1, 2},
			{"part", 0, 0},
			{"part", 1, 0},
		} {
			got, err := tailStart(strings.NewReader(tc.data), int64(len(tc.data)), tc.n)
			if err != nil || got != tc.want {
				t.Errorf("chunk %d: tailStart(%q, %d) = %d, %v; want %d", chunk, tc.data, tc.n, got, err, tc.want)
			}
		}
	}
}

func TestReadTimestamps(t *testing.T) {
	fixClock(t)
	path := writeLog(t, Stdout, "a\n", Stderr, "b\n")
	out, errOut := readAll(t, path, ReadOptions{Tail: -1, Timestamps: true})
	if out != "2026-12-02T12:00:00.123456789Z a\n" || errOut != "2026-12-02T12:00:00.123456789Z b\n" {
		t.Errorf("stdout %q, stderr %q", out, errOut)
	}
	// Fixed width: trailing zeros of the nanoseconds are kept.
	old := now
	now = func() time.Time { return time.Date(2026, 1, 2, 3, 4, 5, 100, time.UTC) }
	defer func() { now = old }()
	path = writeLog(t, Stdout, "c\n")
	if out, _ := readAll(t, path, ReadOptions{Tail: -1, Timestamps: true}); out != "2026-01-02T03:04:05.000000100Z c\n" {
		t.Errorf("stdout %q", out)
	}
}

func TestReadMissingFile(t *testing.T) {
	path := logPath(t)
	out, errOut := readAll(t, path, ReadOptions{Tail: -1})
	if out != "" || errOut != "" {
		t.Errorf("stdout %q, stderr %q", out, errOut)
	}
	out, _ = readAll(t, path, ReadOptions{Tail: 3, Follow: true, Done: func() bool { return true }})
	if out != "" {
		t.Errorf("stdout %q", out)
	}
}

func TestReadSkipsDamagedAndPartialLines(t *testing.T) {
	path := tickerLog(t)
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0)
	if err != nil {
		t.Fatal(err)
	}
	f.WriteString("not json\n\n")
	f.WriteString(`{"log":"tick 6\n","stream":"stdout","time":"2026-12-02T12:00:00Z"}` + "\n")
	f.WriteString(`{"log":"tick 7\n","stream":"std`) // being written
	f.Close()
	out, errOut := readAll(t, path, ReadOptions{Tail: -1})
	if out != "tick 1\ntick 2\ntick 3\ntick 4\ntick 5\ntick 6\n" || errOut != "tock 3\n" {
		t.Errorf("stdout %q, stderr %q", out, errOut)
	}
	if out, _ := readAll(t, path, ReadOptions{Tail: 1}); out != "tick 6\n" {
		t.Errorf("tail 1: stdout %q", out)
	}
	// The damaged and empty lines count for Tail.
	if out, _ := readAll(t, path, ReadOptions{Tail: 3}); out != "tick 6\n" {
		t.Errorf("tail 3: stdout %q", out)
	}
	if out, _ := readAll(t, path, ReadOptions{Tail: 4}); out != "tick 5\ntick 6\n" {
		t.Errorf("tail 4: stdout %q", out)
	}
}

func TestReadKeepsOrderOnOneWriter(t *testing.T) {
	path := tickerLog(t)
	var both bytes.Buffer
	if err := Read(context.Background(), path, ReadOptions{Tail: -1}, &both, &both); err != nil {
		t.Fatal(err)
	}
	if both.String() != "tick 1\ntick 2\ntick 3\ntock 3\ntick 4\ntick 5\n" {
		t.Errorf("output %q", both.String())
	}
}

// syncBuffer is a bytes.Buffer safe for a reader and a writer goroutine.
type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func waitUntil(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(2 * time.Millisecond)
	}
}

func TestReadFollow(t *testing.T) {
	fastPoll(t)
	path := logPath(t)
	w := mustOpen(t, path)
	write(t, w, Stdout, "old 1\nold 2\n")

	var done atomic.Bool
	var out, errOut syncBuffer
	result := make(chan error, 1)
	go func() {
		result <- Read(context.Background(), path, ReadOptions{Follow: true, Tail: 1, Done: done.Load}, &out, &errOut)
	}()
	waitUntil(t, "the tail", func() bool { return out.String() == "old 2\n" })

	write(t, w, Stdout, "new 1\n")
	write(t, w, Stderr, "err 1\n")
	waitUntil(t, "new entries", func() bool { return out.String() == "old 2\nnew 1\n" && errOut.String() == "err 1\n" })

	// A JSON line appended in two writes is printed once complete.
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0)
	if err != nil {
		t.Fatal(err)
	}
	f.WriteString(`{"log":"split\n","stre`)
	time.Sleep(4 * pollInterval)
	if got := out.String(); got != "old 2\nnew 1\n" {
		t.Errorf("partial JSON line printed: %q", got)
	}
	f.WriteString(`am":"stdout","time":"2026-12-02T12:00:00Z"}` + "\n")
	f.Close()
	waitUntil(t, "the completed line", func() bool { return out.String() == "old 2\nnew 1\nsplit\n" })

	select {
	case err := <-result:
		t.Fatalf("Read returned before Done: %v", err)
	default:
	}
	// Entries written right before Done are not lost.
	write(t, w, Stdout, "last\n")
	w.Close()
	done.Store(true)
	select {
	case err := <-result:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Read did not return after Done")
	}
	if got := out.String(); got != "old 2\nnew 1\nsplit\nlast\n" {
		t.Errorf("stdout %q", got)
	}
}

func TestReadFollowDoneAtOnce(t *testing.T) {
	path := tickerLog(t)
	var out, errOut bytes.Buffer
	err := Read(context.Background(), path, ReadOptions{Follow: true, Tail: -1, Done: func() bool { return true }}, &out, &errOut)
	if err != nil || out.String() != "tick 1\ntick 2\ntick 3\ntick 4\ntick 5\n" || errOut.String() != "tock 3\n" {
		t.Errorf("err %v, stdout %q, stderr %q", err, out.String(), errOut.String())
	}
}

func TestReadFollowCancel(t *testing.T) {
	fastPoll(t)
	path := tickerLog(t)
	ctx, cancel := context.WithCancel(context.Background())
	var out, errOut syncBuffer
	result := make(chan error, 1)
	go func() {
		result <- Read(ctx, path, ReadOptions{Follow: true, Tail: 0}, &out, &errOut)
	}()
	time.Sleep(4 * pollInterval)
	cancel()
	select {
	case err := <-result:
		if !errors.Is(err, context.Canceled) {
			t.Errorf("Read = %v, want context.Canceled", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Read did not return after cancel")
	}
	if out.String() != "" || errOut.String() != "" {
		t.Errorf("tail 0 printed stdout %q, stderr %q", out.String(), errOut.String())
	}
}

func TestReadFollowFileAppears(t *testing.T) {
	fastPoll(t)
	path := logPath(t)
	var done atomic.Bool
	var out, errOut syncBuffer
	result := make(chan error, 1)
	go func() {
		result <- Read(context.Background(), path, ReadOptions{Follow: true, Tail: 0, Done: done.Load}, &out, &errOut)
	}()
	time.Sleep(4 * pollInterval)
	w := mustOpen(t, path)
	write(t, w, Stdout, "hello\n")
	waitUntil(t, "the first entry", func() bool { return out.String() == "hello\n" })
	w.Close()
	done.Store(true)
	select {
	case err := <-result:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Read did not return after Done")
	}
}

type failWriter struct{}

func (failWriter) Write([]byte) (int, error) { return 0, errors.New("broken pipe") }

func TestReadOutputError(t *testing.T) {
	path := tickerLog(t)
	err := Read(context.Background(), path, ReadOptions{Tail: -1}, failWriter{}, failWriter{})
	if err == nil || !strings.Contains(err.Error(), "broken pipe") {
		t.Errorf("Read = %v, want the write error", err)
	}
}

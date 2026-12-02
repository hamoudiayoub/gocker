package runtime

import (
	"bytes"
	"errors"
	"io"
	"strings"
	"testing"
	"unicode/utf8"
)

func TestInitErrorRoundTrip(t *testing.T) {
	tests := []struct {
		code     int
		msg      string
		wantCode int
		wantMsg  string
	}{
		{127, `exec: "foo": executable file not found in $PATH`, 127, `exec: "foo": executable file not found in $PATH`},
		{126, "line one\nline two", 126, "line one\nline two"},
		{125, "", 125, "container init failed (exit code 125)"},
		{0, "zero is not a failure code", 125, "zero is not a failure code"},
		{300, "out of range", 125, "out of range"},
		{-1, "negative", 125, "negative"},
	}
	for _, tt := range tests {
		var buf bytes.Buffer
		if err := WriteInitError(&buf, tt.code, tt.msg); err != nil {
			t.Fatalf("WriteInitError: %v", err)
		}
		got, err := ReadInitError(&buf)
		if err != nil {
			t.Fatalf("ReadInitError: %v", err)
		}
		if got == nil || got.ExitCode != tt.wantCode || got.Message != tt.wantMsg {
			t.Errorf("round trip of (%d, %q) = %+v, want {%d %q}", tt.code, tt.msg, got, tt.wantCode, tt.wantMsg)
		}
	}
}

func TestWireFormat(t *testing.T) {
	got := string(encodeInitError(127, "not found"))
	if want := "127\nnot found"; got != want {
		t.Errorf("encodeInitError = %q, want %q", got, want)
	}
}

func TestReadInitErrorEOFIsSuccess(t *testing.T) {
	got, err := ReadInitError(strings.NewReader(""))
	if err != nil || got != nil {
		t.Errorf("ReadInitError(empty) = %+v, %v; want nil, nil", got, err)
	}
}

func TestReadInitErrorMalformed(t *testing.T) {
	for _, data := range []string{"oops", "abc\nmsg", "0\nmsg", "256\nmsg", "\nmsg"} {
		got, err := ReadInitError(strings.NewReader(data))
		if err != nil {
			t.Fatalf("ReadInitError(%q): %v", data, err)
		}
		if got == nil || got.ExitCode != ExitSetupFailed || !strings.Contains(got.Message, "malformed") {
			t.Errorf("ReadInitError(%q) = %+v, want a 125 malformed report", data, got)
		}
	}
}

func TestReadInitErrorReadFailure(t *testing.T) {
	boom := errors.New("boom")
	if _, err := ReadInitError(io.MultiReader(strings.NewReader("12"), errReader{boom})); !errors.Is(err, boom) {
		t.Errorf("ReadInitError error = %v, want %v", err, boom)
	}
}

func TestEncodeInitErrorTruncates(t *testing.T) {
	msg := strings.Repeat("é", maxReport) // 2 bytes per rune
	data := encodeInitError(125, msg)
	if len(data) > maxReport {
		t.Fatalf("report is %d bytes, want <= %d (PIPE_BUF)", len(data), maxReport)
	}
	if !utf8.Valid(data) {
		t.Error("truncation split a UTF-8 sequence")
	}
	got := decodeInitError(data)
	if got.ExitCode != 125 || !strings.HasSuffix(got.Message, "...") {
		t.Errorf("decoded truncated report = code %d, suffix %q", got.ExitCode, got.Message[len(got.Message)-5:])
	}
}

func TestSendReceiveGo(t *testing.T) {
	var buf bytes.Buffer
	if err := SendGo(&buf); err != nil {
		t.Fatal(err)
	}
	if buf.Len() != 1 {
		t.Fatalf("go signal is %d bytes, want 1", buf.Len())
	}
	if err := ReceiveGo(&buf); err != nil {
		t.Errorf("ReceiveGo after SendGo = %v", err)
	}
}

func TestReceiveGoAborted(t *testing.T) {
	if err := ReceiveGo(strings.NewReader("")); !errors.Is(err, ErrAborted) {
		t.Errorf("ReceiveGo(EOF) = %v, want ErrAborted", err)
	}
}

func TestReceiveGoProtocolErrors(t *testing.T) {
	if err := ReceiveGo(strings.NewReader("x")); err == nil || errors.Is(err, ErrAborted) {
		t.Errorf("ReceiveGo(wrong byte) = %v, want a non-abort error", err)
	}
	boom := errors.New("boom")
	if err := ReceiveGo(errReader{boom}); !errors.Is(err, boom) || errors.Is(err, ErrAborted) {
		t.Errorf("ReceiveGo(read error) = %v, want %v", err, boom)
	}
}

type errReader struct{ err error }

func (r errReader) Read([]byte) (int, error) { return 0, r.err }

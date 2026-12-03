package shim

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hamoudiayoub/gocker/internal/runtime"
)

func TestReportWireFormat(t *testing.T) {
	for _, tc := range []struct {
		err  error
		want string
	}{
		{nil, `{"ok":true}` + "\n"},
		{&runtime.InitError{ExitCode: 127, Message: `exec: "x": not found`}, `{"exitCode":127,"message":"exec: \"x\": not found"}` + "\n"},
		{errors.New("create cgroup: busy"), `{"exitCode":125,"message":"create cgroup: busy"}` + "\n"},
		{&runtime.InitError{ExitCode: 300, Message: "odd"}, `{"exitCode":125,"message":"odd"}` + "\n"},
		{&runtime.InitError{ExitCode: 126}, `{"exitCode":126,"message":"container failed to start (exit code 126)"}` + "\n"},
	} {
		var b bytes.Buffer
		if err := writeReport(&b, tc.err); err != nil {
			t.Fatal(err)
		}
		if b.String() != tc.want {
			t.Errorf("writeReport(%v) = %q, want %q", tc.err, b.String(), tc.want)
		}
	}
}

func TestReportRoundTrip(t *testing.T) {
	for _, tc := range []struct {
		in       error
		wantCode int // 0: success
		wantMsg  string
	}{
		{nil, 0, ""},
		{&runtime.InitError{ExitCode: 127, Message: "not found"}, 127, "not found"},
		{&runtime.InitError{ExitCode: 126, Message: "line 1\nline 2 \"quoted\" é"}, 126, "line 1\nline 2 \"quoted\" é"},
		{errors.New("plain"), 125, "plain"},
	} {
		var b bytes.Buffer
		if err := writeReport(&b, tc.in); err != nil {
			t.Fatal(err)
		}
		got := readReport(&b)
		if tc.wantCode == 0 {
			if got != nil {
				t.Errorf("round trip of success = %v", got)
			}
			continue
		}
		var ie *runtime.InitError
		if !errors.As(got, &ie) || ie.ExitCode != tc.wantCode || ie.Message != tc.wantMsg {
			t.Errorf("round trip of %v = %#v, want InitError{%d, %q}", tc.in, got, tc.wantCode, tc.wantMsg)
		}
	}
}

func TestReadReportEOF(t *testing.T) {
	if err := readReport(strings.NewReader("")); !errors.Is(err, errNoReport) {
		t.Errorf("readReport(EOF) = %v, want errNoReport", err)
	}
}

func TestReadReportWithoutNewline(t *testing.T) {
	if err := readReport(strings.NewReader(`{"ok":true}`)); err != nil {
		t.Errorf("readReport = %v, want success", err)
	}
}

func TestReadReportMalformed(t *testing.T) {
	for _, in := range []string{
		"garbage\n",
		"\n",
		"{}\n",
		`{"ok":false}` + "\n",
		`{"exitCode":0,"message":"x"}` + "\n",
		`{"exitCode":300,"message":"x"}` + "\n",
		`{"exitCode":-1}` + "\n",
		`{"ok":true,"exitCode":1}` + "\n",
		`{"ok":true,"message":"x"}` + "\n",
		`{"ok":tr`,
		`[1,2]` + "\n",
		strings.Repeat("a", maxReportLine+10),
	} {
		err := readReport(strings.NewReader(in))
		var ie *runtime.InitError
		if err == nil || errors.Is(err, errNoReport) || errors.As(err, &ie) {
			t.Errorf("readReport(%.40q) = %#v, want a malformed-report error", in, err)
			continue
		}
		if !strings.Contains(err.Error(), "malformed") {
			t.Errorf("readReport(%.40q) = %v, want it to say malformed", in, err)
		}
	}
}

func TestReportTruncatesLongMessages(t *testing.T) {
	var b bytes.Buffer
	long := strings.Repeat("é", maxReportLine) // 2 bytes each: twice the line limit
	if err := writeReport(&b, errors.New(long)); err != nil {
		t.Fatal(err)
	}
	var ie *runtime.InitError
	if err := readReport(&b); !errors.As(err, &ie) {
		t.Fatalf("readReport = %v, want an InitError", err)
	}
	if len(ie.Message) > maxReportMessage || !strings.HasSuffix(ie.Message, "...") || !strings.HasPrefix(ie.Message, "éé") {
		t.Errorf("message of %d bytes, suffix %q", len(ie.Message), ie.Message[len(ie.Message)-5:])
	}
}

func TestWriteReportError(t *testing.T) {
	if err := writeReport(&failingWriter{}, nil); err == nil {
		t.Error("writeReport to a broken writer succeeded")
	}
}

func TestShimEnviron(t *testing.T) {
	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	got := shimEnviron([]string{"A=1", ShimEnv + "=0", "GOCKER_ROOT=rel/root", "B=x=y", "NOEQUALS"})
	want := []string{"A=1", "GOCKER_ROOT=" + filepath.Join(wd, "rel/root"), "B=x=y", "NOEQUALS", ShimEnv + "=1"}
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Errorf("shimEnviron = %q, want %q", got, want)
	}
	abs := shimEnviron([]string{"GOCKER_ROOT=/var/lib/x"})
	if abs[0] != "GOCKER_ROOT=/var/lib/x" {
		t.Errorf("absolute GOCKER_ROOT changed: %q", abs)
	}
}

func TestCheckInvocation(t *testing.T) {
	id := strings.Repeat("d", 64)
	t.Setenv(ShimEnv, "")
	if _, err := checkInvocation([]string{id}); err == nil {
		t.Error("accepted without the guard variable")
	}
	t.Setenv(ShimEnv, "1")
	for _, args := range [][]string{nil, {"nope"}, {id, id}, {strings.ToUpper(id)}} {
		if _, err := checkInvocation(args); err == nil {
			t.Errorf("accepted args %q", args)
		}
	}
	if got, err := checkInvocation([]string{id}); err != nil || got != id {
		t.Errorf("checkInvocation = %q, %v", got, err)
	}
}

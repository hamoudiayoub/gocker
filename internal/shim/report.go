package shim

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"unicode/utf8"

	"github.com/hamoudiayoub/gocker/internal/runtime"
)

// reportFD is the shim's end of the report pipe (Spawn's ExtraFiles[0]).
const reportFD = 3

const (
	// maxReportLine bounds what Spawn reads from the report pipe.
	maxReportLine = 64 << 10
	// maxReportMessage bounds the message of a failure report.
	maxReportMessage = 16 << 10
)

// errNoReport is returned by readReport when the pipe was closed without a
// report: the shim died before reporting.
var errNoReport = errors.New("shim: no start report")

// startReport is the wire format of the start report, one JSON object on
// one line: {"ok":true} or {"exitCode":127,"message":"..."}.
type startReport struct {
	OK       bool   `json:"ok,omitempty"`
	ExitCode int    `json:"exitCode,omitempty"`
	Message  string `json:"message,omitempty"`
}

// writeReport writes the report of a start: success when startErr is nil,
// otherwise its exit code (see exitCodeOf) and message. The line is written
// with a single write.
func writeReport(w io.Writer, startErr error) error {
	rep := startReport{OK: true}
	if startErr != nil {
		code := exitCodeOf(startErr)
		msg := truncateUTF8(startErr.Error(), maxReportMessage)
		if msg == "" {
			msg = fmt.Sprintf("container failed to start (exit code %d)", code)
		}
		rep = startReport{ExitCode: code, Message: msg}
	}
	data, err := json.Marshal(rep)
	if err != nil {
		return fmt.Errorf("shim: encode start report: %w", err)
	}
	if _, err := w.Write(append(data, '\n')); err != nil {
		return fmt.Errorf("shim: write start report: %w", err)
	}
	return nil
}

// readReport reads one report from r. It returns nil for success, a
// *runtime.InitError for a failure report, errNoReport when r reaches EOF
// without any data, and another error for a malformed report or a read
// error.
func readReport(r io.Reader) error {
	line, err := bufio.NewReader(io.LimitReader(r, maxReportLine)).ReadBytes('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return fmt.Errorf("shim: read start report: %w", err)
	}
	data := bytes.TrimSpace(line)
	if len(data) == 0 {
		if err != nil { // EOF before anything
			return errNoReport
		}
		return errors.New("shim: malformed start report: empty line")
	}
	var rep startReport
	if jerr := json.Unmarshal(data, &rep); jerr != nil {
		return fmt.Errorf("shim: malformed start report %q: %v", truncateUTF8(string(data), 200), jerr)
	}
	switch {
	case rep.OK && rep.ExitCode == 0 && rep.Message == "":
		return nil
	case !rep.OK && rep.ExitCode >= 1 && rep.ExitCode <= 255:
		msg := rep.Message
		if msg == "" {
			msg = fmt.Sprintf("container failed to start (exit code %d)", rep.ExitCode)
		}
		return &runtime.InitError{ExitCode: rep.ExitCode, Message: msg}
	default:
		return fmt.Errorf("shim: malformed start report %q", truncateUTF8(string(data), 200))
	}
}

// truncateUTF8 cuts s to at most n bytes without splitting a rune, adding
// "..." when it cut.
func truncateUTF8(s string, n int) string {
	if len(s) <= n {
		return s
	}
	const ellipsis = "..."
	cut := n - len(ellipsis)
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + ellipsis
}

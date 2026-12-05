package cli

import (
	"bytes"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/hamoudiayoub/gocker/internal/nsenter"
	"github.com/hamoudiayoub/gocker/internal/runtime"
)

// execFake replaces nsenter.Exec and the euid check for one test.
type execFake struct {
	calls  []nsenter.ExecOptions
	code   int
	err    error
	output string // written to Stdout
}

func installExecFake(t *testing.T) *execFake {
	t.Helper()
	f := &execFake{}
	oldExec, oldEuid := execInContainer, geteuid
	t.Cleanup(func() { execInContainer, geteuid = oldExec, oldEuid })
	geteuid = func() int { return 0 }
	execInContainer = func(o nsenter.ExecOptions) (int, error) {
		f.calls = append(f.calls, o)
		if f.output != "" && o.Stdout != nil {
			o.Stdout.Write([]byte(f.output))
		}
		return f.code, f.err
	}
	return f
}

func TestExecParseArgs(t *testing.T) {
	lookup := func(k string) (string, bool) {
		if k == "HOSTVAR" {
			return "from host", true
		}
		return "", false
	}
	o, err := execParseArgs([]string{
		"-i", "-t", "-e", "A=1", "-e", "HOSTVAR", "-e", "UNSET", "--env=B=x=y",
		"-w", "/srv/../work/", "-u", "1000:1000",
		"web", "sh", "-c", "echo -e x", "-i",
	}, lookup)
	if err != nil {
		t.Fatal(err)
	}
	if !o.interactive || !o.tty || o.container != "web" || o.workdir != "/work" || o.user != "1000:1000" {
		t.Errorf("parsed %+v", o)
	}
	// Flags after CONTAINER belong to the command.
	if want := []string{"sh", "-c", "echo -e x", "-i"}; !reflect.DeepEqual(o.args, want) {
		t.Errorf("args = %q, want %q", o.args, want)
	}
	// A bare KEY copies the host value; an unset one is skipped.
	if want := []string{"A=1", "HOSTVAR=from host", "B=x=y"}; !reflect.DeepEqual(o.env, want) {
		t.Errorf("env = %q, want %q", o.env, want)
	}

	o, err = execParseArgs([]string{"abc123", "ls"}, lookup)
	if err != nil || o.interactive || o.tty || len(o.env) != 0 || o.workdir != "" || o.user != "" ||
		o.container != "abc123" || !reflect.DeepEqual(o.args, []string{"ls"}) {
		t.Errorf("minimal: %+v, %v", o, err)
	}
}

func TestExecParseArgsErrors(t *testing.T) {
	none := func(string) (string, bool) { return "", false }
	tests := []struct {
		args []string
		want string
	}{
		{nil, "requires a container and a command"},
		{[]string{"web"}, "requires a container and a command"},
		{[]string{"", "ls"}, "container name must not be empty"},
		{[]string{"web", ""}, "command must not be empty"},
		{[]string{"web", "ls", "a\x00b"}, "NUL"},
		{[]string{"-e", "=x", "web", "ls"}, "empty name"},
		{[]string{"-e", "A=\x00", "web", "ls"}, "NUL"},
		{[]string{"-w", "relative", "web", "ls"}, "must be an absolute path"},
		{[]string{"-u", "a:b:c", "web", "ls"}, "invalid -u/--user"},
		{[]string{"-u", "a:", "web", "ls"}, "invalid -u/--user"},
		{[]string{"--nope", "web", "ls"}, "unknown flag"},
	}
	for _, tt := range tests {
		if _, err := execParseArgs(tt.args, none); err == nil || !strings.Contains(err.Error(), tt.want) {
			t.Errorf("execParseArgs(%q) error = %v, want one containing %q", tt.args, err, tt.want)
		}
	}
}

func TestExec(t *testing.T) {
	store := setRoot(t)
	f := installExecFake(t)
	id := addContainer(t, store, "abc123", "web", time.Now(), []string{"sleep", "60"}, running)
	f.output = "hello\n"

	t.Setenv("GOCKER_EXEC_TEST_HOST", "h")
	code, stdout, stderr := runCLI("exec", "-e", "X=1", "-e", "GOCKER_EXEC_TEST_HOST", "-w", "/tmp", "-u", "nobody", "web", "id", "-u")
	if code != 0 || stdout != "hello\n" || stderr != "" {
		t.Errorf("exec = %d %q %q", code, stdout, stderr)
	}
	if len(f.calls) != 1 {
		t.Fatalf("%d calls to nsenter.Exec", len(f.calls))
	}
	o := f.calls[0]
	if o.ID != id || !reflect.DeepEqual(o.Args, []string{"id", "-u"}) ||
		!reflect.DeepEqual(o.Env, []string{"X=1", "GOCKER_EXEC_TEST_HOST=h"}) ||
		o.WorkingDir != "/tmp" || o.User != "nobody" || o.TTY {
		t.Errorf("options = %+v", o)
	}
	if o.Stdin != nil {
		t.Error("stdin attached without -i")
	}
	if o.Stdout == nil || o.Stderr == nil {
		t.Error("stdout/stderr not attached")
	}

	// By ID prefix, with -i: stdin is attached.
	if code, _, _ := runCLI("exec", "-i", "abc1", "cat"); code != 0 {
		t.Errorf("exec -i = %d", code)
	}
	if o := f.calls[1]; o.ID != id || o.Stdin == nil {
		t.Errorf("exec -i by prefix: %+v", o)
	}
}

func TestExecExitCodes(t *testing.T) {
	store := setRoot(t)
	f := installExecFake(t)
	addContainer(t, store, "abc123", "web", time.Now(), []string{"sleep", "60"}, running)
	tests := []struct {
		name   string
		code   int
		err    error
		want   int
		stderr string
	}{
		{"success", 0, nil, 0, ""},
		{"exit status", 3, nil, 3, ""},
		{"killed", 137, nil, 137, ""},
		{"not found", 127, &runtime.InitError{ExitCode: 127, Message: `exec: "nope": executable file not found in $PATH`}, 127, `gocker: exec: "nope": executable file not found in $PATH`},
		{"not executable", 126, &runtime.InitError{ExitCode: 126, Message: "exec /x: permission denied"}, 126, "permission denied"},
		{"helper failure", 125, &runtime.InitError{ExitCode: 125, Message: "unable to find user bob"}, 125, "unable to find user bob"},
		{"not running", -1, errors.New("container abc123000000 is not running"), 125, "gocker: container abc123000000 is not running"},
		{"invalid status", 300, nil, 125, "invalid status 300"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f.code, f.err = tt.code, tt.err
			code, _, stderr := runCLI("exec", "web", "x")
			if code != tt.want || !strings.Contains(stderr, tt.stderr) || (tt.stderr == "" && stderr != "") {
				t.Errorf("exec = %d, stderr %q; want %d, %q", code, stderr, tt.want, tt.stderr)
			}
		})
	}
}

func TestExecErrors(t *testing.T) {
	store := setRoot(t)
	f := installExecFake(t)
	addContainer(t, store, "abc123", "web", time.Now(), []string{"sleep", "60"}, running)

	code, _, stderr := runCLI("exec", "nosuch", "ls")
	if code != 125 || !strings.Contains(stderr, "no such container: nosuch") {
		t.Errorf("unknown container: %d %q", code, stderr)
	}
	code, _, stderr = runCLI("exec", "web")
	if code != 125 || !strings.Contains(stderr, "requires at least 2 arg") || !strings.Contains(stderr, "--help") {
		t.Errorf("missing command: %d %q", code, stderr)
	}
	code, _, stderr = runCLI("exec", "-w", "tmp", "web", "ls")
	if code != 125 || !strings.Contains(stderr, "absolute path") {
		t.Errorf("relative -w: %d %q", code, stderr)
	}
	// -it needs a terminal on stdin (runCLI's is a strings.Reader).
	code, _, stderr = runCLI("exec", "-it", "web", "sh")
	if code != 125 || !strings.Contains(stderr, "the input device is not a TTY") {
		t.Errorf("-it without a terminal: %d %q", code, stderr)
	}
	geteuid = func() int { return 1000 }
	code, _, stderr = runCLI("exec", "web", "ls")
	if code != 125 || !strings.Contains(stderr, "requires root") {
		t.Errorf("not root: %d %q", code, stderr)
	}
	if len(f.calls) != 0 {
		t.Errorf("nsenter.Exec called despite the errors: %+v", f.calls)
	}

	// -t alone works without a terminal (output only).
	geteuid = func() int { return 0 }
	if code, _, stderr := runCLI("exec", "-t", "web", "ls"); code != 0 || len(f.calls) != 1 || !f.calls[0].TTY || f.calls[0].Stdin != nil {
		t.Errorf("exec -t: %d %q %+v", code, stderr, f.calls)
	}
}

func TestExecHelp(t *testing.T) {
	var out bytes.Buffer
	code := execute([]string{"exec", "--help"}, streams{in: strings.NewReader(""), out: &out, err: &out})
	if code != 0 || !strings.Contains(out.String(), "exec [flags] CONTAINER COMMAND [ARG...]") {
		t.Errorf("exec --help = %d\n%s", code, out.String())
	}
	out.Reset()
	execute([]string{"--help"}, streams{in: strings.NewReader(""), out: &out, err: &out})
	if !strings.Contains(out.String(), "exec ") {
		t.Errorf("exec is not listed in the help:\n%s", out.String())
	}
}

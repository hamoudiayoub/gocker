package initproc

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/hamoudiayoub/gocker/internal/runtime"
)

func writeFile(t *testing.T, path string, mode os.FileMode) {
	t.Helper()
	if err := os.WriteFile(path, []byte("#!/bin/sh\n"), mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, mode); err != nil { // umask-proof
		t.Fatal(err)
	}
}

func mkdir(t *testing.T, path string) string {
	t.Helper()
	if err := os.MkdirAll(path, 0o755); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestLookPath(t *testing.T) {
	dir := t.TempDir()
	a := mkdir(t, filepath.Join(dir, "a"))
	b := mkdir(t, filepath.Join(dir, "b"))
	writeFile(t, filepath.Join(a, "tool"), 0o644) // earlier in PATH but not executable
	writeFile(t, filepath.Join(b, "tool"), 0o755)
	writeFile(t, filepath.Join(a, "plain"), 0o644)
	mkdir(t, filepath.Join(a, "isdir"))
	pathAB := "PATH=" + a + ":" + b

	tests := []struct {
		name     string
		env      []string
		want     string
		wantCode int // 0: success
	}{
		{"tool", []string{"HOME=/", pathAB}, filepath.Join(b, "tool"), 0},
		{"plain", []string{pathAB}, "", runtime.ExitNotExecutable},
		{"isdir", []string{pathAB}, "", runtime.ExitNotFound},
		{"missing", []string{pathAB}, "", runtime.ExitNotFound},
		{"", []string{pathAB}, "", runtime.ExitSetupFailed},
		// A name with a slash is used as is, even if it does not exist.
		{"./rel", []string{pathAB}, "./rel", 0},
		{"sub/x", []string{pathAB}, "sub/x", 0},
		{"/abs/missing", []string{pathAB}, "/abs/missing", 0},
		// The first PATH entry wins, like getenv(3) in the container.
		{"tool", []string{"PATH=" + a, "PATH=" + b}, "", runtime.ExitNotExecutable},
	}
	for _, tt := range tests {
		got, err := lookPath(tt.name, tt.env)
		if tt.wantCode == 0 {
			if err != nil || got != tt.want {
				t.Errorf("lookPath(%q, %q) = %q, %v; want %q", tt.name, tt.env, got, err, tt.want)
			}
			continue
		}
		if err == nil || exitCodeOf(err) != tt.wantCode {
			t.Errorf("lookPath(%q, %q) = %q, %v; want exit code %d", tt.name, tt.env, got, err, tt.wantCode)
		}
	}
}

func TestLookPathEmptyElementIsCwd(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "here"), 0o755)
	t.Chdir(dir)
	got, err := lookPath("here", []string{"PATH=/nonexistent::/also-nonexistent"})
	if err != nil || got != "./here" {
		t.Errorf("lookPath = %q, %v; want ./here", got, err)
	}
}

func TestSearchPath(t *testing.T) {
	tests := []struct {
		env  []string
		want string
	}{
		{nil, defaultPath},
		{[]string{"HOME=/root"}, defaultPath},
		{[]string{"PATH="}, defaultPath},
		{[]string{"MYPATH=/x", "PATH=/bin"}, "/bin"},
		{[]string{"PATH=/first", "PATH=/second"}, "/first"},
	}
	for _, tt := range tests {
		if got := searchPath(tt.env); got != tt.want {
			t.Errorf("searchPath(%q) = %q, want %q", tt.env, got, tt.want)
		}
	}
}

func TestExecExitCode(t *testing.T) {
	tests := []struct {
		err  error
		want int
	}{
		{unix.ENOENT, 127},
		{unix.ENOTDIR, 127},
		{unix.EACCES, 126},
		{unix.EPERM, 126},
		{unix.ENOEXEC, 126},
		{unix.EISDIR, 126},
		{unix.ETXTBSY, 126},
		{fmt.Errorf("wrapped: %w", unix.EACCES), 126},
		{unix.E2BIG, 125},
		{unix.ENOMEM, 125},
		{errors.New("not an errno"), 125},
	}
	for _, tt := range tests {
		if got := execExitCode(tt.err); got != tt.want {
			t.Errorf("execExitCode(%v) = %d, want %d", tt.err, got, tt.want)
		}
	}
}

func TestExecErrorMissingInterpreter(t *testing.T) {
	dir := t.TempDir()
	prog := filepath.Join(dir, "prog")
	writeFile(t, prog, 0o755)
	err := execError(prog, unix.ENOENT)
	if exitCodeOf(err) != 127 || !errors.Is(err, unix.ENOENT) {
		t.Fatalf("execError = %v (code %d)", err, exitCodeOf(err))
	}
	if got := err.Error(); !strings.Contains(got, "interpreter") {
		t.Errorf("execError on an existing file = %q, want an interpreter hint", got)
	}
	if got := execError(filepath.Join(dir, "missing"), unix.ENOENT).Error(); strings.Contains(got, "interpreter") {
		t.Errorf("execError on a missing file = %q, want no interpreter hint", got)
	}
}

func TestExitCodeOf(t *testing.T) {
	if got := exitCodeOf(failf(126, "x")); got != 126 {
		t.Errorf("exitCodeOf(setupError 126) = %d", got)
	}
	if got := exitCodeOf(fmt.Errorf("ctx: %w", failf(127, "x"))); got != 127 {
		t.Errorf("exitCodeOf(wrapped 127) = %d", got)
	}
	if got := exitCodeOf(errors.New("plain")); got != 125 {
		t.Errorf("exitCodeOf(plain) = %d", got)
	}
}

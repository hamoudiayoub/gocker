package initproc

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/hamoudiayoub/gocker/internal/runtime"
	"github.com/hamoudiayoub/gocker/internal/user"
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
		got, err := lookPath(tt.name, tt.env, executableBy(rootUser))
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
	got, err := lookPath("here", []string{"PATH=/nonexistent::/also-nonexistent"}, executableBy(rootUser))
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

// rootUser is what an empty user spec gives without /etc/passwd.
var rootUser = user.User{UID: 0, GID: 0, Groups: []int{0}, Home: "/root"}

// statInfo is an fs.FileInfo with a given mode and owner.
type statInfo struct {
	mode     fs.FileMode
	uid, gid uint32
	noStat   bool // Sys() is not a *syscall.Stat_t
}

func (s statInfo) Name() string       { return "f" }
func (s statInfo) Size() int64        { return 0 }
func (s statInfo) Mode() fs.FileMode  { return s.mode }
func (s statInfo) ModTime() time.Time { return time.Time{} }
func (s statInfo) IsDir() bool        { return false }
func (s statInfo) Sys() any {
	if s.noStat {
		return nil
	}
	return &syscall.Stat_t{Uid: s.uid, Gid: s.gid}
}

func TestExecutableBy(t *testing.T) {
	alice := user.User{UID: 1000, GID: 1000, Groups: []int{1000, 50}, Home: "/home/alice", Name: "alice"}
	tests := []struct {
		u    user.User
		fi   statInfo
		want bool
	}{
		// Root: any x bit.
		{rootUser, statInfo{mode: 0o100, uid: 5, gid: 5}, true},
		{rootUser, statInfo{mode: 0o001, uid: 5, gid: 5}, true},
		{rootUser, statInfo{mode: 0o644}, false},
		// Owner: only the owner's bits count, even if group or others may.
		{alice, statInfo{mode: 0o700, uid: 1000, gid: 0}, true},
		{alice, statInfo{mode: 0o077, uid: 1000, gid: 1000}, false},
		// Group: the primary group or a supplementary one.
		{alice, statInfo{mode: 0o750, uid: 0, gid: 1000}, true},
		{alice, statInfo{mode: 0o710, uid: 0, gid: 50}, true},
		{alice, statInfo{mode: 0o701, uid: 0, gid: 50}, false},
		// Others.
		{alice, statInfo{mode: 0o701, uid: 0, gid: 0}, true},
		{alice, statInfo{mode: 0o770, uid: 0, gid: 0}, false},
		{alice, statInfo{mode: 0o755, uid: 0, gid: 0}, true},
		// No owner information: any x bit.
		{alice, statInfo{mode: 0o700, noStat: true}, true},
		{alice, statInfo{mode: 0o600, noStat: true}, false},
	}
	for _, tt := range tests {
		if got := executableBy(tt.u)(tt.fi); got != tt.want {
			t.Errorf("executableBy(uid %d)(mode %v, owner %d:%d) = %v, want %v",
				tt.u.UID, tt.fi.mode, tt.fi.uid, tt.fi.gid, got, tt.want)
		}
	}
}

// The PATH lookup skips files the container user may not execute, like
// execvp(3) run as that user, and reports 126 when only those match.
func TestLookPathAsUser(t *testing.T) {
	dir := t.TempDir()
	a := mkdir(t, filepath.Join(dir, "a"))
	b := mkdir(t, filepath.Join(dir, "b"))
	writeFile(t, filepath.Join(a, "tool"), 0o700) // owned by the test's uid
	writeFile(t, filepath.Join(b, "tool"), 0o755)
	writeFile(t, filepath.Join(a, "mine"), 0o700)
	env := []string{"PATH=" + a + ":" + b}
	owner := user.User{UID: os.Getuid(), GID: os.Getgid(), Groups: []int{os.Getgid()}}
	other := user.User{UID: os.Getuid() + 4242, GID: os.Getgid() + 4242, Groups: []int{os.Getgid() + 4242}}

	if got, err := lookPath("tool", env, executableBy(owner)); err != nil || got != filepath.Join(a, "tool") {
		t.Errorf("as the owner: lookPath(tool) = %q, %v; want %s", got, err, filepath.Join(a, "tool"))
	}
	if got, err := lookPath("tool", env, executableBy(other)); err != nil || got != filepath.Join(b, "tool") {
		t.Errorf("as another user: lookPath(tool) = %q, %v; want %s", got, err, filepath.Join(b, "tool"))
	}
	if got, err := lookPath("mine", env, executableBy(other)); err == nil || exitCodeOf(err) != runtime.ExitNotExecutable {
		t.Errorf("as another user: lookPath(mine) = %q, %v; want exit code 126", got, err)
	}
}

func TestWithHome(t *testing.T) {
	tests := []struct {
		env  []string
		want []string
	}{
		{nil, []string{"HOME=/h"}},
		{[]string{"A=1"}, []string{"A=1", "HOME=/h"}},
		{[]string{"HOMEDIR=/x", "MYHOME=/y"}, []string{"HOMEDIR=/x", "MYHOME=/y", "HOME=/h"}},
		// An explicit HOME is kept, even empty.
		{[]string{"HOME=/x", "A=1"}, []string{"HOME=/x", "A=1"}},
		{[]string{"A=1", "HOME="}, []string{"A=1", "HOME="}},
	}
	for _, tt := range tests {
		if got := withHome(tt.env, "/h"); !slices.Equal(got, tt.want) {
			t.Errorf("withHome(%q) = %q, want %q", tt.env, got, tt.want)
		}
	}
	// The caller's backing array is never written.
	base := make([]string, 1, 4)
	base[0] = "A=1"
	withHome(base, "/h")
	if spare := base[:2]; spare[1] != "" {
		t.Errorf("withHome wrote %q past the end of its argument", spare[1])
	}
}

func TestCredential(t *testing.T) {
	got := credential(user.User{UID: 1000, GID: 50, Groups: []int{50, 60}, Home: "/h", Name: "alice"})
	want := &syscall.Credential{Uid: 1000, Gid: 50, Groups: []uint32{50, 60}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("credential = %+v, want %+v", got, want)
	}
	var top int64 = user.MaxID // a variable: int may be 32 bits
	if got := credential(user.User{UID: int(top), GID: int(top), Groups: []int{int(top)}}); got.Uid != user.MaxID || got.Groups[0] != user.MaxID {
		t.Errorf("credential of the largest ids = %+v", got)
	}
}

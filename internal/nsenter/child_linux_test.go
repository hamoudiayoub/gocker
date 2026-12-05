package nsenter

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/hamoudiayoub/gocker/internal/runtime"
	"github.com/hamoudiayoub/gocker/internal/types"
	"github.com/hamoudiayoub/gocker/internal/user"
)

// fakeSteps records the helper's steps in order.
type fakeSteps struct {
	calls   []string
	user    user.User
	userErr error
	cgErr   error
	mntErr  error
	cdErr   error
	lookErr error
	finErr  error
	execErr error

	finalizedCfg *types.ContainerConfig
	execPath     string
	execArgv     []string
	execEnv      []string
}

func (f *fakeSteps) steps() childSteps {
	return childSteps{
		joinCgroupNS: func() error {
			f.calls = append(f.calls, "cgroupns")
			return f.cgErr
		},
		joinMountNS: func() error {
			f.calls = append(f.calls, "mntns")
			return f.mntErr
		},
		resolveUser: func(spec string) (user.User, error) {
			f.calls = append(f.calls, "user "+spec)
			return f.user, f.userErr
		},
		chdir: func(dir string) error {
			f.calls = append(f.calls, "chdir "+dir)
			return f.cdErr
		},
		lookPath: func(name string, env []string, u user.User) (string, error) {
			f.calls = append(f.calls, fmt.Sprintf("lookpath %s uid=%d", name, u.UID))
			if f.lookErr != nil {
				return "", f.lookErr
			}
			return "/usr/bin/" + name, nil
		},
		finalize: func(cfg *types.ContainerConfig, u user.User) error {
			f.calls = append(f.calls, fmt.Sprintf("finalize uid=%d", u.UID))
			f.finalizedCfg = cfg
			return f.finErr
		},
		exec: func(path string, argv, envv []string) error {
			f.calls = append(f.calls, "exec "+path)
			f.execPath, f.execArgv, f.execEnv = path, argv, envv
			return f.execErr
		},
	}
}

func childTestSpec() *childSpec {
	return &childSpec{
		Config: types.ContainerConfig{
			ID:         strings.Repeat("ab", 32),
			Args:       []string{"id", "-u"},
			Env:        []string{"PATH=/usr/bin", "A=1"},
			WorkingDir: "/srv",
			User:       "alice",
			CapDrop:    []string{"ALL"},
		},
		CgroupNS: true,
		MountNS:  true,
	}
}

func TestChildExecSteps(t *testing.T) {
	f := &fakeSteps{user: user.User{UID: 1000, GID: 1000, Groups: []int{1000}, Home: "/home/alice", Name: "alice"}}
	spec := childTestSpec()
	if err := childExec(spec, f.steps()); err != nil {
		t.Fatalf("childExec: %v", err)
	}
	want := []string{"cgroupns", "mntns", "user alice", "chdir /srv", "lookpath id uid=1000", "finalize uid=1000", "exec /usr/bin/id"}
	if !reflect.DeepEqual(f.calls, want) {
		t.Errorf("steps = %q\nwant %q", f.calls, want)
	}
	if !reflect.DeepEqual(f.execArgv, []string{"id", "-u"}) {
		t.Errorf("argv = %q", f.execArgv)
	}
	if want := []string{"PATH=/usr/bin", "A=1", "HOME=/home/alice"}; !reflect.DeepEqual(f.execEnv, want) {
		t.Errorf("env = %q, want %q", f.execEnv, want)
	}
	if f.finalizedCfg == nil || !reflect.DeepEqual(f.finalizedCfg.CapDrop, []string{"ALL"}) {
		t.Errorf("finalize got %+v, want the container's security settings", f.finalizedCfg)
	}
}

func TestChildExecDefaults(t *testing.T) {
	f := &fakeSteps{user: user.User{Home: "/root", Groups: []int{0}}}
	spec := &childSpec{Config: types.ContainerConfig{Args: []string{"sh"}, Env: []string{"HOME=/data"}}}
	if err := childExec(spec, f.steps()); err != nil {
		t.Fatal(err)
	}
	// No cgroup namespace to join, "/" by default, an explicit HOME kept.
	want := []string{"user ", "chdir /", "lookpath sh uid=0", "finalize uid=0", "exec /usr/bin/sh"}
	if !reflect.DeepEqual(f.calls, want) {
		t.Errorf("steps = %q\nwant %q", f.calls, want)
	}
	if !reflect.DeepEqual(f.execEnv, []string{"HOME=/data"}) {
		t.Errorf("env = %q", f.execEnv)
	}
}

func TestChildExecErrors(t *testing.T) {
	notFound := failf(runtime.ExitNotFound, `exec: "id": executable file not found in $PATH`)
	tests := []struct {
		name      string
		mutate    func(*fakeSteps, *childSpec)
		code      int
		msg       string
		lastCall  string
		notCalled string
	}{
		{"no command", func(_ *fakeSteps, s *childSpec) { s.Config.Args = nil }, 125, "no command specified", "", "exec"},
		{"cgroup namespace", func(f *fakeSteps, _ *childSpec) { f.cgErr = unix.EINVAL }, 125, "join the cgroup namespace", "cgroupns", "user"},
		{"mount namespace", func(f *fakeSteps, _ *childSpec) { f.mntErr = unix.EINVAL }, 125, "join the mount namespace", "mntns", "user"},
		{"unknown user", func(f *fakeSteps, _ *childSpec) {
			f.userErr = fmt.Errorf("unable to find user alice: %w", user.ErrNoPasswdEntries)
		}, 125, "unable to find user alice: no matching entries in passwd file", "user alice", "chdir"},
		{"working directory", func(f *fakeSteps, _ *childSpec) { f.cdErr = unix.ENOENT }, 125, `chdir to working directory "/srv"`, "chdir /srv", "lookpath"},
		{"not found", func(f *fakeSteps, _ *childSpec) { f.lookErr = notFound }, 127, "executable file not found", "lookpath id uid=0", "finalize"},
		{"security", func(f *fakeSteps, _ *childSpec) { f.finErr = errors.New("capset: EPERM") }, 125, `security setup for user "alice": capset: EPERM`, "finalize uid=0", "exec"},
		{"exec ENOENT", func(f *fakeSteps, _ *childSpec) { f.execErr = unix.ENOENT }, 127, "exec /usr/bin/id", "exec /usr/bin/id", ""},
		{"exec EACCES", func(f *fakeSteps, _ *childSpec) { f.execErr = unix.EACCES }, 126, "permission denied", "exec /usr/bin/id", ""},
		{"exec ENOEXEC", func(f *fakeSteps, _ *childSpec) { f.execErr = unix.ENOEXEC }, 126, "exec format error", "exec /usr/bin/id", ""},
		{"exec E2BIG", func(f *fakeSteps, _ *childSpec) { f.execErr = unix.E2BIG }, 125, "argument list too long", "exec /usr/bin/id", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := &fakeSteps{}
			spec := childTestSpec()
			tt.mutate(f, spec)
			err := childExec(spec, f.steps())
			if err == nil {
				t.Fatal("childExec succeeded")
			}
			if code := exitCodeOf(err); code != tt.code || !strings.Contains(err.Error(), tt.msg) {
				t.Errorf("error = %d %q, want %d containing %q", code, err, tt.code, tt.msg)
			}
			if tt.lastCall != "" && (len(f.calls) == 0 || f.calls[len(f.calls)-1] != tt.lastCall) {
				t.Errorf("steps = %q, want them to stop at %q", f.calls, tt.lastCall)
			}
			for _, c := range f.calls {
				if tt.notCalled != "" && strings.HasPrefix(c, tt.notCalled) {
					t.Errorf("step %q ran after the failure: %q", c, f.calls)
				}
			}
		})
	}
}

func TestReadSpec(t *testing.T) {
	spec := childTestSpec()
	var buf bytes.Buffer
	if err := writeSpec(&buf, spec); err != nil {
		t.Fatal(err)
	}
	got, err := readSpec(&buf)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, spec) {
		t.Errorf("readSpec = %+v, want %+v", got, spec)
	}
	if _, err := readSpec(strings.NewReader("")); err == nil {
		t.Error("readSpec accepted an empty pipe (the parent died before writing)")
	}
	if _, err := readSpec(strings.NewReader(`{"config":`)); err == nil {
		t.Error("readSpec accepted truncated JSON")
	}
}

func TestReport(t *testing.T) {
	var buf bytes.Buffer
	code := report(&buf, failf(runtime.ExitNotFound, `exec: "nope": executable file not found in $PATH`))
	if code != 127 {
		t.Errorf("report returned %d, want 127", code)
	}
	ie, err := runtime.ReadInitError(&buf)
	if err != nil || ie == nil || ie.ExitCode != 127 || !strings.Contains(ie.Message, `"nope"`) {
		t.Errorf("ReadInitError = %+v, %v", ie, err)
	}
	buf.Reset()
	if code := report(&buf, errors.New("plain")); code != 125 {
		t.Errorf("an error without a code reported %d, want 125", code)
	}
}

func TestExecExitCode(t *testing.T) {
	for err, want := range map[error]int{
		unix.ENOENT:     127,
		unix.ENOTDIR:    127,
		unix.EACCES:     126,
		unix.EPERM:      126,
		unix.ETXTBSY:    126,
		unix.EISDIR:     126,
		unix.ENOMEM:     125,
		errors.New("x"): 125,
	} {
		if got := execExitCode(err); got != want {
			t.Errorf("execExitCode(%v) = %d, want %d", err, got, want)
		}
	}
	// A file that exists but whose interpreter does not.
	script := filepath.Join(t.TempDir(), "script")
	if err := os.WriteFile(script, []byte("#!/nonexistent\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := execError(script, unix.ENOENT); exitCodeOf(err) != 127 || !strings.Contains(err.Error(), "missing interpreter") {
		t.Errorf("execError = %v", err)
	}
}

func TestLookPath(t *testing.T) {
	dir := t.TempDir()
	bin1 := filepath.Join(dir, "bin1")
	bin2 := filepath.Join(dir, "bin2")
	for _, d := range []string{bin1, bin2} {
		if err := os.Mkdir(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	write := func(p string, mode os.FileMode) {
		t.Helper()
		if err := os.WriteFile(p, []byte("#!/bin/sh\n"), mode); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(p, mode); err != nil { // umask
			t.Fatal(err)
		}
	}
	write(filepath.Join(bin1, "tool"), 0o644)   // not executable: skipped
	write(filepath.Join(bin2, "tool"), 0o755)   // found
	write(filepath.Join(bin1, "noexec"), 0o644) // only match: 126
	write(filepath.Join(bin1, "rootonly"), 0o700)
	if err := os.Mkdir(filepath.Join(bin2, "adir"), 0o755); err != nil {
		t.Fatal(err)
	}
	env := []string{"PATH=" + bin1 + ":" + bin2}
	root := executableBy(user.User{UID: 0, Groups: []int{0}})
	other := executableBy(user.User{UID: 54321, GID: 54321, Groups: []int{54321}})

	if p, err := lookPath("tool", env, root); err != nil || p != filepath.Join(bin2, "tool") {
		t.Errorf("lookPath(tool) = %q, %v", p, err)
	}
	if _, err := lookPath("noexec", env, root); exitCodeOf(err) != 126 {
		t.Errorf("lookPath(noexec) error = %v, want 126", err)
	}
	if _, err := lookPath("missing", env, root); exitCodeOf(err) != 127 || !strings.Contains(err.Error(), "not found in $PATH") {
		t.Errorf("lookPath(missing) error = %v, want 127", err)
	}
	if _, err := lookPath("adir", env, root); exitCodeOf(err) != 127 {
		t.Errorf("a directory is not a command: %v", err)
	}
	// rootonly (0700, owned by root in WSL) is executable by root only.
	if p, err := lookPath("rootonly", env, root); err != nil || p != filepath.Join(bin1, "rootonly") {
		t.Errorf("lookPath(rootonly) as root = %q, %v", p, err)
	}
	if os.Geteuid() == 0 {
		if _, err := lookPath("rootonly", env, other); exitCodeOf(err) != 126 {
			t.Errorf("lookPath(rootonly) as uid 54321: %v, want 126", err)
		}
	}
	if p, err := lookPath("/abs/path", env, root); err != nil || p != "/abs/path" {
		t.Errorf("a path with / is used as is: %q, %v", p, err)
	}
	if _, err := lookPath("", env, root); exitCodeOf(err) != 125 {
		t.Errorf("empty name: %v", err)
	}
	// Without PATH, the default one is searched.
	if p, err := lookPath("sh", nil, root); err != nil || !strings.HasSuffix(p, "/sh") {
		t.Errorf("lookPath(sh) with the default PATH = %q, %v", p, err)
	}
}
